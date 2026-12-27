//! `nfsclient shell`: connect to an export path, then run commands interactively,
//! from `-c`, or from a pipe.
//!
//! - Interactive (stdin is a terminal, no `-c`): rustyline with history and tab
//!   completion. An error in one command is printed and the shell continues.
//!   Ctrl-C during a command stops it and returns to the prompt; Ctrl-C at the
//!   prompt clears the line; Ctrl-D exits.
//! - `-c 'cmd; cmd'` and piped stdin: commands run in order and the process
//!   stops at the first failure (like `set -e`), exiting with status 1. `exit`
//!   or `quit` ends early with status 0. Unknown command names in `-c` are
//!   rejected before connecting. Ctrl-C stops the run with status 130; a
//!   closed stdout pipe (`cat x | head`) stops it quietly with status 141.

/// The shell command summary, as a literal so it can be `concat!`ed into
/// `nfsclient shell --help` and printed by the in-shell `help`.
macro_rules! shell_summary {
    () => {
        "  ls [-l] [path..]             list (alias dir)
  cd [path] | pwd | lcd [path] remote cwd (/ is the export root) | local cwd
  stat path.. | cat path..     attributes | files to stdout
  get [-rcknpV] remote.. [loc] download (-r tree, -c resume, -k keep going,
                               -n no clobber, -p keep mode, -V verify;
                               local - is stdout)
  put [-rcknV] local.. [rmt]   upload (flags as get, no -p)
  sum [-a alg] path..          sha256 (or sha512) checksums, like sha256sum
  mkdir path.. | rmdir path..  make directories | remove empty ones
  rm [-r] path..               remove files (-r: whole trees)
  mv src.. dst | ln [-s] target name
  chmod mode path.. | chown uid[:gid] path.. | df [path] | du [-sh] [path..]
  help [cmd] | exit
  Unquoted * and ? match names in the last part of a path; quotes or \\ keep
  them literal. mkdir, ln and destinations take names as typed.
  Options have long forms too, such as --recursive (see help <cmd>)."
    };
}

/// Text after the options in `nfsclient shell --help`.
pub const CLI_HELP: &str = concat!(
    "Commands (interactive, or ';'-separated in -c):\n",
    shell_summary!(),
    "\n\nInteractive: Tab completes; Ctrl-C stops a transfer; Ctrl-D exits.\n\
     Permission denied? sudo setcap cap_net_bind_service=+ep \"$(command -v nfsclient)\"\n\
     Exit status: 0 ok, 1 command failed, 130 Ctrl-C, 141 stdout pipe closed.\n\
     Example: nfsclient shell nas:/srv -c 'cd vm; get -c disk.img'\n\
     More: 'help <cmd>' in the shell; global options: nfsclient --help"
);

mod checksum;
mod complete;
mod format;
mod interrupt;
mod line;
mod ops;
mod progress;
mod remote;
mod session;
#[cfg(test)]
mod tests;
mod transfer;

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use nfsclient::fs::ConnectOptions;
use rustyline::Editor;
use rustyline::error::ReadlineError;
use rustyline::history::DefaultHistory;

use crate::cli::{self, CmdError, Globals, ShellArgs};
use crate::target;
use complete::ShellHelper;
use session::{Flow, Session, check_command};

pub(crate) use progress::status_line;

/// Exit status after Ctrl-C (128 + SIGINT), as shells report it.
const EXIT_INTERRUPTED: u8 = 130;

/// Exit status when stdout's reader went away (128 + SIGPIPE), as shells
/// report it for `cat` and friends.
const EXIT_PIPE_CLOSED: u8 = 141;

pub fn run(g: &Globals, args: &ShellArgs) -> Result<(), CmdError> {
    let target = target::parse_target(&args.target).map_err(CmdError::Failed)?;
    let script = match &args.command {
        Some(text) => Some(line::parse_script(text).map_err(CmdError::Failed)?),
        None => None,
    };
    if let Some(cmds) = &script {
        for words in cmds {
            check_command(words).map_err(CmdError::Failed)?;
        }
    }
    let nfs_port = match (target.port, g.nfs_port) {
        (Some(a), Some(b)) if a != b => {
            return Err(CmdError::Failed(format!(
                "conflicting ports: {a} in the target and {b} from --nfs-port"
            )));
        }
        (a, b) => a.or(b),
    };
    let ip = cli::resolve(&target.host)?;
    let mut rpc = cli::rpc_options(g, cli::sys_auth(g)?);
    // Ctrl-C also ends a retry backoff wait, not just a running transfer.
    rpc.retry.cancel = Some(interrupt::global());
    let opts = ConnectOptions {
        rpc,
        nfs_port,
        mount_port: g.mount_port,
        version: args.nfs_version.into(),
    };
    let located = |e: nfsclient::Error| CmdError::Failed(format!("{}: {e}", target.path));
    let conn = nfsclient::fs::connect(ip, target.path.as_bytes(), &opts).map_err(located)?;
    let label = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let mut sess = Session::new(conn.fs, label, conn.export, &conn.remainder).map_err(located)?;
    sess.progress = io::stderr().is_terminal();
    sess.interrupt = interrupt::global();
    if let Err(e) = interrupt::install_handler() {
        eprintln!("nfsclient: warning: Ctrl-C cannot be caught: {e}");
    }

    if let Some(cmds) = script {
        return run_script(&mut sess, &cmds).map(|_| ());
    }
    if io::stdin().is_terminal() {
        eprintln!("{}", sess.banner());
        return interactive(&mut sess);
    }
    run_piped(&mut sess)
}

/// Runs parsed commands in order on the process's stdout and stderr.
fn run_script(sess: &mut Session, cmds: &[Vec<line::Word>]) -> Result<Flow, CmdError> {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let (mut out, mut err) = (stdout.lock(), stderr.lock());
    run_script_to(sess, cmds, &mut out, &mut err)
}

/// Runs parsed commands in order. Returns `Ok(Flow::Exit)` on `exit`. A failure
/// is written to `err` and ends the run with status 1; an interrupt ends it with 130.
fn run_script_to(
    sess: &mut Session,
    cmds: &[Vec<line::Word>],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Flow, CmdError> {
    for words in cmds {
        match sess.execute(words, out, err) {
            Ok(Flow::Continue) => {
                if sess.interrupt_requested() {
                    let _ = writeln!(err, "nfsclient: interrupted");
                    return Err(CmdError::Reported(EXIT_INTERRUPTED));
                }
            }
            Ok(Flow::Exit) => return Ok(Flow::Exit),
            Err(failure) if failure.is_pipe_closed() => {
                return Err(CmdError::Reported(EXIT_PIPE_CLOSED));
            }
            Err(failure) => {
                let _ = writeln!(err, "{failure}");
                let status = if failure.is_interrupted() {
                    EXIT_INTERRUPTED
                } else {
                    1
                };
                return Err(CmdError::Reported(status));
            }
        }
    }
    Ok(Flow::Continue)
}

/// Reads script lines from stdin with the same stop-at-first-failure rule as `-c`.
fn run_piped(sess: &mut Session) -> Result<(), CmdError> {
    for line in io::stdin().lock().lines() {
        if sess.interrupt_requested() {
            return Err(CmdError::Reported(EXIT_INTERRUPTED));
        }
        let line = line.map_err(|e| CmdError::Failed(e.to_string()))?;
        let cmds = line::parse_script(&line).map_err(CmdError::Failed)?;
        if run_script(sess, &cmds)? == Flow::Exit {
            break;
        }
    }
    Ok(())
}

fn interactive(sess: &mut Session) -> Result<(), CmdError> {
    let mut editor: Editor<ShellHelper, DefaultHistory> =
        Editor::new().map_err(|e| CmdError::Failed(e.to_string()))?;
    editor.set_helper(Some(ShellHelper::new()));
    let history = history_path();
    if let Some(path) = &history {
        let _ = editor.load_history(path);
    }
    let result = interactive_loop(sess, &mut editor);
    if let Some(path) = &history {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = editor.save_history(path);
    }
    result
}

fn interactive_loop(
    sess: &mut Session,
    editor: &mut Editor<ShellHelper, DefaultHistory>,
) -> Result<(), CmdError> {
    loop {
        if let Some(helper) = editor.helper_mut() {
            sess.sync_completer(helper);
        }
        let line = match editor.readline(&sess.prompt()) {
            Ok(line) => line,
            Err(ReadlineError::Interrupted) => continue,
            Err(ReadlineError::Eof) => return Ok(()),
            Err(e) => return Err(CmdError::Failed(e.to_string())),
        };
        if !line.trim().is_empty() {
            let _ = editor.add_history_entry(line.as_str());
        }
        let cmds = match line::parse_script(&line) {
            Ok(cmds) => cmds,
            Err(msg) => {
                eprintln!("nfsclient: {msg}");
                continue;
            }
        };
        // A Ctrl-C pressed at the prompt does not count. One pressed while
        // a command runs stops that command and the rest of this line.
        sess.clear_interrupt();
        for words in &cmds {
            let stdout = io::stdout();
            let stderr = io::stderr();
            match sess.execute(words, &mut stdout.lock(), &mut stderr.lock()) {
                Ok(Flow::Continue) => {
                    if sess.interrupt_requested() {
                        eprintln!("nfsclient: interrupted");
                        break;
                    }
                }
                Ok(Flow::Exit) => return Ok(()),
                Err(failure) if failure.is_pipe_closed() => break,
                Err(failure) => {
                    eprintln!("{failure}");
                    if failure.is_interrupted() {
                        break;
                    }
                }
            }
        }
    }
}

/// `$XDG_STATE_HOME/nfsclient/history`, or `~/.local/state/nfsclient/history`.
fn history_path() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(state.join("nfsclient").join("history"))
}
