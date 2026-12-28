//! Command bodies for everything except get/put/sum (see `transfer`).
//! Each takes the arguments after the command name.

use std::collections::HashSet;
use std::io::Write;

use nfsclient::Error;
use nfsclient::fs::{Attr, DirEntry, FileHandle, FileType, Filesystem, SetAttr, Status};

use super::format::{self, LongEntry};
use super::interrupt;
use super::line::{Word, parse_args};
use super::session::{
    CmdFailure, CmdResult, Ctx, Node, Session, io_fail, io_text, is_plain_name, last_node,
    only_match, usage,
};
use super::transfer::{Failures, MAX_TREE_DEPTH, Walk};
use crate::text::{display_name, display_str};

/// One entry of a listing. `attr` is only filled for `ls -l`.
struct Row {
    name: String,
    attr: Option<Attr>,
    link: Option<String>,
}

impl Row {
    fn label(&self, long: bool) -> String {
        match (&self.link, long) {
            (Some(target), true) => format!("{} -> {target}", self.name),
            _ => self.name.clone(),
        }
    }
}

/// What `ls` does with one of its paths.
enum Listed {
    Entry(Row),
    Dir(Vec<Node>),
}

const MV_USAGE: &str = "usage: mv src... dst";

/// Parses an octal permission argument such as `755`.
pub fn parse_mode(s: &str) -> Option<u32> {
    u32::from_str_radix(s, 8).ok().filter(|m| *m <= 0o7777)
}

/// Parses `uid`, `uid:gid`, `uid:` or `:gid`. Missing parts are left alone.
pub fn parse_owner(spec: &str) -> std::result::Result<(Option<u32>, Option<u32>), String> {
    let bad = || format!("invalid owner '{spec}' (use uid, uid:gid or :gid)");
    let parse = |s: &str| -> std::result::Result<Option<u32>, String> {
        if s.is_empty() {
            Ok(None)
        } else {
            s.parse::<u32>().map(Some).map_err(|_| bad())
        }
    };
    let (uid_part, gid_part) = match spec.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };
    let uid = parse(uid_part)?;
    let gid = match gid_part {
        Some(g) => parse(g)?,
        None => None,
    };
    if uid.is_none() && gid.is_none() {
        return Err(bad());
    }
    Ok((uid, gid))
}

/// Command summary shared by `nfsclient shell --help` and the in-shell `help`.
const SUMMARY: &str = shell_summary!();

/// Per-command details for `help CMD`.
const DETAILS: &[(&[&str], &str)] = &[
    (
        &["ls", "dir"],
        "ls [-l] [path...]\n  List directories and show files: files first, then each directory, with its\n  name above it if there are several paths.\n  -l  long format with mode, owner, size, mtime and link targets (--long)",
    ),
    (
        &["cd"],
        "cd [path]\n  Change the remote directory; no argument returns to the export root.\n  Symbolic links are followed; .. never leaves the export root.",
    ),
    (&["pwd"], "pwd\n  Print the remote working directory."),
    (
        &["lcd"],
        "lcd [path]\n  Change the local directory used by get and put (no argument: $HOME).",
    ),
    (
        &["stat"],
        "stat path...\n  Show all attributes. Symbolic links are shown, not followed.",
    ),
    (
        &["cat"],
        "cat path...\n  Write remote files to stdout, one after the other.",
    ),
    (
        &["get"],
        "get [-rcknpV] remote... [local]\n  Download. local defaults to the local directory; - writes to stdout.\n  With several remotes (or a glob), local must be an existing directory, and\n  two files of the same name do not replace each other;\n  a local ending in / must be a directory too.\n  Data goes to NAME.nfsc-part and is renamed to NAME when complete, so a\n  failed download never replaces an existing file.\n  -r  download a directory tree (--recursive; symlinks and special\n      files are skipped)\n  -c  resume NAME.nfsc-part (or a partial NAME) from its current size\n      (--continue); on failure the partial file is kept for the next get -c.\n      The last 1 MiB before the resume point is compared with the server first\n      (further back while both are all zeros); if it differs, get refuses (the\n      remote file changed: drop -c). A partial NAME older than the remote file is\n      an earlier version and is not resumed. For certainty, add -V\n  -V  verify (--verify): hash the data as it is written (and the kept\n      part when resuming), then read the remote file again and compare\n      SHA-256 digests before renaming into place; a mismatch removes the\n      part file and fails. Costs a second full read of the remote file\n  -k  with -r or several files: report errors, continue, list them at the\n      end, and fail the command (--keep-going)\n  -n  skip files that already exist locally (--no-clobber)\n  -p  keep the server's mode bits as they are (--preserve); by default the\n      local umask is applied, as cp does (0666 on the server, umask 022: 0644)\n  Keeps the remote mtime; the mode never keeps setuid/setgid/sticky. Both\n  also apply to directories under -r. Without -c a failed or interrupted\n  download is removed.",
    ),
    (
        &["put"],
        "put [-rcknV] local... [remote]\n  Upload. remote defaults to the local file name in the remote directory.\n  * and ? in the last component of a local path match local files; with\n  several files, remote must be an existing directory; a remote ending in /\n  must be one too, except for a tree.\n  Data goes to NAME.nfsc-part on the server and is renamed over NAME when\n  complete, so a failed upload never truncates or replaces a remote file\n  (a replaced NAME is a new file: hard links to the old one keep it).\n  -r  upload a directory tree (--recursive)\n  -c  resume the remote NAME.nfsc-part (or a partial NAME) from its current\n      size (--continue); on failure the part is kept for the next put -c. The\n      part already on the server is read back and compared with the local file\n      first (a failed upload can leave a gap); if it differs, put refuses\n      (drop -c)\n  -V  verify (--verify): hash the data as it is sent, then read the remote\n      file back and compare SHA-256 digests before renaming into place; a\n      mismatch removes the remote part and fails\n  -k  report errors, continue, list them at the end, and fail (--keep-going)\n  -n  skip names that already exist on the server (--no-clobber)\n  The remote file gets the local mode bits as they are (no umask, like scp);\n  its mtime is the upload time. Without -c a failed or interrupted upload\n  removes the remote part.",
    ),
    (
        &["mkdir"],
        "mkdir path...\n  Create directories (mode 755). * and ? are literal here.",
    ),
    (
        &["rm"],
        "rm [-r] path...\n  Remove files and symbolic links. -r (--recursive) also removes directories\n  with everything in them (symbolic links are removed, not followed; directory\n  loops are not entered; at most 256 levels). The current directory and\n  those above it are refused.",
    ),
    (&["rmdir"], "rmdir path...\n  Remove empty directories."),
    (
        &["sum"],
        "sum [-a sha256|sha512] path...\n  Read remote files and print their checksums as sha256sum does\n  (HEX  path), so the output works with sha256sum -c. Default sha256.\n  -a is also --algorithm.",
    ),
    (
        &["du"],
        "du [-s] [-h] [path...]\n  Apparent size (sum of file sizes) of each directory in a remote tree,\n  in bytes. -s: one total per path (--summarize);\n  -h: human units K, M, G (--human-readable).\n  Skips loops and the same names as get -r.",
    ),
    (
        &["mv"],
        "mv src... dst\n  Rename or move; into dst if dst is a directory. With several sources (or a\n  glob), dst must be an existing directory, and two sources of the same name\n  do not replace each other. An existing file in dst is replaced. A dst\n  ending in / must be a directory, unless src is one.\n  * and ? are literal in dst.",
    ),
    (
        &["ln"],
        "ln [-s] target name\n  Hard link, or symbolic link with -s or --symbolic (target is stored as\n  given).\n  * and ? are literal here.",
    ),
    (
        &["chmod"],
        "chmod mode path...\n  Change permissions; mode is octal (e.g. 644).",
    ),
    (
        &["chown"],
        "chown uid[:gid] path...\n  Change owner and group (numeric ids).",
    ),
    (
        &["df"],
        "df [path]\n  Show size, used and available space of the file system.",
    ),
    (
        &["help"],
        "help [cmd]\n  Command summary, or details for one command.",
    ),
    (
        &["exit", "quit"],
        "exit | quit\n  Leave the shell (Ctrl-D also works).",
    ),
];

/// `help` and `help CMD`.
pub fn write_help(args: &[Word], out: &mut dyn Write) -> std::result::Result<(), String> {
    let text = match args {
        [] => format!(
            "{SUMMARY}\nQuote names with spaces; ';' separates commands. Ctrl-C stops a transfer.\n\
             Details: help <cmd>\n"
        ),
        [cmd] => match DETAILS
            .iter()
            .find(|(names, _)| names.contains(&cmd.as_str()))
        {
            Some((_, d)) => format!("{d}\n"),
            None => return Err(format!("no such command: {cmd} (try help)")),
        },
        _ => return Err("usage: help [cmd]".to_string()),
    };
    out.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

impl Session {
    /// `ls [-l] [path...]`: as in POSIX, everything that is not a directory
    /// comes first as one listing, then each directory. With several paths,
    /// directories get a `path:` heading.
    pub(super) fn cmd_ls(
        &mut self,
        args: &[Word],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> CmdResult<()> {
        const CMD: &str = "ls";
        let flags = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let long = flags.has('l');
        let mut paths = self.expand_all(CMD, &flags.positional)?;
        if paths.is_empty() {
            paths.push(".".to_string());
        }
        paths.sort();
        let mut failures = Failures::new(CMD, paths.len());
        let mut entries = Vec::new();
        let mut dirs = Vec::new();
        for path in &paths {
            interrupt::check(&self.interrupt).ctx(CMD, path)?;
            match self.ls_path(path, long) {
                Ok(Listed::Entry(row)) => entries.push(row),
                Ok(Listed::Dir(stack)) => dirs.push((path, stack)),
                Err(f) => failures.add(f, err)?,
            }
        }
        let mut blocks_before = !entries.is_empty();
        if blocks_before {
            let text = self.render(&entries, long);
            out.write_all(text.as_bytes())
                .map_err(|e| io_fail(CMD, e))?;
        }
        for (path, stack) in dirs {
            let rows = match self.list_dir(path, &stack, long) {
                Ok(rows) => rows,
                Err(f) => {
                    failures.add(f, err)?;
                    continue;
                }
            };
            let mut text = self.render(&rows, long);
            if paths.len() > 1 {
                let gap = if blocks_before { "\n" } else { "" };
                text = format!("{gap}{}:\n{text}", display_name(path.as_bytes()));
            }
            blocks_before = true;
            out.write_all(text.as_bytes())
                .map_err(|e| io_fail(CMD, e))?;
        }
        failures.finish(err)
    }

    /// Looks up one path for `ls`. A directory, or a symlink that leads to one,
    /// is to be listed; anything else is one entry.
    fn ls_path(&mut self, path: &str, long: bool) -> CmdResult<Listed> {
        let stack = self.resolve(path, false).ctx("ls", path)?;
        let node = last_node(&stack).clone();
        let link = match node.attr.ftype {
            FileType::Directory => return Ok(Listed::Dir(stack)),
            FileType::Symlink => match self.resolve(path, true) {
                Ok(s) if last_node(&s).attr.ftype == FileType::Directory => {
                    return Ok(Listed::Dir(s));
                }
                _ => Some(self.read_link(&node.fh, path)?),
            },
            _ => None,
        };
        Ok(Listed::Entry(Row {
            name: display_name(path.as_bytes()),
            attr: long.then_some(node.attr),
            link,
        }))
    }

    fn read_link(&mut self, fh: &FileHandle, path: &str) -> CmdResult<String> {
        let target = self.fs.readlink(fh).ctx("ls", path)?;
        Ok(display_name(&target))
    }

    /// Reads a directory into rows, sorted by raw name. Attributes and link
    /// targets are fetched only for `ls -l`.
    fn list_dir(&mut self, path: &str, dir: &[Node], long: bool) -> CmdResult<Vec<Row>> {
        let dir_fh = last_node(dir).fh.clone();
        let mut entries = self.fs.readdir(&dir_fh).ctx("ls", path)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let mut rows = Vec::with_capacity(entries.len());
        for DirEntry {
            name, attr, handle, ..
        } in entries
        {
            let (attr, link) = if long {
                let (fh, attr) = match (handle, attr) {
                    (Some(fh), Some(attr)) => (fh, attr),
                    _ => self.fs.lookup(&dir_fh, &name).ctx("ls", path)?,
                };
                let link = if attr.ftype == FileType::Symlink {
                    Some(self.read_link(&fh, path)?)
                } else {
                    None
                };
                (Some(attr), link)
            } else {
                (None, None)
            };
            rows.push(Row {
                name: display_name(&name),
                attr,
                link,
            });
        }
        Ok(rows)
    }

    fn render(&self, rows: &[Row], long: bool) -> String {
        if !long {
            let names: Vec<String> = rows.iter().map(|r| r.label(false)).collect();
            return format::columns(&names, self.term_width);
        }
        let entries: Vec<LongEntry> = rows
            .iter()
            .filter_map(|r| {
                let a = r.attr.as_ref()?;
                Some(LongEntry {
                    mode: format::mode_string(a.ftype, a.mode),
                    nlink: a.nlink,
                    owner: format::owner_of(a),
                    group: format::group_of(a),
                    size: a.size,
                    date: format::ls_time(a.mtime.seconds, self.clock),
                    name: r.label(true),
                })
            })
            .collect();
        format::long_listing(&entries)
    }

    pub(super) fn cmd_cd(&mut self, args: &[Word]) -> CmdResult<()> {
        const CMD: &str = "cd";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let path = match args.positional.as_slice() {
            [] => "/".to_string(),
            [p] => self.expand_one(CMD, p)?,
            _ => return Err(usage(CMD, "usage: cd [path]")),
        };
        let stack = self.resolve(&path, true).ctx(CMD, &path)?;
        if last_node(&stack).attr.ftype != FileType::Directory {
            return Err(CmdFailure::from_error(
                CMD,
                &path,
                Error::Nfs(Status::NotDir),
            ));
        }
        self.cwd = stack;
        Ok(())
    }

    pub(super) fn cmd_lcd(&mut self, args: &[Word]) -> CmdResult<()> {
        const CMD: &str = "lcd";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let target = match args.positional.as_slice() {
            [] => std::env::var("HOME").map_err(|_| usage(CMD, "HOME is not set"))?,
            [p] => only_match(CMD, p, self.expand_local(CMD, p)?)?,
            _ => return Err(usage(CMD, "usage: lcd [path]")),
        };
        let path = self.local_path(&target);
        match std::fs::metadata(&path) {
            Ok(m) if m.is_dir() => {
                self.local_cwd = path;
                Ok(())
            }
            Ok(_) => Err(CmdFailure::new(CMD, Some(&target), "not a directory")),
            Err(e) => Err(CmdFailure::new(CMD, Some(&target), io_text(&e))),
        }
    }

    pub(super) fn cmd_stat(
        &mut self,
        args: &[Word],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> CmdResult<()> {
        const CMD: &str = "stat";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        if args.positional.is_empty() {
            return Err(usage(CMD, "usage: stat path..."));
        }
        let io_size = self.fs.max_read();
        let paths = self.expand_all(CMD, &args.positional)?;
        self.each_path(CMD, &paths, err, |sh, path, _| {
            let stack = sh.resolve(path, false).ctx(CMD, path)?;
            let node = last_node(&stack).clone();
            let link = if node.attr.ftype == FileType::Symlink {
                Some(sh.read_link(&node.fh, path)?)
            } else {
                None
            };
            let text = format::stat_text(
                &display_name(path.as_bytes()),
                &node.attr,
                link.as_deref(),
                io_size,
            );
            out.write_all(text.as_bytes()).map_err(|e| io_fail(CMD, e))
        })
    }

    pub(super) fn cmd_cat(
        &mut self,
        args: &[Word],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> CmdResult<()> {
        const CMD: &str = "cat";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        if args.positional.is_empty() {
            return Err(usage(CMD, "usage: cat path..."));
        }
        let paths = self.expand_all(CMD, &args.positional)?;
        self.each_path(CMD, &paths, err, |sh, path, _| {
            let stack = sh.resolve(path, true).ctx(CMD, path)?;
            let node = last_node(&stack).clone();
            if node.attr.ftype == FileType::Directory {
                return Err(CmdFailure::from_error(CMD, path, Error::Nfs(Status::IsDir)));
            }
            sh.stream_to(CMD, path, &node.fh, out)?;
            Ok(())
        })
    }

    /// Runs `run` on every path. With several, one that fails is reported and
    /// the others go on (see [`Failures`]); Ctrl-C stops before the next one.
    pub(super) fn each_path(
        &mut self,
        cmd: &'static str,
        paths: &[String],
        err: &mut dyn Write,
        mut run: impl FnMut(&mut Self, &str, &mut dyn Write) -> CmdResult<()>,
    ) -> CmdResult<()> {
        let mut failures = Failures::new(cmd, paths.len());
        for path in paths {
            interrupt::check(&self.interrupt).ctx(cmd, path)?;
            if let Err(f) = run(self, path, err) {
                failures.add(f, err)?;
            }
        }
        failures.finish(err)
    }

    pub(super) fn cmd_mkdir(&mut self, args: &[Word], err: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "mkdir";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        if args.positional.is_empty() {
            return Err(usage(CMD, "usage: mkdir path..."));
        }
        let attrs = SetAttr {
            mode: Some(0o755),
            ..SetAttr::default()
        };
        let paths: Vec<String> = args.positional.iter().map(Word::to_string).collect();
        self.each_path(CMD, &paths, err, |sh, path, _| {
            let (dir, name) = sh.resolve_parent(path).ctx(CMD, path)?;
            sh.fs.mkdir(&dir, &name, &attrs).ctx(CMD, path)?;
            Ok(())
        })
    }

    pub(super) fn cmd_rm(&mut self, args: &[Word], err: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "rm";
        let flags = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        if flags.positional.is_empty() {
            return Err(usage(CMD, "usage: rm [-r] path..."));
        }
        let recursive = flags.has('r');
        let paths = self.expand_all(CMD, &flags.positional)?;
        self.each_path(CMD, &paths, err, |sh, path, err| {
            sh.remove_one(path, recursive, err)
        })
    }

    fn remove_one(&mut self, path: &str, recursive: bool, err: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "rm";
        let (dir, name) = self.resolve_parent(path).ctx(CMD, path)?;
        if recursive {
            // Not following a symbolic link: rm -r link removes the link.
            let (fh, attr) = self.fs.lookup(&dir, &name).ctx(CMD, path)?;
            if attr.ftype == FileType::Directory {
                let key = (attr.fsid, attr.fileid);
                if self
                    .cwd
                    .iter()
                    .any(|n| (n.attr.fsid, n.attr.fileid) == key && key.1 != 0)
                {
                    return Err(CmdFailure::new(
                        CMD,
                        Some(path),
                        "refusing to remove the current directory or one above it",
                    ));
                }
                self.remove_tree(&fh, key, path, err, &mut Vec::new())
                    .ctx(CMD, path)?;
                return self.fs.rmdir(&dir, &name).ctx(CMD, path);
            }
        }
        self.fs.remove(&dir, &name).ctx(CMD, path)
    }

    /// Empties the directory `fh` (shown as `path`), depth first. Symbolic
    /// links are removed, never followed. A directory that is one of its own
    /// ancestors (a loop, by fsid/fileid) is not entered, and the walk stops
    /// below [`MAX_TREE_DEPTH`] levels; the directories above then stay.
    fn remove_tree(
        &mut self,
        fh: &FileHandle,
        key: (u64, u64),
        path: &str,
        err: &mut dyn Write,
        ancestors: &mut Vec<(u64, u64)>,
    ) -> nfsclient::Result<()> {
        if ancestors.len() >= MAX_TREE_DEPTH {
            return Err(Error::Invalid(format!(
                "{path}: directory tree is too deep (over {MAX_TREE_DEPTH} levels)"
            )));
        }
        ancestors.push(key);
        let result = self.remove_entries(fh, path, err, ancestors);
        ancestors.pop();
        result
    }

    fn remove_entries(
        &mut self,
        fh: &FileHandle,
        path: &str,
        err: &mut dyn Write,
        ancestors: &mut Vec<(u64, u64)>,
    ) -> nfsclient::Result<()> {
        let note = |e: std::io::Error| Error::Invalid(io_text(&e));
        for entry in self.fs.readdir(fh)? {
            interrupt::check(&self.interrupt)?;
            if entry.name == b"." || entry.name == b".." {
                continue;
            }
            let child = format!("{path}/{}", display_name(&entry.name));
            if !is_plain_name(&entry.name) {
                writeln!(err, "nfsclient: rm: skipping unsafe name {child}").map_err(note)?;
                continue;
            }
            let (cfh, attr) = match (entry.handle, entry.attr) {
                (Some(h), Some(a)) => (h, a),
                _ => self.fs.lookup(fh, &entry.name)?,
            };
            if attr.ftype == FileType::Directory {
                let key = (attr.fsid, attr.fileid);
                if key.1 != 0 && ancestors.contains(&key) {
                    writeln!(err, "nfsclient: rm: skipping directory loop {child}")
                        .map_err(note)?;
                    continue;
                }
                self.remove_tree(&cfh, key, &child, err, ancestors)?;
                self.fs.rmdir(fh, &entry.name)
            } else {
                self.fs.remove(fh, &entry.name)
            }
            .map_err(|e| Error::Invalid(format!("{child}: {e}")))?;
        }
        Ok(())
    }

    /// `du [-s] [-h] [path...]`: apparent sizes (the sum of file sizes) of
    /// remote trees, with the same skip rules as `get -r`.
    pub(super) fn cmd_du(
        &mut self,
        args: &[Word],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> CmdResult<()> {
        const CMD: &str = "du";
        let flags = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let (summary, human) = (flags.has('s'), flags.has('h'));
        let show = |n: u64| {
            if human {
                format::human(n)
            } else {
                n.to_string()
            }
        };
        let mut paths = self.expand_all(CMD, &flags.positional)?;
        if paths.is_empty() {
            paths.push(".".to_string());
        }
        self.each_path(CMD, &paths, err, |sh, path, _| {
            let stack = sh.resolve(path, true).ctx(CMD, path)?;
            let node = last_node(&stack).clone();
            let label = match path.trim_end_matches('/') {
                "" => path.to_string(),
                p => p.to_string(),
            };
            let rows = if node.attr.ftype == FileType::Directory {
                let mut walk = Walk {
                    cache: false,
                    dirs: (!summary).then(Vec::new),
                };
                let key = (node.attr.fsid, node.attr.fileid);
                let (_, bytes) = sh
                    .scan_remote_tree(&node.fh, key, &mut Vec::new(), &label, &mut walk)
                    .ctx(CMD, path)?;
                walk.dirs.unwrap_or_else(|| vec![(label, bytes)])
            } else {
                vec![(label, node.attr.size)]
            };
            for (p, n) in rows {
                writeln!(out, "{}\t{}", show(n), display_str(&p)).map_err(|e| io_fail(CMD, e))?;
            }
            Ok(())
        })
    }

    pub(super) fn cmd_rmdir(&mut self, args: &[Word], err: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "rmdir";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        if args.positional.is_empty() {
            return Err(usage(CMD, "usage: rmdir path..."));
        }
        let paths = self.expand_all(CMD, &args.positional)?;
        self.each_path(CMD, &paths, err, |sh, path, _| {
            let (dir, name) = sh.resolve_parent(path).ctx(CMD, path)?;
            sh.fs.rmdir(&dir, &name).ctx(CMD, path)
        })
    }

    /// `mv src... dst`: as in POSIX, several sources need an existing directory
    /// as `dst`. So does a wildcard that matches one name, as in `get` and `put`:
    /// what it matches must not decide whether `dst` is replaced.
    pub(super) fn cmd_mv(&mut self, args: &[Word], err: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "mv";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let [srcs @ .., dst] = args.positional.as_slice() else {
            return Err(usage(CMD, MV_USAGE));
        };
        if srcs.is_empty() {
            return Err(usage(CMD, MV_USAGE));
        }
        let sources = self.expand_all(CMD, srcs)?;
        // The directory is resolved once. Were it to disappear halfway, looking
        // it up again would turn the remaining moves into renames over one name.
        let dir = if sources.len() > 1 || srcs.iter().any(Word::is_pattern) {
            let stack = self.resolve(dst, true).ctx(CMD, dst)?;
            let node = last_node(&stack);
            if node.attr.ftype != FileType::Directory {
                return Err(CmdFailure::new(
                    CMD,
                    Some(dst),
                    "several files need a directory as destination",
                ));
            }
            Some(node.fh.clone())
        } else {
            None
        };
        let mut failures = Failures::new(CMD, sources.len());
        let mut moved = HashSet::new();
        for src in &sources {
            interrupt::check(&self.interrupt).ctx(CMD, src)?;
            if let Err(f) = self.move_one(src, dst, dir.as_ref(), &mut moved) {
                failures.add(f, err)?;
            }
        }
        failures.finish(err)
    }

    /// Moves `src` into `dir`, or to `dst` when no directory was required.
    /// `moved` holds the names this command has put in `dir`; as with GNU mv, a
    /// second source of the same name does not replace the first.
    fn move_one(
        &mut self,
        src: &str,
        dst: &str,
        dir: Option<&FileHandle>,
        moved: &mut HashSet<Vec<u8>>,
    ) -> CmdResult<()> {
        const CMD: &str = "mv";
        let (from_dir, from_name) = self.resolve_parent(src).ctx(CMD, src)?;
        let (to_dir, to_name) = match dir {
            Some(dir) => (dir.clone(), from_name.clone()),
            None => {
                // `mv dir new/` renames; `mv file new/` has nowhere to go.
                let is_dir = dst.ends_with('/')
                    && self.fs.lookup(&from_dir, &from_name).ctx(CMD, src)?.1.ftype
                        == FileType::Directory;
                self.destination(dst, src, is_dir).ctx(CMD, dst)?
            }
        };
        if (&from_dir, &from_name) == (&to_dir, &to_name) {
            return Err(CmdFailure::new(
                CMD,
                Some(src),
                "source and destination are the same file",
            ));
        }
        if moved.contains(&to_name) {
            return Err(CmdFailure::new(
                CMD,
                Some(src),
                "not replacing the file of the same name that was just moved",
            ));
        }
        self.fs
            .rename(&from_dir, &from_name, &to_dir, &to_name)
            .ctx(CMD, src)?;
        moved.insert(to_name);
        Ok(())
    }

    pub(super) fn cmd_ln(&mut self, args: &[Word]) -> CmdResult<()> {
        const CMD: &str = "ln";
        let flags = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let [target, dst] = flags.positional.as_slice() else {
            return Err(usage(CMD, "usage: ln [-s] target name"));
        };
        let (dir, name) = self.destination(dst, target, false).ctx(CMD, dst)?;
        if flags.has('s') {
            self.fs
                .symlink(&dir, &name, target.as_bytes(), &SetAttr::default())
                .ctx(CMD, dst)?;
        } else {
            let stack = self.resolve(target, true).ctx(CMD, target)?;
            let fh = last_node(&stack).fh.clone();
            self.fs.link(&fh, &dir, &name).ctx(CMD, dst)?;
        }
        Ok(())
    }

    pub(super) fn cmd_chmod(&mut self, args: &[Word], err: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "chmod";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let [mode, paths @ ..] = args.positional.as_slice() else {
            return Err(usage(CMD, "usage: chmod mode path..."));
        };
        let mode = parse_mode(mode).ok_or_else(|| usage(CMD, format!("invalid mode '{mode}'")))?;
        if paths.is_empty() {
            return Err(usage(CMD, "usage: chmod mode path..."));
        }
        let attrs = SetAttr {
            mode: Some(mode),
            ..SetAttr::default()
        };
        self.set_attrs(CMD, paths, &attrs, err)
    }

    /// Applies `attrs` to every path in `args`, following symbolic links.
    fn set_attrs(
        &mut self,
        cmd: &'static str,
        args: &[Word],
        attrs: &SetAttr,
        err: &mut dyn Write,
    ) -> CmdResult<()> {
        let paths = self.expand_all(cmd, args)?;
        self.each_path(cmd, &paths, err, |sh, path, _| {
            let stack = sh.resolve(path, true).ctx(cmd, path)?;
            let fh = last_node(&stack).fh.clone();
            sh.fs.setattr(&fh, attrs).ctx(cmd, path)?;
            Ok(())
        })
    }

    pub(super) fn cmd_chown(&mut self, args: &[Word], err: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "chown";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let [spec, paths @ ..] = args.positional.as_slice() else {
            return Err(usage(CMD, "usage: chown uid[:gid] path..."));
        };
        let (uid, gid) = parse_owner(spec).map_err(|m| usage(CMD, m))?;
        if paths.is_empty() {
            return Err(usage(CMD, "usage: chown uid[:gid] path..."));
        }
        let attrs = SetAttr {
            uid,
            gid,
            ..SetAttr::default()
        };
        self.set_attrs(CMD, paths, &attrs, err)
    }

    pub(super) fn cmd_df(&mut self, args: &[Word], out: &mut dyn Write) -> CmdResult<()> {
        const CMD: &str = "df";
        let args = parse_args(CMD, args).map_err(|m| usage(CMD, m))?;
        let arg = match args.positional.as_slice() {
            [] => String::new(),
            [p] => self.expand_one(CMD, p)?,
            _ => return Err(usage(CMD, "usage: df [path]")),
        };
        let stack = self.resolve(&arg, true).ctx(CMD, &arg)?;
        let fh = last_node(&stack).fh.clone();
        let st = self.fs.fsstat(&fh).ctx(CMD, &arg)?;
        let used = st.total_bytes.saturating_sub(st.free_bytes);
        let denom = used + st.avail_bytes;
        let pct = if denom == 0 {
            0
        } else {
            (used * 100).div_ceil(denom)
        };
        let source = format!("{}:{}", self.host, String::from_utf8_lossy(&self.export));
        let text = format!(
            "{:<24}{:>8}{:>8}{:>8}{:>6}\n{:<24}{:>8}{:>8}{:>8}{:>5}%\n",
            "Filesystem",
            "Size",
            "Used",
            "Avail",
            "Use%",
            source,
            format::human(st.total_bytes),
            format::human(used),
            format::human(st.avail_bytes),
            pct
        );
        out.write_all(text.as_bytes()).map_err(|e| io_fail(CMD, e))
    }
}
