//! Offline checks of the `nfsclient` command line: argument parsing, target errors,
//! and `-c` validation that happens before any connection is attempted.
//! Nothing here touches the network.

use std::process::{Command, Output};

fn nfsclient(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nfsclient"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run nfsclient: {e}"))
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn exactly_three_subcommands() {
    let out = nfsclient(&["--help"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let commands: Vec<&str> = text
        .lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| l.starts_with("  "))
        .filter_map(|l| l.split_whitespace().next())
        .filter(|c| *c != "help")
        .collect();
    assert_eq!(commands, ["shell", "exports", "rpcinfo"], "{text}");
}

#[test]
fn shell_help_documents_the_version_and_port_flags() {
    let out = nfsclient(&["shell", "--help"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--nfs-version"), "{text}");
    assert!(
        text.contains("get [-rcknpV]")
            && text.contains("put [-rcknV]")
            && text.contains("sum [-a alg]"),
        "shell commands listed: {text}"
    );
    assert!(
        text.contains("nfsclient --help"),
        "breadcrumb to global options: {text}"
    );
    let top = String::from_utf8_lossy(&nfsclient(&["--help"]).stdout).into_owned();
    assert!(
        top.contains("--nfs-port") && top.contains("--mount-port"),
        "{top}"
    );
    assert!(
        top.len() < 1500,
        "top-level help stays short: {} bytes",
        top.len()
    );
}

#[test]
fn nfs_version_values_are_checked_by_the_parser() {
    // Rejected before any connection is attempted.
    for bad in ["5", "4.3", "1"] {
        let out = nfsclient(&["shell", "nas:/export", "-v", bad]);
        assert!(!out.status.success(), "-v {bad} should be rejected");
        assert!(stderr(&out).contains("invalid value"), "{}", stderr(&out));
    }
}

#[test]
fn malformed_targets_fail_with_a_message() {
    let out = nfsclient(&["shell", "nas"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("expected nfs://host[:port]/path or host:/path"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn unknown_commands_in_c_are_rejected_before_connecting() {
    // 203.0.113.0/24 is documentation space; the run must not get that far.
    let out = nfsclient(&["shell", "nfs://203.0.113.1/export", "-c", "ls; frobnicate"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "nfsclient: unknown command 'frobnicate' (try help)\n"
    );
}

#[test]
fn unterminated_quote_in_c_is_rejected_before_connecting() {
    let out = nfsclient(&["shell", "nfs://203.0.113.1/export", "-c", "ls 'oops"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "nfsclient: unterminated single quote\n");
}

#[test]
fn conflicting_ports_are_an_error() {
    let out = nfsclient(&[
        "shell",
        "nfs://203.0.113.1:2049/export",
        "--nfs-port",
        "2050",
        "-c",
        "pwd",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        stderr(&out),
        "nfsclient: conflicting ports: 2049 in the target and 2050 from --nfs-port\n"
    );
}

#[test]
fn port_flags_reject_zero() {
    let out = nfsclient(&["--nfs-port", "0", "exports", "nas"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("invalid value"), "{}", stderr(&out));
}

#[test]
fn global_options_read_nfsc_environment_variables() {
    let top = String::from_utf8_lossy(&nfsclient(&["--help"]).stdout).into_owned();
    assert!(
        top.contains("NFSC_UID") && top.contains("NFSC_TIMEOUT"),
        "{top}"
    );
    for (var, bad) in [
        ("NFSC_TIMEOUT", "0"),
        ("NFSC_UID", "root"),
        ("NFSC_PROTO", "sctp"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_nfsclient"))
            .args(["rpcinfo", "nas"])
            .env(var, bad)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{var}={bad} is a usage error");
        assert!(stderr(&out).contains("invalid value"), "{}", stderr(&out));
    }
}

#[test]
fn version_flag_prints_the_package_version() {
    let out = nfsclient(&["--version"]);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("nfsclient {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn help_documents_exit_status_and_interactive_keys() {
    let top = String::from_utf8_lossy(&nfsclient(&["--help"]).stdout).into_owned();
    assert!(top.contains("Exit status"), "{top}");
    let shell = String::from_utf8_lossy(&nfsclient(&["shell", "--help"]).stdout).into_owned();
    assert!(shell.contains("130"), "{shell}");
    assert!(shell.contains("Ctrl-C"), "{shell}");
    assert!(shell.contains("Tab"), "{shell}");
}
