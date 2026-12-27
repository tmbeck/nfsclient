# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Breaking:** the program, package and library crate are now called
  `nfsclient` instead of `nfsc`, as the README has said since 1.3.1. Scripts
  that run `nfsc` and code that uses `nfsc::` need the new name. Error
  messages start with `nfsclient:`, release archives are named
  `nfsclient-*.tar.gz`, and shell history moves to
  `$XDG_STATE_HOME/nfsclient/history` (the old history file is not read).
  The `NFSC_*` environment variables and the `.nfsc-part` suffix of partial
  transfers keep their names, so existing settings and resumable files work.

- Shell: `mv`, `cat` and `ls` take several paths, so `mv *.txt dir` works.
  - `mv` needs an existing directory as the last argument when there are several
    sources or a wildcard. As with GNU `mv`, two sources of the same name do not
    replace each other, and moving a file onto itself is an error.
  - `ls` shows files first, in one listing, and then each directory. `ls *.txt`
    now prints columns instead of one name per line.
  - `mv` and `cat` now read options: a name that starts with `-` needs `--`
    before it.
- Shell: every option has a long form, in every command that has options:
  `ls --long`, `rm --recursive`, `ln --symbolic`,
  `du --summarize --human-readable`. Tab completes them. An unknown one is
  reported by name.
- Shell: a command with several paths goes on after one that fails, and fails at
  the end, as POSIX asks. This is new for `rm`, `rmdir`, `mkdir`, `stat`,
  `chmod`, `chown` and `du`, and for the matches of one wildcard in `sum`. `get`
  and `put` still need `-k`. A wildcard without a match stops the command
  before it does anything; before, `rm a z*` removed `a` first.
- Shell: every command that takes paths reads `--` as the end of the options and
  rejects options it does not know. Before, `mkdir -- x` made a directory
  called `--`.

### Fixed

- Shell: `get a/f b/f dir` and `put a/f b/f dir` no longer replace the first
  file with the second. The second is an error, also inside trees with `-r`.
- Shell: `mv`, `put` and `ln` fail if the destination ends in `/` and is not a
  directory. Before, `mv f missing/` renamed `f` to `missing`. A directory can
  still be moved to a new name written that way.
- README: the rows for `get` and `put` list all their options.
- README: the command table lists `sum`, `du` and `rm -r`.
- Shell: quoting or escaping `*` and `?` now keeps them from being wildcards, as
  in sh. Before, `rm 'a*b'` removed every file that matched `a*b`, not only the
  file with that name. A line that quotes a wildcard and expects matches needs
  the wildcard outside the quotes: `"my photos/"*.jpg`.
- Shell: `cat`, `chmod`, `chown`, `rmdir`, `cd`, `lcd` and `df` now expand
  unquoted `*` and `?`, as `ls`, `stat`, `rm`, `get`, `put`, `sum` and `du`
  already did, and so do the sources of `mv`. `mkdir`, `ln` and destinations
  take names as typed.
- Shell: Tab completion offers names that contain `*` or `?`, escaped.

## [1.3.2] - 2026-12-07

### Changed

- Updated dependencies via `cargo update` (including `clap` 4.6.10, `sha2` 0.11.3, and replacing yanked `pin-project-lite` 0.2.17).
- Refined GitHub Actions workflows: scoped `CI` triggers to `main` pushes and PRs with concurrency, switched `Release` tag triggers to `x.y.z`, and added tag-to-`Cargo.toml` version verification.

## [1.3.1] - 2026-11-23

### Changed

- Updated `README.md` to reference `nfsclient` instead of `nfsc`.

## [1.3.0] - 2026-11-14

### Changed

- Migrated toolchain and MSRV to Rust 1.100.0, with pinned `rust-toolchain.toml`.
- Updated dependencies (`sha2` 0.11.1, `const-oid` 0.10.3, `bumpalo` 3.20.4).
- Cleaned up clippy warnings under Rust 1.100.0 (adopted let-chains in test fakes).
- Updated GitHub Actions CI and release workflows for Rust 1.100.0.
- Sanitized repository for public release (removed private paths and host-specific infrastructure notes).

## [1.2.1] - 2026-11-10

### Added

- `put` is atomic: uploads go to `NAME.nfsc-part` on the server and are
  renamed over `NAME` on success. `put -c` resumes the remote part after
  comparing the whole uploaded prefix with the local file, so a hole left by
  a failed pipelined write is caught. `put -V` re-reads and compares SHA-256.
- `get -p` / `--preserve` keeps the server's mode bits.
- Connecting retries while the server is down or rebooting: the whole
  version negotiation is repeated under one retry budget, and "version not
  offered" answers still fall through immediately.
- `Connected::fs` is `Box<dyn Filesystem + Send>`.
- In-process fake NFSv4.0/4.1/4.2 server with fault injection (DELAY, GRACE,
  reboot with grace period, BADSESSION, STALE_CLIENTID, lease expiry, lost
  and truncated replies, knfsd-like and fully caching reply caches) and a
  55-test backend suite; `tests/connect_retry.rs`.
- Chaos proxy (resets, half-closes, stalls, latency, bandwidth caps,
  refused connections) and a live soak suite (`just soak [MiB]`): 1 GiB
  reads and writes over NFSv3 and NFSv4.0/4.1/4.2, CLI `get -cV`, and
  SIGINT-then-resume, verified byte for byte against kernel nfsd and
  nfs-ganesha.

### Changed

- `get` applies the local umask to downloaded files and directories (like
  `cp`); use `-p` for the previous behaviour.
- NFSv4 reconnects keep client state: the client verifier is fixed for the
  life of a connection, NFSv4.1+ keeps its session on a new TCP connection
  (BIND_CONN_TO_SESSION when asked), and NFSv4.0 renews its client ID, so
  the server keeps open files.
- Retry notices print above progress bars instead of through them, and
  repeats are thinned.
- `get -r` syncs each directory once instead of after every file.

### Fixed

- NFSv4.1: a lost reply no longer leaves its slot's sequence id stale. The
  slot is probed before reuse, so the server never replays a different
  request's reply (which could return data from another offset) or answers
  RETRY_UNCACHED_REP.
- NFSv4.0: a lease expiry or reconnect that loses client state no longer
  loops on EXPIRED until the retry budget runs out; the file is reopened for
  a fresh stateid.
- `get -c` no longer resumes onto an all-zero tail or an older file kept in
  place, which could join two versions of a file.
- NFSv4 setup waits for DELAY/GRACE honour Ctrl-C and `--retry-time 0`.
- NFSv4.1: a COMPOUND reply whose results do not match the request (a
  server replaying another request's reply) is rejected and the slot is
  re-synchronised, instead of being taken as success; a lost reply to the
  client's own slot probe keeps the slot uncertain.
- testenv: kernel nfsd serves NFSv4 on Linux 7.2 (a tmpfs `fsid=0`
  pseudo-root with bind mounts, and `nfsdcld`).

## [1.2.0] - 2026-11-10

### Added

- Retry policy (`RpcOptions::retry`, `RetryPolicy`): failed calls are
  retried with jittered exponential backoff for up to 5 minutes per
  operation (`--retry-time SECS`, `NFSC_RETRY_TIME`; 0 disables). Covers
  refused or dropped connections (nfsd/NAS restart), timeouts, NFSv3
  JUKEBOX and NFSv4 DELAY/GRACE, and NFSv4 session/clientid recovery.
  Idempotent calls retry on any transient error; non-idempotent ones
  (CREATE, REMOVE, RENAME, ...) only when the server certainly did not run
  them. Retries are reported on stderr, Ctrl-C cancels a backoff wait, and
  an exhausted budget fails with `Error::GaveUp`.
- `sum [-a sha256|sha512]`: checksum remote files like `sha256sum`.
- `get -V` / `--verify`: hash the download as it is written, re-read the
  remote file and compare before renaming into place.
- `get -c` compares the last 1 MiB before the resume point with the server
  and refuses to resume onto mismatching data.
- `get` takes several remotes (`get a b c dir/`); `put` expands local globs,
  takes several files, and gains `-k` and `-n`.
- `rm -r` (no symlink following, loop and cwd protection) and
  `du [-s] [-h]`.
- `NFSC_*` environment defaults for the global options (`NFSC_UID`,
  `NFSC_TIMEOUT`, `NFSC_PROTO`, `NFSC_VERS`, ...); the command line wins.
- In-process fake NFSv3/MOUNT/portmap server with fault injection, and an
  integration suite covering JUKEBOX, restarts, drops, short reads, verifier
  changes, >4 GiB offsets and READDIR fallbacks.
- `get -k` / `--keep-going`: `get -r` and glob gets continue past per-file
  errors, print a summary of failures, and exit non-zero.
- `get -n` / `--no-clobber`: skip files that already exist locally.
- `Error::is_retryable()` classifies transient failures (timeouts, dropped
  connections, JUKEBOX/DELAY, GRACE).
- CI: MSRV (1.85), macOS, `cargo doc -D warnings`, `cargo-deny`, Dependabot,
  and a tag-triggered release workflow building glibc and musl binaries.

### Changed

- `get` downloads into `NAME.nfsc-part` and renames on success. A failed
  download no longer leaves a truncated file under the final name or
  truncates an existing one; `get -c` resumes from the `.part` file.
- `get -r` restores directory modes (minus setuid/setgid/sticky) and mtimes.
- Local write errors (disk full, quota, permission, read-only) are reported
  in plain words.
- A closed stdout pipe (`cat x | head`) ends quietly with status 141.
- The read pipeline returns to pipelined mode after a fallback instead of
  staying one-request-at-a-time for the rest of the file, and reports the
  original error when the fallback also fails.
- NFSv4 grace-period wait follows the server lease (2x, 30s–300s); setup
  (SETCLIENTID, EXCHANGE_ID, CREATE_SESSION) retries DELAY/GRACE.
- NFSv4.1 recovers a lost session with CREATE_SESSION on the existing
  clientid, keeping open state.
- NFS port falls back to 2049 when portmap is unreachable; mountd lookup
  tries the other transport; `-v auto` reports the error from the version
  that got furthest.

### Fixed

- A read that returns no data before EOF is retried and then an error, never
  a silent short transfer (also for `cat` and `get x -`, which read without
  a known length).
- Decoded XDR arrays bound their preallocation in bytes; a hostile count can
  no longer force a huge allocation.
- Replies already received are kept when the connection drops.
- The privileged-port flag is updated after a reconnect, so the setcap hint
  still appears for `secure` exports.
- NFSv4.0 open-owner seqid is not advanced on errors excluded by RFC 7530
  §9.1.7; BAD_SEQID recovers with a new open-owner.
- NFSv4 OPEN_CONFIRM failure no longer leaks an open; `OPEN_DELEGATE_NONE_EXT`
  (4.1) is decoded; 4.0 lease renewal is tracked only for renewing ops; an
  internal "no free slot" error no longer forces a reconnect.
- NFSv3: FSINFO failure falls back to default sizes; transfer size is
  clamped to rtmax/wtmax; READ replies with count > data are rejected;
  READDIRPLUS falls back to READDIR on TOOSMALL.
- NFSv2 normalizes the mount path like v3.
- Three rustdoc warnings.
- testenv: the kernel nfsd container starts nfsd with `rpc.nfsd` so NFS is
  registered with the portmapper (Linux 7.2 no longer registers it when nfsd
  is started through `/proc`).

## [1.0.0] - 2026-11-09

First release.

### Added

- `nfsc exports` (MOUNT EXPORT, like `showmount -e`) and `nfsc rpcinfo`
  (portmap DUMP, like `rpcinfo -p`).
- `nfsc shell` with an interactive REPL, `-c 'cmd; cmd'` scripts, and piped
  scripts on stdin. Targets are `host:/path` or `nfs://host[:port]/path`.
- Shell commands: `ls [-l]`, `dir`, `cd`, `pwd`, `lcd`, `stat`, `get [-r]`,
  `put [-r]`, `cat`, `mkdir`, `rm`, `rmdir`, `mv`, `ln [-s]`, `chmod`,
  `chown`, `df`, `help`, `exit`, `quit`.
- Resumable transfers with `get -c` and `put -c`, and the remote mtime
  applied on `get`.
- Progress bars on stderr when it is a terminal (rate, ETA). `get -r` and
  `put -r` pre-scan the tree and add a totals bar (files and bytes), then
  print a summary.
- Ctrl-C interrupts a running transfer. Tab completion in the interactive shell.
- NFSv2, NFSv3, and NFSv4.0, 4.1 and 4.2, with `-v auto|2|3|4|4.0|4.1|4.2`
  (`auto` tries 4.2, 4.1, 4.0, 3, then 2).
- TCP and UDP transports (`--proto`), with a per-reply timeout (`--timeout`).
  NFSv4 uses TCP.
- Source-port selection (`--port-mode auto|priv|unpriv`) for `secure` exports.
- AUTH_NONE and AUTH_SYS credentials, with `--uid`, `--gid` and `--gids`.
- `--nfs-port` and `--mount-port` to skip portmap lookups.
- Pipelined bulk READ/WRITE (`Filesystem::read_stream` / `write_stream`) for
  NFSv3 and NFSv4.x: several requests in flight, UNSTABLE writes with COMMIT
  and write-verifier checking, and multiple NFSv4.1+ session slots.
- A library crate (`nfsc`): `fs::connect` with version negotiation, and the
  version-agnostic `fs::Filesystem` trait implemented for v2, v3 and v4.
- Live test suites gated by environment variables, a podman-based test
  environment in `testenv/`, and `testenv/run-live.sh` to run them.

### Security

- AUTH_SYS sends the identity the client claims. Servers do not verify it.
  RPCSEC_GSS and Kerberos are not implemented.
- Downloads treat the server as untrusted: server-supplied names that are
  empty, `.`, `..`, or contain `/` or NUL are skipped; `get -r` detects
  directory cycles and limits depth; local symlinks inside a downloaded tree
  are not followed; setuid/setgid/sticky bits are stripped from downloaded
  files; names, owners and errors from the server are escaped before printing.
- Decoders bound every length prefix and directory listing size, and are
  fuzz-tested against random and truncated input.

### Known limitations

- No NLM or NFSv4 locking, no delegation callbacks, no pNFS.
- NFSv2 is tested only against an in-process fake server.
- UDP and NFSv2 transfers are not pipelined.
- Downloaded file modes are taken from the server (minus setuid/setgid/sticky)
  without applying the local umask.

[Unreleased]: https://github.com/tmbeck/nfsclient/compare/1.3.2...HEAD
[1.3.2]: https://github.com/tmbeck/nfsclient/compare/v1.3.1...1.3.2
[1.3.1]: https://github.com/tmbeck/nfsclient/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/tmbeck/nfsclient/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/tmbeck/nfsclient/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/tmbeck/nfsclient/compare/v1.0.0...v1.2.0
[1.0.0]: https://github.com/tmbeck/nfsclient/releases/tag/v1.0.0
