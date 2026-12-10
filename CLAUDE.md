# Pent

Pent runs a program with almost no access. When the program needs more,
pent asks while it runs, and it keeps each answer as a rule for the next
run. Linux only, no root, no capability. License: MIT.

- **The design:** `docs/design/pent.md`.
- **The claims and their tests:** `docs/security/`; the fuzz, mutation and
  other test records: `docs/testing/`. When the code changes, change these
  documents with it, so that each claim keeps a true test.
- **Do not add code for another platform.**
- **No program is special.** Do not add a guard for git or another tool.
  Only the files of pent and the guard list outside the workspace are
  special.

## Crates

```
pent          the CLI: run, monitor, allow, deny, skip, questions, denials,
              rules, config, check, daemon (pentd)
pent-rules    the rules, the rule files, the classes, the guard list, the
              protocols of pentd.sock and agent.sock, psl
pent-settings pent.toml (PentConfig), the rule store
pent-sandbox  namespaces, Landlock, FUSE, the seccomp supervisor
pent-proxy    DNS server, SOCKS5 and HTTP CONNECT proxy
```

`fuzz/` holds the fuzz targets of all crates. devkit (from the flake input
`rust-scaffolding`, `nix develop`) runs them and the mutants, with the
values of `devkit.sh`. Its state is in `~/.fuzz/pent` and
`~/.mutants/pent`, not in git.

```
pent          →  pent-sandbox, pent-proxy, pent-settings, pent-rules
pent-sandbox  →  pent-settings, pent-rules
pent-proxy    →  pent-settings, pent-rules
pent-settings →  pent-rules
```

## Rust rules

All code must obey these rules before a commit.

- **Types.** Use the strongest type (`SocketAddr`, `PathBuf`, `Duration`).
  Use a newtype for a constrained primitive. Use an enum, not a `bool`
  parameter, in a public function.
- **Errors.** Use a `thiserror` enum for each domain, never `String`, in a
  public API. Handle each `Result` and `Option`. Use `?`. A `let _ =` needs
  a comment that says why.
- **No panic in library code** (`pent-rules`, `pent-settings`,
  `pent-sandbox`, `pent-proxy`). No `unwrap()`, `expect()`, `todo!()`, `unimplemented!()` or
  `unreachable!()`, except in tests, and except `expect()` on a hardcoded
  literal with a comment that says why it cannot fail. Use `.get(i)`, not
  `slice[i]`. Use `checked_*`, `saturating_*` or `wrapping_*` arithmetic.
- **Unsafe.** Put a `// SAFETY:` comment directly above each `unsafe` block.
  Keep the unsafe surface small.
- **API.** Each `pub` item has a `///` comment. A function that returns
  `Result` has an `# Errors` section. Use `pub(crate)` for internals.
- **Lints.** No warnings (`-D warnings`). Fix each clippy lint; an
  `#[allow]` needs a comment that says why.
- **Size.** One concern in each file. A file has 500 lines or less
  (`make loc`, the pre-push hook and CI check it). A function has 100
  lines or less (`clippy::too_many_lines` is `deny`).
- **Tests.** The unit tests of `NAME.rs` go in `NAME/tests.rs`, or in
  `NAME/tests/mod.rs` with one file for each topic. An integration test
  that is too long for one file becomes `tests/NAME/main.rs` with topic
  files; `tests/common/` holds the shared helpers. No `unwrap()` on a path that a user
  sees: use `assert!` or a pattern match. A test that needs ambient state
  (a port, a binary, the network) skips with a message when the state is
  absent.

## Style

Write the documents, the comments, the commit messages and the text of the
interface in ASD-STE100 (Simplified Technical English).

## Linux invariants of the current code

Keep these facts true. `docs/security/linux-sandbox.md`,
`docs/security/fuse.md` and `docs/security/network.md` have the details and
the tests.

- **No privilege.** Pent needs only unprivileged user namespaces. Never add
  a step that needs `CAP_NET_ADMIN` or `setcap`.
- **The files** (`linux_fuse.rs`, `linux_graft.rs`). FUSE covers each area
  outside the base, and Landlock has one rule on each FUSE root. An answer
  grafts the real directory over the FUSE directory. A width that holds a
  sensitive location or a directory of pent is never one graft. The files of
  pent are hidden (`ENOENT`). The program runs in a nested user namespace,
  so it cannot remove a graft or a FUSE mount.
- **The proxy network.** The child unshares a user and a network namespace
  and brings up `lo`. In `pre_exec` it makes the proxy listeners
  (`127.0.0.1:3128` for SOCKS5 and HTTP CONNECT, `[::1]:3128` when IPv6
  works, `127.0.0.1:53` for DNS) and sends them to the parent with
  `SCM_RIGHTS` (`linux_fdpass.rs`). The parent serves them and connects
  upstream from the host network.
- **The resolver.** `/etc/resolv.conf` in the child names only `127.0.0.1`.
  When it is a link into `/run` (`systemd-resolved`), the parent reads the
  chain (`resolv_link_target`, at most eight links), and the child makes the
  target inside its tmpfs (`resolv_bind`). See NET-5.
- **The loopback of the host** (`linux_loopback.rs`). The supervisor traps
  `connect(2)` to a loopback address. The child listens on the port: the
  call stays in its namespace. The policy opens the port: the supervisor
  connects on the host and gives the socket with
  `SECCOMP_IOCTL_NOTIF_ADDFD`. Else the call stays in the namespace, where
  nothing listens. The proxy never connects to its own listeners.
- **Private `/tmp`, `/var/tmp` and `/run`** (`PRIVATE_DIRS`). Pent binds back
  only the paths that the session needs, each path itself and never a parent
  (`bind_back_paths`), from an `O_PATH` descriptor that the child opens
  before the tmpfs hides the source. `ESCAPE_SOCKETS`, `RESOLVER_SOCKETS` and
  `HOME_AGENT_SOCKETS` are data in one place (`pent-rules/src/class.rs`).
- **The PID namespace** with its own `proc`, where the kernel gives the mount
  (`proc_isolation`). Where it does not (a container), pent runs without it
  and says so: never fail a run for this, and never lose the protection in
  silence. The `pre_exec` hook forks twice (`fork_pid_namespace`), so the
  command is never PID 1.
- **Unix sockets** (`linux_unixconn.rs`). The supervisor controls
  `connect(2)`, `sendto(2)`, `sendmsg(2)` and `sendmmsg(2)`. It takes the
  family from the socket (`pidfd_getfd(2)` and `SO_DOMAIN`), never from the
  `sockaddr`. On an `AF_UNIX` socket it never answers `CONTINUE`: it reads
  the address one time and performs the call itself. The child hands over
  the seccomp listener with `pidfd_getfd(2)`, not with `SCM_RIGHTS`.
