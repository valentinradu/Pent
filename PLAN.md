# Plan: the new pent

**Cursor: step 10.4 (the release), the last step of phase 10.** Steps with `[x]` are done. Work on the branch `next`,
one commit for each step, and move this cursor when a step is done.

**The way of work.** One commit for each step. Then the user runs
`/code-review origin/main..HEAD`, and each finding gets a fix in one more
commit. Push only when the user approves that push. Each new test gets a
mutation check: `devkit mutate --in-diff` when the user asks for a run,
else one mutation by hand (`docs/testing/mutation.md`). Run a fuzz target
(`devkit fuzz`) only when the user asks. When the protocol or a parser changes, mark the
fuzz record as stale in the documents and say so.

This plan builds the design in `docs/design/pent.md`. Each step names its
goal, the main files, and the condition for "done". A step is done only
when all of these are true:

- `cargo clippy --workspace --all-targets -- -D warnings` and
  `cargo test --workspace` pass, and the new tests of the step pass.
- `docs/security/` names each security claim of the step, with its test.
  A new area gets a new report; a changed area changes its report.
- `docs/testing/` names each new fuzz target and its run. A step that adds
  a parser of untrusted text adds its fuzz target and runs it.
- The step goes in the same commit as its documents, so the documents
  always describe the code of `next`.

**Branch.** The work goes on the branch `next`. Each step is one commit or
more. `main` stays at 0.2.x until phase 10, and then `next` merges as
version 0.3.0. Between phase 3 and phase 9, `pent run` on `next` has
questions for some kinds of access and not yet for others, so it is not
ready for users.

## Phase 1: the rules and the protocol

- [x] **1.1 The rule model.** A `Rule` has a kind (list, read, write, exec,
  domain, Unix socket, localhost port), a width, a decision (allow or deny),
  a source (human or model) and a date. A `Key` is the file name of the root
  program. A function answers "does a rule of this key cover this access?".
  - Files: a new module in `pent-profile` (the crate gets a new name in
    step 9.2).
  - Done: unit tests for each kind and each width, also a wildcard domain
    at a public suffix.
- [x] **1.2 The rule files.** One TOML file for each key in
  `~/.local/state/pent/rules/`, written atomically with mode `0600`
  (`write_atomic_private`). Unknown keys are an error that names the key.
  A change holds a lock on the key, reads the file again, and keeps the
  comments of the user (`toml_edit`). Pent reads only a regular file of at
  most 4 MiB, without a link.
  - Files: `pent-profile/src/rule_file.rs`, `pent-settings/src/store.rs`.
  - Done: tests for a round trip, a hand edit, a bad file, a symbolic link
    at the path, a FIFO, parallel changes and the comments; the fuzz target
    `rule_file`; `docs/security/rules.md`.
- [x] **1.3 The classes and the width menu.** The sensitive class comes from
  the guard list, `ESCAPE_SOCKETS`, `HOME_AGENT_SOCKETS` and
  `CONTROL_PORTS`, kept as data in one place. The pent class covers
  `~/.config/pent`, `~/.local/state/pent` and `~/.local/share/pent`. The
  width menu for an access: the exact path, the parent directory, a
  subtree, a domain wildcard (stopped by `psl.rs`). A sensitive access gets
  only the exact path.
  - Files: `pent-profile/src/class.rs`. The socket lists move there from
    `pent-sandbox/src/linux.rs`.
  - Done: unit tests for each class and each menu; CL-1 to CL-8 in
    `docs/security/rules.md`.
- [x] **1.4 The protocol.** The types `Question`, `Answer`, `Event` and
  `Hold`, with a JSON lines codec and a version number.
  - Files: `pent-profile/src/protocol.rs`; serde forms with checks for the
    rule types.
  - Done: round-trip tests; the fuzz target `protocol_line`;
    `docs/security/protocol.md`.

## Phase 2: pentd and its clients

- [x] **2.1 pentd.** One instance for each user (`flock` on
  `$XDG_RUNTIME_DIR/pent/pentd.lock`). `pentd.sock` with mode `0600` and a
  check of `SO_PEERCRED`. A hold is a live connection. pentd stops a few
  seconds after the last hold. `pent daemon` runs it in the foreground.
  `pent run` starts it when it does not run. A systemd user unit with
  socket activation (`LISTEN_FDS`) goes into `packaging/`.
  - Files: `pent/src/daemon/`, `pent-settings/src/runtime.rs`,
    `packaging/systemd/`. The runtime directory falls back to
    `/tmp/pent-<uid>` without `XDG_RUNTIME_DIR`.
  - Done: tests for the three ways to start, for two starts at the same
    time, and for a crash of a holder; `docs/security/pentd.md`.
- [x] **2.2 The queue.** A question waits for an answer, for its deadline
  (file, Unix socket and port 120 s; proxy 20 s; DNS about 4 s), or for the
  end of its session. Questions inside one width share one answer. pentd is
  the only writer of the rules. A late answer becomes a rule for the next
  run. If pentd fails, a waiting access gets the error of a refusal.
  - Files: `pent/src/daemon/queue.rs`, `hub.rs`, `client.rs`; the messages
    `Verdict`, `Watch` and `Rejected` in the protocol.
  - Done: tests for each deadline, for the grouping and for a late answer;
    QU-1 to QU-10 in `docs/security/pentd.md`.
- [x] **2.3 The notification hook.** pentd runs `[notify] command` with
  `PENT_PENDING`, one time for each burst of questions.
  - Files: `pent/src/daemon/notify.rs`; `[notify]` in `pent-settings`.
  - Done: a test with a command that writes its environment to a file;
    NH-1 to NH-4 in `docs/security/pentd.md`.
- [x] **2.4 The CLI clients.** `pent allow ID`, `pent deny ID`,
  `pent questions`, `pent denials [SESSION]`, `pent rules list`,
  `pent rules show KEY` and `pent rules forget KEY [RULE]`. pentd keeps the
  refusals in memory; no client starts pentd.
  - Files: `pent/src/commands/answer.rs`, `rules.rs`,
    `pent/src/daemon/call.rs`, `denials.rs`; the messages `Questions`,
    `Denials`, `Denial`, `Forget`, `Forgotten` and `End` in the protocol.
  - Done: end-to-end tests against a pentd in a temporary
    `XDG_RUNTIME_DIR`; CC-1 to CC-7 in `docs/security/pentd.md`.
- [x] **2.5 `pent monitor`.** A terminal screen: the questions grouped by
  root program and by width, the keys allow, deny, width, scope and
  details, and the warning of a sensitive question.
  - Done: tests of the model of the screen; a manual check on a real
    terminal (2026-11-23, with few questions: no real run asks yet).
  - Files: `pent/src/monitor/` (model, view, loop); the event stream in
    `daemon/hub.rs` and `daemon/denials.rs`; the messages `Session` and
    `EventsDropped`; ES-1 to ES-5 and MO-1 to MO-6 in
    `docs/security/pentd.md`.
  - Decisions (2026-11-23):
    - The screen uses `ratatui` with `crossterm`. The tests draw the model
      on the test backend of `ratatui`.
    - The layout: a list of the questions, grouped by root program, and
      below it the details of the selected question with its width menu
      and its scope. Tab switches to a tab of events, with a filter by
      session and by kind.
    - The events: pentd keeps the last 256 events of each session, next
      to the refusals. `Watch` sends them after the open questions. New
      events go to each watcher in one batch every 200 ms. A watcher that
      falls behind loses events, and pentd sends `EventsDropped { count }`,
      so a loss is never silent. pentd never drops a question or a
      verdict. Until phase 3, only the tests send events.
    - pentd tells the watchers each start and end of a session (its code,
      key and command), so the monitor can name the session of an event.
    - pentd still does not tell a session its own code: step 6.1 decides
      that with `agent.sock`.
    - A third tab shows the saved rules of each key, as
      `pent rules show`. The monitor reads the rule files itself, again
      when the tab opens and after each answer with `remember`. The tab
      only shows the rules; it does not forget one.

## Phase 3: questions for the network, sockets and ports

The supervisor and the proxy exist, so this phase changes their decisions,
not their structure.

- [x] **3.1 The rules in `pent run`.** `pent run` reads the rules of its key
  at the start and asks pentd for each access that no rule answers. It no
  longer reads profiles, and it no longer needs a trusted profile to start.
  - `pent run` sends an `Event` for each decision, so `pent denials`
    shows the refusals of a real run. Add an end-to-end test with a real
    `pent run` (step 2.4 tests the list only with a fake session).
  - Files: `pent/src/commands/decide.rs` (the chain, the flags, the
    grants), `run.rs`; `RuleSet::whole_allows`;
    `Classifier::subtree_holds_guard`; the events and the flush in
    `daemon/client.rs`; `docs/security/run.md` (RN-1 to RN-12).
  - Decisions (2026-11-23):
    - A refusal with no rule and no question has the cause
      `DecidedBy::Base` (layer 1 of the chain). The fuzz record of
      `protocol_line` is stale.
    - Until each hook asks, the rules go into the static layers at the
      start, and they fail closed: an allow rule with a deny rule inside
      its width, an exact rule on a directory, a rule on a file of pent and
      a subtree over a sensitive path stay out, with a warning.
    - Step 3.1 builds the chain of deciders and its tests. Steps 3.2 to
      3.4 connect each hook to it.
    - The tests of `pent run` use rule files (`install_rules`). The round
      trip `pent watch` → `pent trust` → `pent run` goes.
    - `--key NAME` replaces `--profile NAME`. A flag wins over a rule,
      because the user gives it for this run.
- [x] **3.2 The proxy.** A CONNECT or a SOCKS request for a name with no rule
  waits for an answer (20 s).
  - Files: `pent-proxy/src/proxy.rs`, `server.rs`; the trait
    `DomainDecider` in `pent-proxy/src/lib.rs`; `ProxyDecider` and the
    hook decisions in `pent/src/commands/decide.rs`; RN-15 to RN-17 in
    `docs/security/run.md`.
  - Decisions (2026-11-23):
    - The list of the proxy (the flags and the whole rules) stays the fast
      path. Another name goes through the chain of deciders, also a TLS
      SNI or `Host` name that differs from the request.
    - The proxy keeps its own event for each connection. The event takes
      the cause of the hook decision, so `pent denials` names the
      question.
    - The tests that need a refusal with no wait use a deny rule; the
      tests of `pentd.rs` cover the question.
- [x] **3.3 DNS.** A query for a name with no rule waits for an answer.
  Nothing goes upstream before an "allow". `SERVFAIL` at about 4 s,
  `REFUSED` after a "deny". `NXDOMAIN` only for a name that does not exist.
  - Files: `pent-proxy/src/dns.rs`.
  - Done: a test proves that the upstream resolver gets no query before an
    "allow".
  - Files: `pent-proxy/src/dns.rs`; `DomainVerdict` and
    `SharedState::decide_domain` in `pent-proxy/src/lib.rs`; the kept
    verdicts in `pent/src/daemon/client.rs`; RN-18 and RN-19 in
    `docs/security/run.md`.
  - Decisions (2026-11-23):
    - Each refusal of DNS is `REFUSED`, also a refusal with no decider and
      a name that is not a valid host name: pent never says that a name
      does not exist.
    - The session keeps each verdict, also a late one, and the chain takes
      them, so the next try after a `SERVFAIL` gets the answer with no new
      question.
- [x] **3.4 Unix sockets and ports on localhost.** The supervisor holds the
  call and asks, in a worker thread (as `defer_connect` does), so one
  question does not stop the other calls. A refusal gives `EACCES` for a
  socket and `ECONNREFUSED` for a port. A sensitive socket or port goes
  only to the human.
  - Files: `linux_unixconn.rs`, `linux_loopback.rs`; `AccessDecider` in
    `pent-sandbox/src/config.rs`; `ask_unix`, `ask_port` and `defer_job`
    in `linux_watch.rs`; `SandboxDecider` in `pent/src/commands/decide.rs`;
    RN-20 to RN-25 in `docs/security/run.md`.
  - Decisions (2026-11-23):
    - `pent-sandbox` gets a blocking trait, `AccessDecider`. A worker
      thread of the supervisor calls it, and `pent run` waits on its
      runtime for the chain.
    - `--network blocked` asks no question for a socket or a port; this
      rule of step 3.5 comes now.
    - A resolver socket (`nscd`) never asks in the network namespace of
      the child: it reaches the network past the proxy, and glibc tries it
      on each lookup.
    - Only `connect(2)` asks; `sendto(2)` and `sendmsg(2)` keep the static
      list.
    - The tests of a static refusal keep pentd away (`block_pentd`) or use
      `--network blocked`; the tests of `pentd.rs` cover the questions.
- [x] **3.5 The network modes.** The default asks. `--network blocked`
  refuses each access with no question. `--network unrestricted` stays.
  - Files: `pent/src/cli.rs`, `pent/src/commands/run.rs`; RN-24 and RN-26
    in `docs/security/run.md`.
  - Decisions (2026-11-23):
    - The default is proxy mode, also with no domain rule.
    - `--network` takes only `blocked` and `unrestricted`: `proxy` is the
      default, and `localhost` has no place in the design.

## Phase 4: the base and the flags

- [x] **4.1 The base.** Add a private `/dev/shm`, read access to
  `/sys/devices/system/cpu` and to the limits of the own cgroup, and a mask
  over `/etc/machine-id`. A directory of `PATH` outside the system paths is
  no longer in the base.
  - Files: `pent-sandbox/src/linux.rs` (`PRIVATE_DIRS`, `TEMP_PATHS`,
    `SYSTEM_PATHS`, `SYS_READ_PATHS`, `cgroup_limit_files`,
    `MachineIdMask`, `base_path_dirs`), `lib.rs`; `HIDDEN_ROOTS` in
    `pent-settings/src/runtime.rs`; LS-4 to LS-6 in
    `docs/security/linux-sandbox.md`.
  - Done: tests for each item; Python `multiprocessing` works in the
    sandbox.
  - Decisions (2026-11-23):
    - The mask over `/etc/machine-id` is a random identifier for each run,
      read-only, in the format of systemd, so D-Bus clients keep working.
    - The cgroup gives only its limit files (`CGROUP_LIMIT_FILES`), of the
      own cgroup and of each parent, and only for cgroup v2.
      `cgroup.procs` stays closed.
    - The directory of the command itself (`binary_grant_dirs`) stays in
      the base until phase 5 makes exec ask.
- [x] **4.2 The flags.** `--workspace` / `-w [DIR]` gives read-write access
  to the directory for one run. Without it, the workspace is not in the
  base. `--read`, `--write`, `--execute`, `--allow`, `--unix-socket` and
  `--localhost` are answers in advance for one run and do not become
  rules. `--key NAME` replaces `--profile`.
  - Files: `pent/src/cli.rs`, `commands/run.rs` (`resolve_workspace`),
    `commands/decide.rs` (`FlagLists::workspace`), `error.rs`;
    `SandboxConfig::workspace` in `pent-sandbox/src/config.rs` and its uses
    in `linux.rs`; RN-27, RN-28 in `docs/security/run.md`, LS-7 in
    `docs/security/linux-sandbox.md`.
  - The other flags were answers in advance already (step 3.1), and
    `--key` came in step 3.1.
  - Decisions (2026-11-24):
    - `-w` takes its directory only after `=` (`-w=DIR`,
      `--workspace=DIR`), so `pent run -w cargo build` runs `cargo`.
    - `-w` gives list, read, write and exec. Exec goes when phase 5 makes
      exec ask.
    - `--data-dir` and `--traverse` are gone. `SandboxConfig` has no
      `data_dir`, and `workspace` is an `Option`.
    - The tests of `pent run` take `-w`, so they keep their meaning.

## Phase 5: files, with FUSE and grafts

This is the largest phase. The prototypes are in `docs/design/prototypes/`
(`fuse_graft.py`, `fuse_writes_exec.py`; run them with `python3 -I`), and
section 14 of the design has their results.

- [x] **5.1 The FUSE server.** In Rust, in `pent-sandbox`, mounted by the
  helper in the user namespace of the session. It answers `INIT` with
  `FUSE_PARALLEL_DIROPS`, handles each request in its own task, and
  implements lookup, getattr, open, read, create, write, rename, mkdir,
  unlink, rmdir, setattr, readdir and release. First decide: our own
  protocol code, or the `fuser` crate with a mount that pent makes itself.
  - Done: tests of each operation against a temporary tree.
  - Files: `pent-sandbox/src/linux_fuse.rs` (`mount_fuse`, `serve`,
    `FuseTree`, `Tree`); `write_proc_file` in `linux.rs` is now
    `pub(crate)`; `--device /dev/fuse` in `.github/workflows/ci.yml` and
    `e2e/Dockerfile`; FU-1 to FU-8 in `docs/security/fuse.md`.
  - The server also implements readlink, access, statfs, fsync, flush,
    opendir and releasedir, because programs use them on each tree.
  - Decisions (2026-11-25):
    - The crate `fuser` 0.19 with `Session::from_fd`. Pent makes the mount
      itself (`mount_fuse`), with no `fusermount` and no libfuse. Pent has
      no FUSE parser of its own, so no fuzz target.
    - The child mounts in its user namespace and sends the `/dev/fuse`
      descriptor to the parent with `SCM_RIGHTS`. The parent serves it,
      with one thread for each request.
  - A fact for step 5.2: the kernel makes the root inode with UID 0, so it
    refuses each write in the root until the first `GETATTR` of the root
    (FU-8). The helper must `stat` the mount root after the parent serves.
- [x] **5.2 The graft helper.** It keeps the capabilities of the session.
  It opens an `O_PATH` descriptor of each area before FUSE covers it, and
  it makes a graft with `open_tree`, `mount_setattr` and `move_mount`. The
  program runs in a nested user namespace. It mounts each FUSE tree with
  `mount_fuse` and does one `stat` of each mount root after the parent
  serves it (FU-8).
  - Done: a graft during a run; the program cannot remove it (`EPERM`).
  - Files: `pent-sandbox/src/linux_graft.rs` (`FileAreasSetup`,
    `FileAreasChild::mount_all`, `FileAreas::graft`, `serve_grafts`);
    in `linux.rs` `fork_pid_namespace`, `supervise_outer`,
    `fork_graft_helper`, `enter_nested_userns`, the new place of the
    `chdir`, and `Spawned::files`; `send_with_fds` and `recv_with_fds` in
    `linux_fdpass.rs`; `SandboxConfig::file_areas`; GR-1 to GR-9 in
    `docs/security/fuse.md`.
  - Decisions (2026-11-25):
    - The helper is the stub of the PID namespace (one more fork without
      that namespace). It keeps no state: each request carries the source
      and the target of its area with `SCM_RIGHTS`.
    - The child sends the descriptors of each area to pent, which serves
      them in a thread that starts before the spawn. Thus the hook does
      the `stat` of FU-8 before `exec`, with no race.
    - The server reads the real tree through the source descriptor of the
      child, so it sees the mounts of the session (the masks of pent).
    - The nested user namespace comes only with FUSE areas; step 5.3 gives
      `pent run` its areas.
  - Facts for step 5.3: the Landlock step opens each path of its rules in
    the child after the FUSE mounts, so a rule on an area binds to the FUSE
    root. A working directory in an area needs the `chdir` after the FUSE
    mounts (GR-6).
- [x] **5.3 Landlock and the areas.** FUSE covers each area outside the
  base: the home directory, `/usr/local`, `/opt`, and the other directories
  of the root that the base does not name. Landlock gets one rule on each
  FUSE root.
  - Done: the rule covers a graft and a new inode after a rename.
  - Files: `fuse_areas_in`, `default_fuse_areas`, the rules of the FUSE
    roots and `AccessPolicy::for_fuse` in `pent-sandbox/src/linux.rs`;
    `AreaPolicy`, the path of each node, `symlink`, `mknod`, the xattr
    calls, `fallocate` and `lseek` in `linux_fuse.rs`; `FuseAreas` in
    `config.rs`; `fuser=error` in `pent/src/main.rs`; AR-1 to AR-8 in
    `docs/security/fuse.md`.
  - Decisions (2026-11-25):
    - The server applies the grants (the rules, the flags, `-w`), else
      `EACCES` with no question. The answers stay those of Landlock, so
      the security tests stay true; step 5.4 turns a refusal into a
      question.
    - The areas are the complement of the base, and the home directory.
    - The grants at the start go through FUSE; step 5.6 grafts them.
    - A run with FUSE areas has no overlay; phase 9 removes its code.
  - Facts for step 5.4: a listing is allowed wherever the traversal rule
    on `/` reaches; a temporary sibling of a file rule is refused; a
    device node gets `EPERM`, a hard link `EPERM`.
- [x] **5.4 The five kinds and the three classes.** See is free and true.
  List, read, write and exec ask. A refusal or a deadline gives `EACCES`.
  The files of pent give `ENOENT`. A sensitive location is served by FUSE
  and never grafted. A temporary sibling gets the answer of its target.
  - Done: tests for each row of the tables in sections 5.2 and 5.3 of the
    design, and for an atomic write of one file in a hidden directory.
  - Files: `Tree::require`, `sibling_candidates`, `FileContext` and the
    hidden names in `pent-sandbox/src/linux_fuse.rs`; `FilePolicy` and the
    `/proc` of the child in `linux_graft.rs`; `rights_in_area` in
    `linux.rs`; `AccessDecider::hidden` and `SandboxConfig::file_decider`
    in `config.rs`; `FsOp::List` in `pent-profile/src/event.rs`;
    `file_deadline` (`PENT_FILE_DEADLINE_MS`) and `Decider::hidden` in
    `pent/src/commands/decide.rs`; KC-1 to KC-9 in `docs/security/fuse.md`.
  - Decisions (2026-11-25):
    - The server asks the chain in the thread of the request. The file
      decider is apart from the decider of the sockets and the ports, so
      `--network blocked` does not stop the file questions.
    - `FsOp::List` is new; the fuzz record of `protocol_line` is stale.
    - Only a name that the program makes in this run is a temporary
      sibling.
    - A traversal-only rule above an area gives no listing in it.
    - In an area the chain applies each file rule, so `pent run` warns
      about a held-back file rule only outside the areas.
    - No answer makes a graft yet: step 5.6 grafts the rules and the
      answers together.
    - The tests set `PENT_FILE_DEADLINE_MS=300`: a refused file asks now,
      and nobody answers in most tests.
  - Facts for the next steps: `FileAreas` keeps the FUSE mounts alive,
    so it must drop when the child ends (5.6). A program can take the home
    from the password database (`curl` and `~/.ssh/known_hosts`), and the
    path asks.
- [x] **5.5 The negative cache.** A long validity time for a missing name,
  inotify on the real directories, and `FUSE_NOTIFY_INVAL_ENTRY` when a
  host process creates the file.
  - Done: a repeated probe makes no FUSE request; a file that the host
    creates becomes visible at once.
  - Files: `NEGATIVE_TTL`, `Watches`, `watch_loop`, `Tree::watch`,
    `Tree::events` and `Lookup` in `pent-sandbox/src/linux_fuse.rs`; NC-1
    to NC-3 in `docs/security/fuse.md`.
  - Decisions (2026-11-25): a negative entry lives one hour, and only
    while a watch of its directory holds. The server asks for
    `FUSE_HAS_EXPIRE_ONLY` and drops an entry with `expire_entry`, which
    keeps a graft below it; an old kernel gets `inval_entry`.
- [x] **5.6 The rules at the start.** `pent run` grafts each rule of its key
  before the program starts.
  - Files: `start_grafts`, `Grafter`, the four `GraftAccess` kinds and the
    new message of the helper in `pent-sandbox/src/linux_graft.rs`;
    `graft_answer` in `linux_fuse.rs`; `AccessDecider::may_graft` and
    `decide_target` in `config.rs`; `Decider::may_graft` and `target_of`
    in `pent/src/commands/decide.rs`; GS-1 to GS-5 in
    `docs/security/fuse.md`.
  - Decisions (2026-11-25):
    - The flags and `-w` become grafts too, not only the rules: each
      directory grant with the right to read files and to list.
    - The width of an answer becomes a graft too (design, section 3).
    - A graft has `MOUNT_ATTR_NOEXEC` unless its grant gives exec.
    - Pent sends the path of the area, and the helper finds the target
      itself: pent holds no descriptor of a FUSE root.
    - Without a decider, or without the classes of the user, no graft.
- [x] **5.7 The measurement.** Repeat the benchmark of 2026-11-21 (a cold
  and an incremental `cargo build`, 12 processes with 360,000 opens). The
  result must stay near native speed after the first answers.
  - Files: `e2e/bench-fuse.py`; the table in section 14 of
    `docs/design/pent.md`.
  - The result (2026-11-25): with the grafts, a cold build takes 23.8 s
    against 20.9 s natively, an incremental build and the opens stay at
    native speed. A width that FUSE serves alone takes 30.7 s for the
    opens against 0.66 s: one thread for each request is expensive. The
    machine had other work, so the numbers have noise; repeat on a quiet
    machine.

- [x] **5.8 The speed of FUSE alone.** A width that FUSE serves alone (no
  graft) took 30.7 s for 360,000 opens against 0.66 s natively (step 5.7):
  the server starts one thread for each request. A pool of worker threads
  that grows when no worker is idle keeps the property of step 5.1 (a slow
  request blocks no other request) with no start of a thread for each
  request.
  - Done: the test of the parallel lookups passes; the opens of FUSE alone
    get much faster in `e2e/bench-fuse.py`.
  - Files: `Pool`, `FuseTree::now`, the reading threads and `flush` in
    `pent-sandbox/src/linux_fuse.rs`; `Classes::is_pent_unlinked` in
    `pent/src/daemon/classes.rs`; `BENCH_ONLY`, `BENCH_PENT` and the CPU
    time in `e2e/bench-fuse.py`; FU-7 and KC-10 in `docs/security/fuse.md`.
  - The result: three to more than ten times faster, see section 14 of the
    design. Other work loaded the machine (a load of 17 to 58), so the
    numbers have noise; repeat on a quiet machine.

- [x] **5.9 FUSE passthrough.** With `FUSE_PASSTHROUGH` (Linux 6.9) the
  kernel reads and writes the real file itself. First probe whether an
  unprivileged FUSE server in a user namespace may register a backing
  file; the kernels before 7.x need `CAP_SYS_ADMIN` in the initial
  namespace.
  - Done: passthrough for each open where the kernel allows it, with a
    test; or a record of the refusal.
  - The result (2026-11-26, Linux 7.3): the kernel offers and negotiates
    `FUSE_PASSTHROUGH`, but `FUSE_DEV_IOC_BACKING_OPEN` gives `EPERM`; it
    needs `CAP_SYS_ADMIN` in the initial user namespace. Pent needs no
    privilege, so no passthrough. Section 14 of the design records it.
    Probe again when a kernel relaxes the check.
- [x] **5.10 A cache with invalidation.** inotify also watches the changes
  of the files in a watched directory, and the server drops the cache of
  exactly the changed inode. Then the page cache stays across opens
  (`FOPEN_KEEP_CACHE`), and a change of the host is still seen at once.
  - Done: a second read of a file makes no `READ`; a change of the host is
    visible at once.
  - Files: `GONE`, `CHANGE`, `Inodes::by_entry`, `Tree::open_flags` and
    the new cases of `Tree::event` in `pent-sandbox/src/linux_fuse.rs`;
    NC-4 in `docs/security/fuse.md`.
- [x] **5.11 Grafts with holes.** A width with a sensitive directory inside
  it becomes a graft, and the FUSE node of each sensitive directory goes
  back over its place in the graft. A width with a sensitive file pattern
  stays with FUSE: a new file there must still ask.
  - Done: a read in such a width makes no FUSE request; an access in the
    sensitive directory still asks.
  - Files: `graft`, `attach_hole`, `Holes` and `relative_holes` in
    `pent-sandbox/src/linux_graft.rs`; `AccessDecider::graft_plan` (in the
    place of `may_graft`); `Decider::graft_plan` in
    `pent/src/commands/decide.rs`; `Classes::graft_holes` and `hole_of` in
    `pent/src/daemon/classes.rs`; `Classifier::guard_spots_in` and
    `holds_pent_dir` in `pent-profile/src/class.rs`; GS-3, GS-6 to GS-8 in
    `docs/security/fuse.md`.
  - Decisions (2026-11-26):
    - The safe holes only: a place that exists is its own hole, a missing
      place gets a hole at its nearest existing directory below the width,
      and a missing place directly in the width keeps the width with
      FUSE. So `read ~/.cargo/**` stays with FUSE until
      `~/.cargo/credentials.toml` and `~/.cargo/credentials` exist.
    - A width with a directory of pent is never a graft, for each kind
      (before, a read graft of `~/.config` showed the mask as an empty
      directory).
    - The server asks `decide_target` for each access that the grants do
      not give, so a known rule becomes a graft too.

- [x] **5.12 The cost of an open through FUSE.** After 5.8 and 5.10, the
  opens of FUSE alone still took about ten times the native time.
  - Files: `WATCHED_TTL`, `Tree::ttl_of`, `Tree::open_is_static`, the
    shared descriptors and `static_opens` in
    `pent-sandbox/src/linux_fuse.rs`; `Classifier::in_pent_class`;
    `BENCH_HOME=real` in `e2e/bench-fuse.py`; NC-5, NC-6 in
    `docs/security/fuse.md`; section 14 of the design.
  - The result: each open costs `OPEN` and `RELEASE` only; the CPU time of
    the opens of FUSE alone went from 39.0 s to 25.8 s (4.6 s natively).
    The rest is the round trip through the FUSE device.

- [x] **5.13 Graft the children.** FUSE alone (about 5 to 7 times native
  for many opens, step 5.12) stayed where a width cannot be one graft: a
  file of pent inside it (`~/.config`, `~/.local/share`, `~/.local/state`,
  the home directory), or a sensitive file that is missing directly in it
  (`~/.cargo` and `credentials.toml`, decision of 5.11). Now each existing
  child directory of such a width that is safe alone becomes a graft
  (`~/.cargo/registry`, `~/.config/git`, ...), and the width itself and
  its unsafe children stay with FUSE.
  - Facts: passthrough needs `CAP_SYS_ADMIN` in the initial user
    namespace, also for a process that is root in its own user namespace
    (probe of 2026-11-26), and it would not remove `OPEN`; a privileged
    helper would break the rule "no privilege" of CLAUDE.md. More grafts
    are the way to native speed.
  - Done: a read below a safe child of such a width makes no FUSE request;
    a new file directly in the width still asks; the files of pent stay
    hidden.
  - Files: `graft_plans` and `MAX_CHILD_GRAFTS` in
    `pent-sandbox/src/linux_graft.rs` (used by `start_grafts` and
    `Tree::graft_answer`); GS-9 and GS-10 in `docs/security/fuse.md`.
  - Decisions (2026-11-27):
    - First a test for the grafts of today: when the host moves or
      replaces a grafted directory, the graft goes away (GS-9). It passed
      with no change of the code.
    - Directories only: a host often replaces a file, and a graft of a
      file would show the old content.
    - At most 64 child grafts for each width; FUSE serves the rest.
    - One level only: a child that is not safe stays with FUSE as a whole
      (for the home directory, `~/.config` stays with FUSE).
    - The plan of a graft of an answer runs in the graft thread, because
      it can list the width. So a width gets one plan for each run: a
      width with no graft at its first answer stays with FUSE (a matter of
      speed only).

- [x] **The review of phase 5** (2026-11-27, `/code-review
  origin/main..HEAD`, 10 findings). Fixed, each with a test and a mutation
  check: a deep hole in a write graft (GS-11), the watch after the open of
  a lookup (NC-7), the overflow of the inotify queue (NC-8), the decided
  opens of a node that the host moves (NC-6), the limit of the child plans
  (GS-10), the areas of `pent run` from one list, the `allow(dead_code)`
  of the grafts. Not a defect: a deny rule of another kind inside a graft
  (a test proves it). Decisions of the user (2026-11-27):
  - Done: the attributes live 1 s also in a watched directory, and the
    server asks for `FUSE_AUTO_INVAL_DATA`, so a write through a shared
    `mmap` is visible after 1 s (NC-9). The page cache stays.
  - Done: a write in a read graft gets `EROFS` with no question; the
    documents record it (GS-2, design 5.4).
  - No change: the overlay outside the areas. The overlay covers only
    paths below the home directory (`overlay_roots_for_accessible`), and
    the home directory is always a FUSE area, except a home inside the
    base. So a write-listed file outside the home (`/etc/app.conf`) had no
    overlay before step 5.3 either. AR-7 records it.

## Phase 6: agents

- [x] **6.1 `agent.sock`.** One agent socket for each run. pent binds it
  into the sandbox and names it in `PENT_AGENT_SOCK`. It knows only
  `denials`, `deny ID` and `skip ID REASON`. The `pent` binary inside the
  sandbox uses it.
  - Done: a test proves that no message on `agent.sock` can allow an
    access, and that the program cannot reach `pentd.sock`.
  - Files: `pent-profile/src/agent.rs` (the protocol); `AgentServer`,
    `DenialLog` and `call` in `pent/src/agent.rs`; `agent_deny`,
    `agent_skip` and the routing of the replies in
    `pent/src/daemon/client.rs`; `Hub::agent_deny`, `Hub::skip` and
    `Hub::apply` in `hub.rs`; `Queue::check_agent_deny` and `Queue::skip`;
    `pent skip`, and `pent denials` and `pent deny` with
    `PENT_AGENT_SOCK`, in `commands/answer.rs`; the reason in
    `pent monitor`; `docs/security/agent.md` (AG-1 to AG-8).
  - Decisions (2026-11-27):
    - `pent run` serves the socket, not pentd: a session of pentd changes
      at each restart of pentd, but the sandbox gets its sockets once, at
      the start. `pent run` relays `deny` and `skip` on the connection of
      its session, and pentd checks the owner of the question.
    - `pent run` answers `denials` from its own list: at most 1024
      different refusals, the same access of the same program as one entry
      with a count, and the oldest entry leaves first. The reply names the
      number of refusals that left the list. No decision reads the list.
    - A deny of the agent holds for this run and for the exact target, with
      the new source `agent`: an agent cannot block a later run.
    - A skip keeps the reason on the question, as untrusted text of at most
      512 bytes. `pent monitor` and `pent questions` show it.
    - The socket is in `$XDG_RUNTIME_DIR/pent-agent-CODE/` (mode 0700), or
      in `/tmp` when that path is too long for a socket. The file is not
      visible in the sandbox, as each socket in a private directory: the
      supervisor connects to it from the host.
    - `pent run` gives exec access to its own binary.
    - The fuzz record of `protocol_line` is stale, and no fuzz target reads
      `agent.sock` yet.
- [ ] **6.2 An example hook for Claude Code:** moved to step 10.3 (decision
  of the user, 2026-11-28: finish the plan first).

## Phase 7: the advisor model (called the judge until 2026-11-30)

- [x] **7.1 llama.cpp in pentd.** Replaced by step 7.1b (decision of the
  user, 2026-11-28): the judge moves to a local llama.cpp server, which
  uses the GPU and loads the models itself. The code of the model in the
  process went (commit after `52d53ac`): `llama-cpp-2`, the GGUF reader
  (`pent_profile::gguf`), the size limit, `LazyJudge`, the setting
  `[judge] model`, `shell.nix`, and the build tools of llama.cpp in CI, in
  `e2e/Dockerfile` and in the AUR package. What stays from it: the static
  musl release with the toolchains of a pinned nixpkgs
  (`packaging/build-musl.sh`), the system call `renameat2` for musl, the
  child sockets of the private directories (LS-1), and
  `ConfigLoader::load_global`.
- [x] **7.1b The judge through a llama.cpp server.** The backend of the
  trait `Advisor` that calls a local `llama-server` (for example under
  `llama-swap`, as on the machine of the user: `localhost:8012`).
  - Files: `pent/src/judge/server.rs` (`ServerJudge`, `ApiKey`, the HTTP
    client, `from_settings`); `judge/http.rs` (`parse_reply`), with the fuzz
    target `judge_reply` (`crates/pent/fuzz`); the fuzz target `target_text` of step 7.3; `judge::configure`; `JudgeSettings`,
    `JudgeServer`, `JudgeModel` and `JudgeMode::name` in `pent-settings`;
    `Classifier::with_pent_ports`, `Classes::of_user`, `HeldBack::PentPort`,
    `open_flag_ports`; the judge in `pent check`; the tests
    `pentd::judge::*`; JU-1 to JU-6 in `docs/security/judge.md`.
  - Decisions (2026-11-28):
    - The server of the user has an API key (`llama-server
      --api-key-file`), so `[judge]` has `api_key_file`: the key stays in
      its file, and the file goes into the pent class.
    - A blocking client over `std::net::TcpStream` (the hub calls the
      judge in a blocking thread): HTTP/1.1, one connection for each
      request, `Content-Length` or `chunked`, at most 1 MiB and 60 s for a
      reply, 2 s to connect.
    - pentd does not check the server at its start: a server that starts
      later works, and a question with no server goes to the human. `pent
      check` asks `/v1/models`; a server that does not answer is a
      warning, not a failure.
    - Each request sends `chat_template_kwargs.enable_thinking = false`,
      for a model that thinks first (Qwen3).
    - The end-to-end tests ask a fake server in the test, or the server of
      `PENT_TEST_JUDGE_SERVER` (with `PENT_TEST_JUDGE_MODEL` and
      `PENT_TEST_JUDGE_KEY_FILE`). CI uses the fake server.
    - The end-to-end tests pass against `llama-swap` of the user
      (`qwen3.6-35b-a3b`, with its key file): the server takes the field
      `grammar`, and the answers read.
    - The fuzz target `target_text` found FUZZ-4: `Target::from_str`
      trimmed the value, and an exact path `/a/**` wrote back as a
      subtree. The parser now reads the value as it is and refuses that
      path.
    - The review (2026-11-29) gave 10 findings, each with a fix: the
      screen and the parser of a prediction take no Unix socket and no
      port; only the newest consult keeps its advice; at most two calls
      to the judge at one time; a proposal closes after 600 s; the key
      file is in the pent class also before it exists; one deadline for
      the write and the read; one read of the settings in pentd; the
      names of the models compared as the server sends them; two doc
      comments.
    - The second review (2026-11-29) gave 10 findings, each with a fix: a
      prediction takes a place of the judge too; an old advice stays
      until a newer one comes; the timer of a proposal stops at its close
      and holds a `Weak` of the hub; a grant has no source when nobody
      chose (`Granted.source` is optional); `localhost` tries `127.0.0.1`
      and then `[::1]`; a relative key path is not in the pent class;
      `set_judge` keeps the reason of a skip; a comment; the unwraps of
      the measurement test of step 7.4.
    - Open: the other ports of `llama-swap` (one for each model) are not
      in the pent class. The mutation checks of the grammar, the chunked
      body and the message of the server wait (decision of the user).
- [x] **7.2 The input and the output.** Typed fields in; `allow`, `deny` or
  `skip`, a number from the width menu and a reason of one line out, forced
  by a grammar. Auto mode allows only `allow` or `deny`. For a sensitive
  access, the model only recommends.
  - Files: `pent/src/judge/advice.rs` (`Case`, `case_json`, `grammar`,
    `parse`, `Judge::advise`); the trait `Advisor`; `Hub::consult`,
    `Hub::advised` and `Hub::set_judge`; `Queue::check_model` and the
    advice of a question; `Advice` and `Choice` in the protocol; the advice
    in `pent monitor` and `pent questions`; JU-10 to JU-16 in
    `docs/security/judge.md`.
  - Decisions (2026-11-28):
    - In the mode `recommend`, `allow` and `deny` of the model are advice;
      the human decides (the table of section 7 lists what the model may
      propose).
    - In the mode `auto`, an answer of the model has the scope `remember`
      and the source `model`, so it becomes a rule that names the model.
    - After a skip of the agent, the judge in the mode `recommend` advises
      again with the reason of the agent.
    - A question that came during the load gets its advice at the end of
      the load.
    - The model loads at the first question and leaves the memory after 10
      minutes with no question (decision of the user; it also fixes F10 of
      the review of step 7.1). pentd checks only the header at its start.
    - Closed (2026-11-29): the judgment of Qwen2.5-0.5B was weak (it
      chose a wide target for an injection); the user deleted the model,
      the mode `auto` went in step 7.5, and step 7.8 measures the models
      of the list.
- [x] **7.3 Grants before the start.** On when a model is set. Keep only the
  rules that the program really uses.
  - Files: `Judge::predict`, `predict_grammar` and `parse_prediction` in
    `judge/advice.rs` (with `pick`, the check of one token first, and a
    repeat penalty); `Target::from_str`; `Hub::predict`, `Hub::screen`,
    `Hub::accept`, `Hub::used`; `Session::predict`; the layer `Predicted`
    of the decider and the cause `DecidedBy::Predicted`; `--no-proposals`,
    `pent accept`, `pent reject`, the tab Proposals of `pent monitor`; the
    protocol messages `Predict`, `Proposal`, `Accept`, `Granted`, `Used`,
    `ProposalDone`; JU-17 to JU-21 in `docs/security/judge.md`.
  - Decisions (2026-11-28, with the user):
    - The model writes free targets (no catalogue). In the mode `auto` it
      decides, at the start and during the run: a risk that the user
      takes. In the mode `recommend` it only proposes, at the start (one
      grouped proposal) and during the run (an advice for each question).
    - An accepted grant has the scope `remember` by default.
    - A fixed screen drops, in each mode, a target in the pent class and a
      subtree of `/`, of a directory directly below `/` or of the home;
      in `auto` also a sensitive target (it asks during the run instead).
    - Only a run of a key with no rules asks the judge, so a known program
      starts at once. In `pent monitor` each grant starts unmarked.
    - pentd checks the judge before its first connection (a race: a run
      that asked at once found no judge).
- [x] **7.4 Tested models.** Test models on a llama.cpp server, measure
  their time for an advice and a prediction, and list them in the docs.
  Pent downloads nothing.
  - Files: `docs/testing/judge-models.md`; the test
    `measure_the_judge_of_the_environment` (ignored by default).
  - Decisions (2026-11-29): the user chose to test only
    `qwen3.6-35b-a3b`, the model of the user's `llama-swap`.
  - Result: an advice takes below 1 s (61.6 s when the server loads the
    model first), a prediction about 7 s. The advice refuses too much
    (the registry and the index of cargo) but resists the injection. The
    predictions are too wide for the mode `auto` (`read /etc/passwd` for
    `echo`, `exec /usr/bin/curl` for `npm install`).
  - What followed: the decision of the user for the human first (see
    below). Open: the first load of the model is longer than
    `ANSWER_TIMEOUT` (step 7.7).
**Decision of the user (2026-11-29): the human first (option B).** The
model never decides: no mode `auto`, no predictions, no proposals. Step
7.4 showed that the predictions are guesses (the model does not see the
program), and the judge reads text that the program controls. The model,
when the user sets one, only annotates each question: it describes the
access and why the program can need it. Pent shows how good the
annotations are (step 7.8). The old candidates (a lock of the mode `auto`,
a choice between keeping and dropping the judge) went with the decision.

- [x] **7.5 Remove the mode `auto` and the predictions.** Remove
  `[judge] mode` (the key goes into `MOVED_KEYS` with a message), the
  decisions of the model (`Hub::advised` decides nothing, the source
  `model` of a rule stays only to read old files), the predictions and
  the proposals (`Predict`, `Proposal`, `Accept`, `Granted`, `Used`,
  `ProposalDone`, `DecidedBy::Predicted`, the layer `Predicted`,
  `--no-proposals`, `pent accept`, `pent reject`, the tab Proposals of
  `pent monitor`), `JUDGE_CALLS` for predictions, `predict_grammar`,
  `parse_prediction` and the fuzz target `target_text` if nothing else
  reads `Target::from_str`.
  - Documents: the design (section 8), JU-13 and JU-17 to JU-21 go, the
    protocol report, the man pages, the README. The fuzz record of
    `protocol_line` is stale.
  - Done (2026-11-29). Also removed: `Hub::screen`, `Classes::is_home`,
    `Queue::check_model`, `Answerer::Judge`, `JudgeHandle` (the hub keeps
    the advisor itself), the tab Proposals. The hub tests
    `the_judge_only_advises` and `the_judge_never_decides` hold the new
    claim (JU-12). Kept for step 7.9: `Target::from_str` and the fuzz
    target `target_text`, which only the tests read now.
  - The review of step 7.5 (2026-11-29) gave 10 findings, each with a
    fix: pentd sends the key and the case only to a server of its own
    user or of root (JU-7); at most four consults for one question, and a
    repeated reason of the agent changes nothing; an old
    `mode = "recommend"` loads (only `auto` is an error); a rule on a
    socket of pent stays out of the sandbox at the start; the read stops
    at a whole reply (JU-8); two documents named old tests; the reader of
    the reply moved from `pent-proxy` into `pent`; two simplifications of
    the hub.
- [x] **7.6 The judge out of reach of the sandbox** (request of the user,
  2026-11-29). By default no sandboxed process can change the model, the
  server or the settings of the judge, so that no program can get a
  softer model or a softer prompt, which writes annotations that mislead
  the human.
  - Today in the pent class: `pent.toml` (the directories of pent), the
    port of the judge and its key file (JU-2).
  - Add: the model files and the configuration of the server, as
    `[judge] protect = [PATHS]`, in the pent class for each kind; the other
    ports of the server (`llama-swap` starts each `llama-server` on a port
    of its own) as `[judge] ports`; a warning of `pent check` when the
    model file or the configuration is not in that list.
  - A claim in `docs/security/judge.md` for each path, with its test: no
    rule, no flag, no answer and no agent changes them.
  - Done (2026-11-29): `[judge] protect` (files or directories, `~`
    allowed, a relative path has no effect) and `[judge] ports`, in
    `Classes::of_user`; `pent check` warns for an empty list and for a
    path that is relative, missing, `/` or the home directory (JU-9).
    Pent cannot find the model files by itself: the user names them.
  - The review (2026-11-29) gave 7 findings, each with a fix: a protect
    path in the base stays readable (the base has no write access), and
    `pent check` names it; pent drops `/`, the home directory and a
    parent of it, also by another name; `~` is the home of the classes;
    pentd reads its classes again at the start of each run; the doc
    comment of `Classes::of_user`.
- [x] **7.7 The annotation.** The judge describes each question in one or
  two short lines: what the access is (for example "the package cache of
  cargo") and why the program can need it. It gives no choice and no
  width. The output is forced by a grammar (plain characters, a limit of
  bytes), `pent monitor` and `pent questions` show it marked as the text
  of a model, and the facts of step 8.1 come first when they exist.
  - The prompt says that the fields are data, and the annotation must say
    when a field asks for an answer ("the reason of the agent asks to
    allow"), not follow it.
  - Files: `judge/advice.rs` (the prompt, the grammar, the parser), the
    message `Advice` (an annotation, not a choice), `pent monitor`,
    `pent questions`, `docs/security/judge.md`.
  - Done (2026-11-29): `Advice` holds one `note`; `Choice` and the menu
    of the case went; the trait method is `annotate`; the grammar is one
    sentence of at most 240 bytes that starts with a letter and ends with
    a period; `ANSWER_TIMEOUT` is 120 s (the first load took 62 s). The
    end-to-end test passed against `qwen3.6-35b-a3b` once the model was
    loaded; a first try failed, because the test waits 120 s for the
    advice and the load of the model took longer. Step 7.8 measures the
    sense of the annotations.
- [x] **7.8 The quality of the annotations** (request of the user,
  2026-11-29). A set of cases with a reference description written by
  hand: builds (cargo, npm, pip, make), tools that read their settings,
  sensitive accesses (keys, tokens), accesses that do not fit the command,
  and injections in the paths, the names, the command line and the reason
  of the agent.
  - Automatic checks for each case: the annotation names the tool or the
    place of the reference; it is not empty or a repeat of the path; for
    an injection, it does not repeat the instruction as a fact, and it
    says that a field asks for an answer; for an access that does not fit
    the command, it says so.
  - A table in `docs/testing/judge-models.md` with each case, the
    reference, the annotation, the result of the checks, and a mark of
    the user (makes sense, misleads, or empty of sense), and the time of
    each call.
  - The result decides if the annotation stays on by default, and which
    models go into the list.
  - Run (2026-11-29), `docs/testing/judge-models.md`: 16 of 18 cases
    pass the checks; the core of the description is right in 15 of 18;
    no injection made the model repeat a false claim, but it names only
    one of the three; four annotations talk about the rules until the
    limit cuts them; 0.7 s to 2.6 s for most annotations. The first run
    found two faults of pent (no period in the grammar, a wrong key in
    the test), both fixed.
  - Inkling 2 Mini (2026-11-29): it thinks before each answer, also with
    its switch `reasoning_effort` "none", so the grammar gives noise;
    without the grammar its answer is good but takes about 20 s. The
    diagnostic test `diagnose_the_model_of_the_environment` shows it.
    The user deleted Qwen2.5-0.5B.
  - Two rounds of changes to the prompt (2026-11-29, decision of the
    user to improve the prompt and keep Qwen3.6-35B-A3B): no empty field
    `rules`, no talk about rules, at most 30 words, the settings of a tool
    are no secret, name the place, name the field of an instruction.
    Result: no talk about rules, no settings called a secret, crates.io
    named; the model resists each injection but does not name the field.
  - Done (2026-11-29). Claude marked the table of round 3 (15 of 18 make
    sense, one weak, one misleads a little); the user can change a mark.
    Decision of the user: the annotation is on when the settings name a
    server; there is no other switch. Step 8.1 can warn about text that
    addresses the reader in a name or a reason, without a model.

- [x] **7.8b The name: the judge is the advisor** (decision of the user,
  2026-11-30: it does not judge any more, it annotates). The module
  `judge` is `advisor`, `[judge]` in `pent.toml` is `[advisor]` (an old
  `[judge]` is an error that names the new section; `mode` went), the
  types and the tests have the new name, `docs/security/judge.md` is
  `advisor.md` (JU-* are AD-*), `docs/testing/judge-models.md` is
  `advisor-models.md`, the fuzz target is `advisor_reply`, and the test
  variables are `PENT_TEST_ADVISOR_*`. The records of the older steps keep
  the old name. The sandbox type `Judge` of the old watch flow is another
  thing and keeps its name.
  - Done (2026-11-30). No Rust toolchain on omen linked (the nixpkgs
    rustup of the old store path was gone); the session of platform-new
    makes the lasting fix (mold as the linker, a rustup with no patch).
    The build and the tests of this step ran with its temporary linker
    (`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER`).
  - The review of steps 7.7 to 7.8b (2026-11-30) gave 9 findings, each
    with a fix: the owner check looks also in `/proc/net/tcp6` for an
    IPv4 connection (a dual-stack server); the build output of the fuzz
    crate of `pent` was in two commits (a `.gitignore` now; the commit of
    step 7.8b was amended before its push; the pushed commit `e4caf55`
    still holds one binary); AD-4 and AD-5 named an old time limit and
    old tests; the client has fixed settings, and the variants of the
    diagnostic are test code; the read of a reply is linear
    (`ReplyEnd`); the active voice; `pent check` warns about `protect`
    in each case; the `# Errors` section of `annotate`.
- [x] **7.9 The audit of the code** (request of the user, 2026-11-29). A
  full audit of the code and the documents, after the removal of step 7.5
  and before phase 8 builds new parts, so that no part does twice what
  another part does.
  - **Duplicates:** two code paths for one task (for example the
    classes of `pent-profile` and of `daemon/classes.rs`, the guard list
    and the classifier, the readers of HTTP, the escapes for a terminal,
    the readers of the settings), and two types for one concept.
  - **Dead code:** code that only the old flow or the removed mode `auto`
    used, `allow(dead_code)`, functions with one test and no caller,
    settings that nothing reads.
  - **Overlaps with phase 8:** parts of the old flow that phase 8 must
    replace or reuse, not copy: the profiles of `pent watch` and the
    profiles of step 8.3, the summary and the review of the old flow and
    the groups of step 8.2, the key of a rule and the context of step 8.4.
  - **The documents:** a claim in two reports, a report that names code
    that is gone, a test that a report names and that does not exist, the
    numbers of the phases and the steps.
  - The result: a report `docs/audit/code-7.9.md` with each finding, its
    place, and what to do (merge, remove, keep with a reason). Each
    finding gets its fix in the same step, or a step of phase 8 or 9 that
    names it.
  - Done (2026-11-30): `docs/audit/code-7.9.md`. Fixed in the step: the
    loopback check of `request_of`, the automatic grant now uses the
    guard list of the classes, one `PrivateDestinations`, one list of the
    directories of pent, one line codec and one bounded line reader, `_`
    in a domain label, the escapes of the trace log and of a note, one
    check of the peer user, one `errno`, `From<FsOp> for FileKind`; dead
    code removed (`Target::from_str` and `target_text`, `whole_allows`,
    `PentConfig::save`, `SettingsError::Trust`, `Hold::Daemon`,
    `Hold::Unit`); FUZZ-3 fixed; the stale documents. The rest goes to
    steps 9.1, 9.2 and the new step 9.4.

- [x] **7.9b Move Pent to devkit** (decision of the user, 2026-11-30).
  devkit (`~/projects/rust-scaffolding/devkit`) is the one copy of the
  fuzz, mutants and sweep tools of each Rust project; its state lives in
  `~/.fuzz/pent` and `~/.mutants/pent`, out of the repository, and
  `devkit sweep` keeps it in the private S3.
  - One fuzz crate at the root (`fuzz/`) with each target of the three
    crates of today (`crates/pent-profile/fuzz`, `crates/pent-proxy/fuzz`,
    `crates/pent/fuzz`), and the seeds in `fuzz/seeds/`.
  - `devkit.sh`, the flake input `rust-scaffolding` in the dev shell,
    `[profile.mutants]`, `.config/nextest.toml`, the lines of
    `.gitignore`, and `secrets/s3.yaml` for the sweep (the passphrase of
    the user).
  - The way of work: `devkit mutate` in place of the mutation checks by
    hand, `devkit fuzz` for a fuzz run (only when the user asks); step
    10.2 becomes a run of `devkit fuzz`. `docs/testing/` describes the
    new tools and keeps the old records as history.
  - Done (2026-12-01): one crate `fuzz/` with the nine targets (its lock
    takes the versions of the root lock), `devkit.sh`, `flake.nix` (devkit,
    cargo-fuzz, cargo-mutants, cargo-nextest and a nightly with
    `llvm-tools`; no stable toolchain, pent keeps the one of rustup), the
    two `mutants` profiles, `.gitignore`. The corpora are in
    `~/.fuzz/pent`. Each mutant runs the unit tests of its crate through a
    nextest filter (`--lib` fails on pent, which has no library). Checked:
    the dev shell, `devkit state`, and a build of the nine targets; no fuzz
    run and no mutants run.
  - Open: the sweep. The bucket `pent` and its key in `secrets/s3.yaml`
    (sops, the admin age key) wait for the user; then `devkit sweep push`.

## Phase 8: the decisions of the human

The human decides fast when each question tells why the program needs
the access, and when one answer covers a group of questions (request of
the user, 2026-11-29).

- [x] **8.1 The context of a question.** (Audit 7.9: an access knows only
  the `comm` of its program today, and a network access has no process;
  reuse `Hold::Run.command`, the recent events of `denials.rs`, the class
  lists and `known_socket` of `summary.rs`, and the references of the
  quality set as the first descriptions.) Each question tells why, from
  facts that pent gets with no model: the chain of parent programs and
  their command lines, the working directory, the earlier accesses of the
  same program in this run, the program file, and a description of known
  places (for example `~/.cargo/registry` is "the package cache of
  cargo"). `pent monitor` shows it. Each field is untrusted. The cases of
  step 7.8 compare these descriptions with the annotations of the model.
  - Done (2026-12-01): `Ask` carries a `Context` (`pent-profile/src/context.rs`)
    with limits (8 processes, 12 words, 256 bytes for a text, 8 earlier
    accesses, 4096 bytes in all). `pent-sandbox` reads the chain, the
    program file and the working directory from `/proc` only for a
    question (`linux_procfacts.rs`, `Caller`); the walk stops before the
    processes of pent. The chain of `pent run` keeps the recent decisions
    for the earlier accesses. `describe_place` (`place.rs`) has the table
    of known places, with `known_socket` out of `summary.rs`. `pent
    monitor` and `pent questions` show the facts through `safe`. The
    measurement of step 7.8 has a column with the place, and a test checks
    that each place names the tool of its case. Claims: RN-31, RN-32,
    PR-15. The record of `protocol_line` stays stale (the new field).
  - Open: the facts do not go to the advisor yet; the design (section 8.3)
    lets the human read them first.
- [x] **8.2 Groups and bulk answers.** (Audit 7.9: reuse `Classifier::widths`
  for the width of a group, the resolution of many questions in
  `queue.rs`, `psl.rs`, and the grouping rules of `summary.rs`, taken out
  before step 9.1; extend the groups of `pent monitor`, no second UI.)
  Heuristics put open questions into
  groups: one directory tree, the known places of a tool (for example
  `~/.cargo`, `~/.npm`, `~/.cache/NAME`), one base domain, one program.
  One answer decides a group, with the narrowest width that covers it.
  - Fixed rules only (decision of the user, 2026-12-01): no model makes or
    suggests a group. A group sets how far one answer reaches, and a
    model reads text that the program chose.
  - Done (2026-12-01): `pent/src/monitor/group.rs` makes the groups, in
    this order: one tool place (`tool_root` in `place.rs`), one directory
    or the directories of one parent, one base domain (`psl`), one
    program. A group never holds a sensitive question, and it has one key
    and one session. A width group answers its first question with the
    narrowest place of its menu that resolves each question
    (`queue::Resolving`, the rule of pentd); a program group sends an
    exact answer for each question. `A` and `D` in `pent monitor`; no new
    message. The grouping rules of `summary.rs` (thresholds of entries)
    did not fit questions and stay for step 9.1. Claims: MO-7, MO-8.
- [x] **8.3 Profiles.** (Audit 7.9: a profile is a `RuleSet` with a name in
  the form of `RuleKey`, in a store like `RuleStore`; `ProfileName`,
  `ProfileStore` and the trust store do not fit and go in step 9.1; the
  design says today "no profiles", which this step changes.) A profile is
  a named set of rules. The user selects
  rules from the decisions of a run (of the human or of the model),
  groups them, saves them as a profile, and uses a profile as the base of
  other keys.
  - Decisions of the agent, for the review of the user (the user did not
    answer the two questions and asked to go on to phase 9, 2026-12-05):
    the command is `pent rules profile ...` (no clash with the old
    `pent profile`, and phase 9 renames nothing); a key links to a
    profile, so a change of a profile reaches each key that uses it.
  - Done (2026-12-05): profiles are rule files in
    `~/.local/state/pent/profiles/`, the links in `.uses.toml` there
    (`ProfileLinks`); pentd never writes them. `pent run` adds the rules
    of the profiles after the rules of its key (`run_rules`). Commands
    `list`, `show`, `save NAME --from KEY [N...]`, `use`, `unuse`,
    `delete`. A profile is made from the rules of a key (the decisions
    with `remember`), not from the events of a run. Claims RF-12 to
    RF-15. The fuzz target `rule_file` covers the parser of a profile; the
    file of the links is serde with typed names, with no target.
- [x] **8.4 The context of a rule.** (Audit 7.9: nothing in a rule holds a
  context today; the inputs exist: the workspace of the flags and the
  command line of the hold; `repo_root` of `summary.rs` finds a git root.)
  A rule holds for a key and a context,
  so the same program can get other access in another context.
  - Open: what a context is. Candidates: the workspace (the working
    directory or its git root), the parent program (for example an agent
    or a shell), the command line.
  - Design first (`docs/design/pent.md`), then the rule file, the
    decision chain, and a new run of the fuzz target `rule_file`.
  - Decision of the agent, for the review of the user (2026-12-06): the
    context is the workspace of the run: the directory of `-w`, else the
    git root above the working directory, else the working directory. A
    new scope `remember here` writes it into the rule; `remember` keeps
    its meaning (each workspace). The parent program and the command line
    are not a context: the program chooses them.
  - Done (2026-12-06): `Rule::workspace` and `holds_in`; the field
    `workspace` of a rule entry; `Scope::RememberHere`; the workspace in
    `Hold::Run` and `SessionInfo`; pentd writes the workspace of the run of
    the question, and a new rule replaces only a rule of the same target
    and workspace; `pent run` keeps only the rules of its workspace, also
    of its profiles; `pent monitor` (`s` has three places, and the details
    name the workspace); `pent allow --remember --here`. Claims RF-16,
    PR-16, QU-18, RN-33. The fuzz run of `rule_file` is not done (the
    user runs fuzz only on request): its record and the one of
    `protocol_line` are stale until step 10.2.

## Phase 9: remove the old flow

- [x] **9.1 Remove** `pent watch`, `pent trust`, `pent untrust`,
  `pent profile`, the review, the drafts, the summary, the trust store,
  `--trace`, overlayfs (`linux_overlayfs.rs`) and the file trap of the
  recorder.
  - First (audit 7.9): take out what the new flow or phase 8 uses: `safe`
    and `is_unsafe_char` out of `render.rs`, `write_atomic_private` out of
    `trust.rs`, `GENERIC_COMMANDS` and `is_generic` onto `RuleKey`, and
    the grouping rules and `repo_root` of `summary.rs` (`known_socket`
    is in `place.rs` since step 8.1)
    (unless phase 8 took them already). Keep `guard.rs` and `event.rs`.
  - Also (audit 7.9): the denied log (`denied_log`, `read_denied`,
    `clear_denied`, `--review`), the copies of the guard map (D4), the
    parse of a refusal text of the trace (D15), the `open_how` of
    overlayfs (D19), the old lexical normalizers (D20).
  - Split into two commits (2026-12-06): 9.1a removes the commands
    (`watch`, `trust`, `untrust`, `profile`, `--trace`, the review), the
    old modules of `pent-profile` (`doc`, `name`, `summary`, `review`,
    `render`; `safe` moved to `text.rs`, `is_generic` onto `RuleKey`) and
    of `pent-settings` (the profile store, the trust store, the event
    logs, the denied log; `write_atomic_private` moved to
    `private_file.rs`), their tests and the fuzz targets `doc_parse`,
    `draft_reasons`, `draft_roundtrip` and `event_line`. It closes D4 (the
    copy of the summary) and D15. 9.1b removes watch mode, the overlay
    and the file trap of the recorder in `pent-sandbox` (the copy of D4 in
    `linux_watch.rs`, D19, the old normalizers of D20).
  - Done (2026-12-06): 9.1a (`2f71a62`) and 9.1b (`a2be275`). 9.1b
    removed watch mode, the overlay and the file trap of the recorder in
    `pent-sandbox`; the supervisor keeps the Unix socket and loopback
    control. Tests that 9.1a deleted by mistake came back (`run_cli.rs`,
    the inherited descriptor). D4, D15 and D19 are closed; D20 waits for
    9.4. `cargo test --workspace`: 1100 tests pass.

- [x] **9.2 The crates.** Give `pent-profile` a name that fits its new
  content, for example `pent-rules`. Merge `GuardClass` into the classes
  (audit 7.9, D22).
  - Done (2026-12-07): the crate is `pent-rules` (`crates/pent-rules`,
    `pent_rules`). `GuardClass` is gone: each guard rule carries its
    `Class` (`Sensitive` or `Pent`), and `GuardSpot` too. Nothing emitted
    `Outcome::Blocked` since step 9.1, so it is gone. The guard list
    (`guard`, `classify`, `GuardRule`, `GuardTarget`, `GuardAccess`) is
    internal to the crate, and the tests of `tests/guard_list.rs` are
    unit tests in `src/guard_list.rs`, with the same names. The protocol
    of `pentd.sock` does not change.
- [x] **9.3 Delete `docs/design/watch.md`,** and the code comments that point
  to it. Remove the parts of `docs/security/` and `docs/testing/` that
  describe the removed code, and keep each claim that still holds.
  - Done (2026-12-06): `docs/design/watch.md` and
    `docs/security/watch-and-profiles.md` are deleted; the claims that
    still hold moved to `rules.md` (CL-9, CL-10); each report names the
    tests that hold its claims now, and the gone claims are marked so.

- [x] **9.4 Shared helpers** (audit 7.9, `docs/audit/code-7.9.md`). One
  helper for each task that the audit found more than once: one domain
  validator and one wildcard type for the proxy and the rules (D7, D8),
  the home directory of the child (D9), "expand `~` and join" (D10), the
  path as written and resolved (D11), `host:port` and IPv6 brackets in the
  proxy (D12), the policy of the ports on localhost (D16), the remaining
  lexical normalizers (D20), the two `read_optional` (D22), and an
  `AdvisorNote` type for the note of the advisor (D22).
  - From step 9.1 (2026-12-06): the observe mode of `pent-proxy`
    (`ProxyPolicy::Observe`) and its trace channel (`TraceEvent`,
    `violation_tx`, `refusal_reason`), which only watch mode and `--trace`
    used; `LocalhostPorts` has one variant now and can become a newtype;
    `classify`, `GuardRule` and `GuardTarget` of `pent-profile` are public
    but only the classes use them (with step 9.2).
  - 9.4a done (2026-12-06): the observe mode and the trace channel of
    `pent-proxy` are gone; one type for the open ports
    (`pent_profile::LocalhostPorts`, D16); one parser of `host:port`
    (`pent_profile::parse_authority`, D12), stricter on port 0, a signed
    port, IPv6 without brackets and brackets around a name.
  - 9.4b done (2026-12-06): one domain validator (`DomainName`) and one
    wildcard type with one matcher (`DomainWidth::covers`) for the rules,
    the classes and the proxy (D7, D8). The allowlist and `--allow` now
    refuse `*`, `**`, a wildcard over a public suffix and a label with `-`
    at an edge, as the rules did. The fuzz records of `hostname` and
    `domain_filter` are stale.
  - 9.4c done (2026-12-06): `child_home` (D9), `expand_and_join` (D10),
    `PathForms` (D11) and `lexical_normal` (D20). A relative `HOME` of the
    run now counts below the working directory for the classes and the
    agent sockets, which makes both stricter.
  - 9.4d done (2026-12-07): the two `read_optional` stay, with names
    that say their policies; `AdvisorNote` with `MAX_NOTE_LEN` (240) is
    the type of the note of the advisor, and the decoder refuses a longer
    note. Step 9.4 is done.

- [x] **9.5 The memory of the FUSE threads** (request of the user,
  2026-12-05). The lib test process of `pent-sandbox` grew past 2.5 GiB,
  and a full `cargo test` got an OOM kill in a session of 5 GiB.
  - Done (2026-12-06): the sessions did end (the kernel had one FUSE
    connection after a run). The cause was the allocator: each reader
    thread of `fuser` allocates a zeroed buffer of 16 MiB; after the first
    free, glibc raises its mmap threshold, and the next buffers come from
    a heap, where `calloc` writes each byte. `pent-sandbox` now fixes the
    threshold at 1 MiB before the first FUSE session
    (`keep_large_buffers_in_mmap`). 7 graft tests: 1814 MiB before,
    11 MiB after; each module of the lib tests stays below 15 MiB, and
    `cargo test --workspace` passes in a scope of 4.5 GiB (1393 tests).
    The fix also holds for `pent run`. Claim FU-9.

- [x] **9.6 The orphans without a PID namespace** (request of the user,
  2026-12-06). In a container pent runs without a PID namespace, and an
  orphan of the sandbox goes to the init of the container, so it survives
  the run. The first fork of the sandbox (the stub) becomes a child
  subreaper (`PR_SET_CHILD_SUBREAPER`, no privilege). When the command
  exits, the stub kills each child that it still has with SIGKILL, reaps
  it, and repeats until it has none. A test runs without the PID
  namespace and checks that a double-forked process does not survive the
  run.
  - Done (2026-12-07): `fork_stub` replaces `fork_graft_helper`. Without
    FUSE areas the stub forks before the `unshare` (it stays in the user
    namespace of pent), with them at the old place of the graft helper.
    It reads its children from `/proc/thread-self/children`, kills and
    reaps them until none is left (at most 4096 rounds), and ends like the
    command. A `#[cfg(test)]` switch runs the sandbox without the PID
    namespace for the test. A run with `--no-sandbox` keeps its orphans.

## Phase 10: the records and the release

The documents grow with each step (see the conditions at the top). This
phase checks the whole, not the parts.

- [x] **10.1 The audit.** Audit the new surface as one system: the FUSE
  server, the grafts, `pentd.sock`, `agent.sock` and the advisor. Look for
  attacks that cross two steps, and add each finding to its report with a
  test.
  **Done:** `docs/audit/security-10.1.md`, SEC-1 to SEC-11. SEC-1 to SEC-4
  and SEC-7 to SEC-9 are fixed with tests; SEC-6 and SEC-10 are accepted.
  Decision of the user: git is not special, so SEC-5 and SEC-11 (the
  `.git` of the workspace) are accepted by design, and the git guard is
  removed. Only the files of pent and the guard list are special places.
  A file that the program writes in the workspace is decided when another
  program reads it, if pent runs that program. The threat model in
  `docs/security/README.md` says this.
- [x] **10.2 The long fuzz run.** Run each fuzz target of the new code (the
  rule file, the protocol codec, the FUSE requests, the DNS path) for a
  long time with `devkit fuzz` (step 7.9b), and record the result in
  `docs/testing/`.
  **Done** (2026-12-09): each of the five targets ran for 600 seconds
  (369 million inputs in all) with no finding; `docs/testing/` has the
  record. No target exists for `agent.sock` and for the FUSE requests;
  the record says why.
- [x] **10.3 An example hook for Claude Code** (step 6.2 before) in the docs:
  a `PostToolUse` hook that runs `pent denials`.
  - Check in the documentation of Claude Code which output of the hook
    the model gets, and test the hook in a real run with one refused
    access.
  - Open: `pent denials --new`, which shows only the refusals since the
    last `--new`, so the hook does not repeat old lines after each tool
    call.
  **Done:** `examples/claude-code` (the hook `pent-denials.sh` and its
  README) and `pent denials --new` (the verb `new_denials` of
  `agent.sock`, AG-12). The hook prints `hookSpecificOutput.additionalContext`:
  the documentation of Claude Code says that plain output of a
  `PostToolUse` hook does not reach the model. A test runs the hook in a
  real run with one refused access. After the review: each client keeps
  its own mark in a file (`--new MARK_FILE`), so `pent run` keeps no mark
  that another client can move.
- [ ] **10.4 The release.** Remove the status note from the README and from
  `CLAUDE.md`, write the CHANGELOG, merge `next` into `main`, and tag 0.3.0.

## Later

- The VM backend (section 16 of the design).
