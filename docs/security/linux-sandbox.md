# Security audit: the Linux filesystem and process sandbox

This report covers the Linux sandbox of `pent run`. The threat model is a
hostile sandboxed program. The program wants to read files outside its
profile, write outside its profile, run code outside the sandbox, or escape
through another process.

The host is NixOS, Linux 7.1, Landlock ABI 6, with unprivileged user
namespaces and no root.

The tests are in `crates/pent/tests/security_linux_sandbox.rs`. Each test runs
the real `pent` binary with its rule files in an isolated `HOME` and XDG
directory. Each test makes its own victim resource. A test skips with a
message when the sandbox or `python3` is not available.

## Findings

| ID | Severity | Attack | State | Test |
|----|----------|--------|-------|------|
| LS-1 | High | The child connects to a path Unix socket outside its profile. | Fixed | `test_unix_socket_connect_outside_the_rules` |
| LS-2 | Low | The child reads and changes host files under `/tmp`. | Fixed | `test_tmp_not_shared_with_host` |
| LS-3 | Medium | The child reads the command line of a host process. | Fixed on a host; absent in a container, with a warning (the end of the orphans holds there too since step 9.6) | `test_proc_cmdline_of_host_process_denied`, `no_orphan_outlives_the_command_without_a_pid_namespace`, `the_stub_reaps_the_orphans_that_end_during_the_run`, `a_request_to_end_kills_the_command_and_the_orphans`, `the_death_of_pent_ends_the_orphans_without_a_pid_namespace`, `the_end_of_the_orphans_stops_at_the_deadline` |
| LS-4 | Low | The child reads and changes the shared memory of the host in `/dev/shm`, when a rule gives `/dev/shm`. | Fixed (step 4.1) | `test_dev_shm_is_private` |
| LS-5 | Low | The child reads `/etc/machine-id`, a fixed identifier of the machine (and its copy in `/var/lib/dbus`, when a rule gives it). | Fixed (step 4.1) | `test_machine_id_is_random_for_each_run` |
| LS-7 | Medium | The child reads and writes the working directory with no flag and no rule. | Fixed (step 4.2) | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| LS-8 | High | A flag on a parent of the directories of pent (`-w=~`) lets the child read and change its rules and `pent.toml`. | Fixed (review of step 4.2) | `test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |
| LS-6 | Medium | The child reads and runs the programs of each directory of `PATH`, also `~/.local/bin`, `~/.cargo/bin` and a directory below `/tmp`. | Fixed (step 4.1) | `test_a_path_dir_outside_the_system_paths_is_not_in_the_base` |
| LS-9 | High | With `-w` the child changes `.git/config` and `.git/hooks` of the workspace, and `git` on the host runs that code (SEC-5). | Fixed (review of step 10.1) | `containment_doc_claims::the_git_directory_of_the_workspace_runs_no_code_of_the_program`, `git_in_the_sandbox_still_commits_in_the_workspace`, `linux_git::tests::*` |

### LS-1 — Path Unix socket connect bypasses the file allowlist

**Severity: high. State: fixed.**

**The attack.** Landlock does not control `connect(2)` on a Unix socket
that has a path. The kernel also needs no file right to walk through a
directory. So the child connected to any socket file whose path it could
resolve, even when the socket was outside the profile and the directory was
not on the allowlist.

**The fix.** The supervisor makes each permitted connection itself. A
check that answers `SECCOMP_USER_NOTIF_FLAG_CONTINUE` would not close the
hole: the kernel reads the address again after the answer, so another
thread of the child could change it. The code is
`crates/pent-sandbox/src/linux_unixconn.rs`.

1. The filter traps `connect(2)`, `sendto(2)` with an address,
   `sendmsg(2)` and `sendmmsg(2)`. The supervisor reads the address one
   time from the memory of the child.
2. For a socket of a family that is not `AF_UNIX` the supervisor answers
   `CONTINUE`, as before. It takes the family from the socket
   (`SO_DOMAIN` on a copy of the descriptor), not from the address: the
   memory of the child is a time-of-check value (CT-1 in
   `docs/security/containment.md`).
3. For an `AF_UNIX` socket it never answers `CONTINUE` again. It resolves
   a relative path against `/proc/<pid>/cwd` and compares the canonical
   form with `SandboxConfig::unix_sockets`, which comes from the
   `unix_sockets` key of the profile. A path that does not canonicalize is
   refused.
4. For a path on the list the supervisor reads the kind of the socket of
   the child (`/proc/<pid>/fd/<fd>` gives the inode, `/proc/<pid>/net/unix`
   gives the type), makes its own socket of that kind, connects it to the
   canonical path, and gives it to the child with
   `SECCOMP_IOCTL_NOTIF_ADDFD` and `SECCOMP_ADDFD_FLAG_SETFD`. The new
   descriptor takes the number of the descriptor of the child, and the
   answer carries the value 0. The supervisor does not use
   `SECCOMP_ADDFD_FLAG_SEND`: that flag makes the system call return the
   number of the new descriptor, and `connect(2)` must return 0. The child
   waits in the notification during both steps, and a task that dies makes
   both of them fail with `ENOENT`.
5. Every other `AF_UNIX` path gets `EACCES`. An abstract name follows
   the network namespace: the supervisor makes the call on the socket of
   the child when the child has its own namespace, and refuses it with
   `--network unrestricted` (NET-4 in `docs/security/network.md`).

The control needs the supervisor, so `pent run` always starts it. The
filter traps only these calls and `connect(2)` to a loopback address
(step 9.1 removed the trap of the file calls). The cost is one
notification for each such call of the child.

**The family.** The filter does not refuse `socket(AF_UNIX, ...)` any
more: the child makes a socket of that family for its own use, and the
control of the address decides what it reaches. `socketpair(2)` stays
allowed too, so the usual IPC of a runtime keeps working.

**What the new descriptor cannot keep.** The socket of the child goes
away and the socket of the supervisor takes its number:

- `SO_PEERCRED` on the other side names pent, not the child. The user and
  the group are the same; the process identifier is not.
- Socket options and a `bind(2)` before the `connect(2)` are lost.
- A blocking connection ends after five seconds with `ETIMEDOUT`, where
  the kernel would wait. The limit stops one notification from holding the
  supervisor. A non-blocking socket keeps its timing: the supervisor
  connects without blocking and passes `EAGAIN` back.
- A refused call gives `EACCES`, also for a path that does not exist,
  where the kernel would give `ENOENT`.
- A socket that the child makes in one of its private directories (`/tmp`,
  `/var/tmp`, `/dev/shm`, `/run`) is reachable, with no rule: only a
  process of the sandbox can make a socket there (the forkserver of
  Python's `multiprocessing`, `tmux`). The supervisor opens the path in the
  view of the child (`/proc/<tid>/root`) and takes it only when the socket
  is on the device of a private directory of the child, and that device is
  not the device of the same directory on the host. A socket of the host
  that the workspace binds back, or that a link in the private `/tmp`
  points to, stays on the allowlist. The connection goes through the
  descriptor of the checked socket (2026-11-28; before, the child could not
  reach its own socket).

**What stays open.** Three limits of the control itself (NET-4):
`sendmmsg(2)` with a path gets `EACCES`, also for a path on the list; a
message with ancillary data to a named path on a datagram socket gets
`EOPNOTSUPP`; and a performed send comes from a socket of the
supervisor, which has no name, so an answer reaches nobody.

**The lower layer stays.** The private tmpfs over `/tmp`, `/var/tmp` and
`/run` and the masks of `ESCAPE_SOCKETS`, `RESOLVER_SOCKETS` and
`HOME_AGENT_SOCKETS` keep their place: they also hide the socket from a
program that only lists a directory.

**The evidence.** `test_unix_socket_connect_outside_the_rules` (no
`#[ignore]` any more), and in `crates/pent-sandbox/src/linux_watch.rs`:
`unix_connect_to_a_socket_on_the_list_works`,
`unix_connect_outside_the_list_gets_eacces`,
`unix_connect_to_an_abstract_name_is_refused`,
`unix_connect_works_for_a_datagram_socket`,
`a_tcp_connect_is_not_affected`,
`an_empty_list_permits_the_family_and_refuses_each_path`,
`sendto_a_socket_on_the_list_arrives`,
`sendto_outside_the_list_gets_eacces`,
`sendmsg_outside_the_list_gets_eacces`,
`an_abstract_address_works_in_a_private_network_namespace` and
`an_abstract_address_is_refused_without_a_network_namespace`. The
containment report adds `a_second_thread_cannot_change_the_address_family`
and `sendto_cannot_reach_a_socket_outside_the_rules`.

### LS-2 — `/tmp` is read-write and shared with the host

**Severity: low. State: fixed.**

**The attack.** The sandbox granted `/tmp` and `/var/tmp` read-write, and the
child shared them with the host. The child read the temporary files of other
programs and changed them. The child also planted a symbolic link so that a
host program wrote through it later. `/tmp` also held the sockets of LS-1: a
socket of a terminal multiplexer there makes the host server run a command
outside the sandbox.

**The fix.** The child gets an empty tmpfs over `/tmp`, `/var/tmp`,
`/dev/shm` (LS-4) and `/run` in its mount namespace, as bubblewrap does. `/var/run` is a symbolic link to
`/run` on most systems, and the tmpfs on `/run` covers it.

Pent binds back only what the session needs:

- the workspace of `pent run -w` and the `cwd` (a scratch workspace under
  `/tmp` keeps working; without `-w` the `cwd` is visible, but Landlock
  gives it no right, see LS-7);
- every configured path (read, read-write, execute, traversal, mounts);
- each directory of `PATH` whose canonical target is inside a system path
  (LS-6);
- the system paths: `/run/current-system`, `/run/booted-system`,
  `/run/wrappers/bin` and the graphics drivers of NixOS.

A tmpfs hides its mount point, so the child opens an `O_PATH` descriptor of
each source before the tmpfs mounts and binds from `/proc/self/fd/<n>`. The
`resolv.conf` of the proxy takes the same path, because the file lives under
the runtime directory. Its **mount point** can also be inside the tmpfs:
on a host with `systemd-resolved`, `/etc/resolv.conf` is a symbolic link
into `/run`. The parent reads the link chain first, and the child makes the
directory chain and the mount point inside the tmpfs. See NET-5 in
[`network.md`](network.md).

`XDG_RUNTIME_DIR` and a `TMPDIR` that points into a covered directory become
an empty directory inside the tmpfs, so that a program that reads them still
finds a place to write. A `TMPDIR` outside the covered directories stays as
it is.

Each tmpfs is `nosuid` and `nodev`. `/tmp`, `/var/tmp` and `/dev/shm` keep
the mode `1777`; `/run` keeps `0755`. No tmpfs has a `size=` option, so each takes the
kernel default of half of the memory, the same limit that a distribution
gives `/tmp`. A build writes large temporary files, and a smaller limit
breaks it.

There is **no setting** to share `/tmp` or `/run` with the host. A setting
needs a field in `pent-settings`, a CLI flag and a profile key, and the
bind-back list already covers the case that a user needs (a workspace or a
configured path under `/tmp`).

The mask of `/run/user/<uid>` is not needed any more: a tmpfs covers it. A mask on a path that the tmpfs removed would
fail, so pent drops each mask that a private tmpfs already hides.

**The evidence.** `test_tmp_not_shared_with_host`,
`test_tmp_unix_socket_unreachable`, `test_run_not_shared_with_host` and
`test_workspace_under_tmp_still_works`.

### LS-3 — `/proc` grants read of other host processes

**Severity: medium. State: fixed.**

**The attack.** The sandbox granted read access to all of `/proc`. A file such
as `/proc/<pid>/cmdline` is world-readable, so the child read the command line
of every host process of the same user. A command line often holds a token or
a password (for example `mysql -p<password>`). A background process of the
child also kept running after pent exited: `PR_SET_PDEATHSIG` covers only the
direct child.

The user namespace does protect the sensitive files: a read of
`/proc/<pid>/environ` and a signal to a host process both fail, because the
child is in a child user namespace with no ptrace right over host processes.
Only the world-readable files leaked.

**The fix.** The child runs in a new PID namespace (`CLONE_NEWPID`) with a
private `proc` mount. A new `proc` mount needs a new PID namespace: the
kernel asks for `CAP_SYS_ADMIN` in the user namespace that owns the PID
namespace of the caller, and the host PID namespace belongs to the initial
user namespace. (`unshare -rm` fails with EPERM; `unshare -rmp --fork`
works.)

`unshare(CLONE_NEWPID)` does not move the caller, so the `pre_exec` hook
forks twice:

1. **the stub**, in the old PID namespace. It is the direct child of pent, so
   its wait status is the status that pent reports.
2. **PID 1 of the new namespace**. It reaps the orphans of the session. When
   it exits, the kernel ends every other process of the namespace.
3. **the command**, PID 2.

The command must not be PID 1. The kernel drops each signal that has the
default action for the init of a namespace (`SIGNAL_UNKILLABLE`), so neither
`kill` nor the terminal could stop the command.

What this changes, and how pent keeps it correct:

- **The exit status.** Each supervisor ends like the process that it waits
  for: `_exit` with the same code, or the same signal with the default action
  restored.
- **The signal that pent re-raises.** PID 1 of a namespace cannot end itself
  with a signal, so it sends the wait status of the command to the stub
  through a pipe, and the stub ends itself with that status. Pent then
  re-raises the real signal.
- **The signals that pent forwards.** Pent sends `SIGTERM`, `SIGHUP`,
  `SIGUSR1` and `SIGUSR2` to its direct child, so each supervisor installs a
  handler for them and passes them on. The terminal sends `SIGINT`, `SIGQUIT`
  and `SIGWINCH` to the whole process group; a process group holds its
  members across a PID namespace, so the command gets these signals directly
  and needs no relay. A `SIGTERM` that carries the value of
  `pent_sandbox::request_end` (`sigqueue(3)`) is different: the supervisor
  sends `SIGKILL` in its place. Pent sends this request when a session ends
  early (`SessionCleanup`); the outer stub then kills PID 1, and the kernel
  ends the namespace.
- **`PR_SET_PDEATHSIG`.** `fork` clears it, so each step sets it again. Pent
  dies, the stub gets `SIGKILL` (the stub of a run with no PID namespace
  gets `SIGTERM`; see LS-3 below), PID 1 gets `SIGKILL` (a signal from an
  ancestor namespace is forced, and a forced `SIGKILL` reaches the init of a
  namespace), and the kernel then ends the whole namespace.
- **The seccomp supervisor.** `SECCOMP_IOCTL_NOTIF_RECV` gives the PID in
  the PID namespace of the **reader**, and the reader is the supervisor
  thread of pent, in the host namespace. The supervisor reads `/proc/<pid>`
  and `process_vm_readv` from the host side, so each call that it controls
  names the right process.
- **The orphans.** Orphans of the command reparent to PID 1 of the
  namespace, not to pent. When the command exits, PID 1 exits, and the
  kernel ends each orphan.
- **The proxy listeners.** The command makes them in the new network
  namespace and sends them to pent over a socket pair, as before. Each
  supervisor closes every descriptor that it inherited, so the error pipe of
  `Command::spawn` ends and the spawn returns.

Until step 9.1 watch mode took the PID namespace too, and its PID 1 waited
for the orphans (`Orphans::Wait`). Step 9.1 removed watch mode and that
wait.

**The evidence.** `test_proc_cmdline_of_host_process_denied`,
`test_background_process_does_not_outlive_pent`,
`test_exit_status_passes_through_the_namespace` and
`test_signal_status_passes_through_the_namespace`.

### LS-3 in a container — the kernel refuses the private `proc`

**State: the protection is absent, and pent says so.**

Inside a container `pent run` gave `EPERM` for every command, with the
message `pent: cannot mount a private /proc`. A container runtime hides a
part of `/proc` with its own mounts, for example on `/proc/acpi` and on
`/proc/kcore`. The kernel gives a new `proc` mount to a process that has no
privilege on the host only when the mount namespace already holds a `proc`
mount that hides nothing. The rule is `mount_too_revealing` in
`fs/namespace.c`: it walks the mounts of the namespace and looks for a
`proc` mount whose root is the root of the filesystem, whose flags are not
narrower than the new flags, and which has no locked child mount over a
directory that is not permanently empty. Each inherited mount of a child
user namespace is locked (`lock_mnt_tree` in `copy_mnt_ns`), thus the masks
of the runtime make the inherited `/proc` "too revealing", and the new
mount gets `EPERM`.

**A mount at another target does not help.** The rule looks at the mounts
of the namespace, not at the target. A mount of `proc` on a fresh empty
directory inside a new tmpfs gives the same `EPERM`, so an `MS_MOVE` of it
onto `/proc` never runs. The measurement, on this host, with the masks of a
container simulated in an outer user namespace:

```
--- way 0: mount proc directly on /proc ---
mount: /proc: fsmount() failed: VFS: Mount too revealing.
--- way 1: mount proc on a fresh dir, then move ---
mount: /tmp/pentscratch/proc: fsmount() failed: VFS: Mount too revealing.
mount: /proc: wrong fs type, bad option, bad superblock ...
```

Pent also cannot clear the masks: `umount` of a locked mount gives
`EINVAL`, and so does a move of the inherited `/proc` away.

**The fix.** The decision comes before the `unshare`. A child that is
already in a new PID namespace cannot leave it, and the `/proc` that it
inherits then names the processes of another namespace, which confuses each
tool that reads it. Thus the PID namespace and the private `proc` mount go
together: `proc_isolation` in `linux.rs` probes one time for the life of the
process, as `check_user_namespaces` does. The probe forks, unshares a user
namespace, a mount namespace and a PID namespace, writes the identity maps,
forks again, and the grandchild mounts a new `proc` over `/proc`. The exit
status carries the answer. Each mount of the probe lives in the mount
namespace of the grandchild, so the probe changes nothing.

Where the answer is `ProcIsolation::Shared`, pent runs the command without
the PID namespace and without the private `proc`, and it never fails the
run. `pent run` and `pent check` each print the same five
lines (the fifth since SEC-8 of `docs/audit/security-10.1.md`):

```
▲ pent cannot give the command a private /proc: the kernel refuses the mount with EPERM
▲ a mount hides a part of /proc (/proc/acpi, /proc/kcore), as a container runtime does
▲ thus the command keeps the PID namespace of this host and sees each process of it
▲ the command reads /proc/<pid>/cmdline of a neighbour, and a command line can hold a token
▲ the command can send a signal to each process of this user: pentd, the monitor, the shell
```

The warning names the error number (`EPERM`), not the message of the C
library ("Operation not permitted"): that message is the one that a denied
access prints, and a reader of the output must not confuse the two.

**What the user keeps, and what the user loses.** The file rules, the
network rules, the private temporary directories, the masks and the control
of each Unix socket hold without the PID namespace. The user loses the
private view of the processes, and the command can send a signal to each
process of the user: `kill(2)` checks the user ID, not the user namespace,
so the command can end pentd, `pent monitor` or the shell (SEC-8; the
evidence: `a_shared_proc_names_what_the_command_can_see`). A full fix
traps `kill(2)`, `tgkill(2)` and `pidfd_open(2)` in the supervisor; pent
does not do this yet. Since step 9.6 the end
of the orphans holds too: the stub, the first fork of the sandbox and the
parent of the command, is a child subreaper (`PR_SET_CHILD_SUBREAPER`, no
privilege). Each orphan of the command goes to the stub, and when the
command exits, the stub sends `SIGKILL` to each child that its list names
(`/proc/thread-self/children`), reaps it, and repeats until it has none.
Only the stub reaps its children, so a listed PID cannot go to another
process before its kill, and the stub never calls `kill(0)` or
`kill(-1)`. Without FUSE areas the stub stays in the user namespace of
pent, so the walk of the context of a question stops at it (RN-31).

These rules keep the end of the orphans correct:

- **The reaping during the run.** An orphan that ends during the run is a
  zombie of the stub, and each zombie holds a PID (`pids.max`,
  `RLIMIT_NPROC`). Without FUSE areas the stub waits with
  `waitpid(-1)` and reaps each child at once. With FUSE areas it serves the
  grafts in a poll loop; the loop wakes at least one time in 250 ms, and the
  stub then reaps each finished child that is not the command
  (`waitid(WNOWAIT)`, then `waitpid`). It does not reap the command there:
  the status of the command is the status of the run.
- **The death of pent.** The parent-death signal of the stub is `SIGTERM`,
  not `SIGKILL`. When pent dies, the handler of the stub sees that its
  parent changed, sends `SIGKILL` to the command, and the stub then ends
  the orphans and exits. Each other `SIGTERM` goes on to the command, so
  that `kill -TERM` of pent still lets the command stop in its own way.
- **An early end of the session.** When a session ends early,
  `SessionCleanup` sends the request of `pent_sandbox::request_end` (a
  `SIGTERM` with a value) and waits at most 2 s for the child. The stub
  sends `SIGKILL` to the command and ends the orphans. Pent sends `SIGKILL`
  to the child only when it is still there after the 2 s.
- **The deadline.** After the first `SIGKILL`, the stub waits at most 5 s
  for its children (`WNOHANG`, a pause of 10 ms between two reads). A
  process in an uninterruptible sleep does not die before its sleep ends.
  When the deadline passes, the stub writes one line that gives the number
  of children that are left, and it ends like the command.

**The limit.** On a kernel with Landlock ABI below 6 there is no signal
scope, so the program can send `SIGKILL` to the stub (`kill -9` of its
parent). No process can catch `SIGKILL`: the stub dies before it ends the
orphans, the command dies from its own parent-death signal, and each other
process of the tree goes to the init of the container and can outlive the
run. A `SIGKILL` from outside the sandbox to the stub has the same effect.
With a PID namespace the kernel ends the namespace in that case, and with
Landlock ABI 6 or later the program cannot send a signal to the stub.

One property of this finding does not hold:

- The command sees each process of the container and reads
  `/proc/<pid>/cmdline` of a neighbour.

The test `linux::tests::no_orphan_outlives_the_command_without_a_pid_namespace`
runs without the PID namespace (a switch that only the tests of the crate
can set), with and without FUSE areas, with a background child and with a
double fork. It checks that the exit status passes through, that the stub
is the parent of the command, and that no background process writes its
file after the run. More tests of the same switch:

- `the_stub_reaps_the_orphans_that_end_during_the_run`: the command leaves
  40 orphans that end after 0.5 s, and the test reads `/proc/<pid>/stat` of
  each child of the stub. It expects no zombie while the command still runs,
  with and without FUSE areas.
- `a_request_to_end_kills_the_command_and_the_orphans`: the command ignores
  `SIGTERM`. A plain `SIGTERM` does not end the run; the request of
  `request_end` ends it with `SIGKILL`, and no background process writes its
  file after the end. The test also runs with a PID namespace.
- `the_death_of_pent_ends_the_orphans_without_a_pid_namespace`: a child
  process of the test plays pent and starts the session, and the test kills
  it with `SIGKILL`. The command and its background process must die.
- `the_end_of_the_orphans_stops_at_the_deadline` and the other unit tests of
  `end_tree` drive a model of the tree: a stuck child ends the loop at the
  deadline, and each level of a tree comes up and dies.
- `commands::session::tests::the_cleanup_kills_a_child_that_stays_after_the_grace`
  and `the_cleanup_asks_the_child_to_end_first` (crate `pent`) check the
  grace of `SessionCleanup`.

**The evidence.** `hidden_proc_paths` reads the layout of the host from the
content of `/proc/self/mountinfo`, and the unit tests give it the layout of
a plain host and the layout of a container as data
(`a_plain_host_hides_no_part_of_proc`,
`a_container_hides_the_masked_paths_of_proc`). The tests of the probe are
`the_probe_answers_and_leaves_no_process_behind` and
`the_probe_costs_one_fork_for_the_life_of_the_process`, and
`the_mount_step_follows_the_answer_of_the_probe` states that the PID
namespace flag and the private `proc` mount always agree. Each test of the
two properties above calls `private_proc_ready` (in
`crates/pent/tests/common/e2e.rs`) or `skip_without_private_proc` (in
`crates/pent/tests/security_linux_sandbox.rs`) first. Those helpers print
`SKIP (container)` with the reason, also with `PENT_REQUIRE_ALL_TESTS=1`,
and the same tests run and pass outside a container.

## The base (step 4.1)

Since step 5.3 the base has a second half: each directory outside it is a
FUSE area. Landlock gives all rights on each FUSE root, and the FUSE server
applies the same grants (`fuse.md`, AR-1 to AR-8). Step 9.1 removed the
overlay, which a run with no FUSE area used before.

The base is what each run gets with no rule and no question (section 4 of
`docs/design/pent.md`). Step 4.1 adds three items and removes one.

### LS-4 — `/dev/shm` of the host

**The attack.** Landlock gave no right on `/dev/shm`, so a program that
needs shared memory or a POSIX semaphore (Python `multiprocessing`) failed.
A rule or a flag for `/dev/shm` gave the shared memory of the host: the
segments of other programs of the user, and a place to plant a file that a
host program opens later.

**The fix.** `/dev/shm` is a private directory (`PRIVATE_DIRS`): an empty
tmpfs, `nosuid`, `nodev`, mode `1777`. Landlock gives it read-write
(`TEMP_PATHS`). `HIDDEN_ROOTS` in `pent-settings` names it too, because the
two lists must agree.

**The evidence.** `test_dev_shm_is_private` (a host file stays hidden and
unchanged, the child writes its own file, and the file does not reach the
host), `test_python_multiprocessing_works`, and the unit tests
`test_private_dirs_cover_tmp_and_run` and `test_dev_paths_are_minimal`.

### LS-5 — `/etc/machine-id`

**The attack.** `/etc` is in the base for read. `machine-id` is a fixed
identifier of the machine: a program can send it out and link each run on
this machine. Some distributions keep a copy in
`/var/lib/dbus/machine-id`. `/var` is not in the base, but a rule for
`/var/lib/dbus` would show the copy.

**The fix.** The child sees a random identifier for each run, in the format
of systemd (32 lowercase hexadecimal digits, version 4). A D-Bus client or a
library of systemd keeps working. The parent takes 16 bytes from
`getrandom(2)`. The child mounts a small tmpfs on a stage inside its private
`/tmp`, writes the file, binds it read-only over the canonical path of
`/etc/machine-id` and of the copy of D-Bus when it is a separate file
(`MACHINE_ID_PATHS`), then detaches the tmpfs and removes the stage. D-Bus
thus sees one identifier. The bind
keeps the file alive. When the child cannot write a random identifier (no
private tmpfs, or no random bytes), it binds `/dev/null` over the file, so
the mask never goes away in silence.

**The evidence.** `test_machine_id_is_random_for_each_run` (the identifier
differs from the host and between two runs, the write fails, and no stage
stays), `a_machine_id_has_the_form_of_systemd`,
`two_plans_give_two_machine_ids` and
`the_machine_id_mask_covers_each_copy_one_time`. The host of the tests
has no copy of D-Bus, so only the unit test covers the second target.

### LS-6 — the directories of `PATH`

**The attack.** Pent gave read and execute to each directory of `PATH`.
`~/.local/bin`, `~/.cargo/bin` and `~/.npm-global/bin` hold the programs
of the user, and the child read and ran them with no rule. A directory of
`PATH` below `/tmp` came back into the private tmpfs.

**The fix.** `base_path_dirs` keeps a directory of `PATH` only when its
canonical target is inside a system path (`SYSTEM_PATHS`: `/usr/bin`,
`/usr/sbin`, `/bin`, `/sbin`, `/usr/lib`, `/usr/share`, `/etc`,
`/nix/store`, `/run/current-system`, `/run/wrappers/bin`). A link such as
`~/.nix-profile/bin` reaches `/nix/store` and stays. `/usr/local/bin`
does not stay.

The directory of the command itself still gets read and execute
(`binary_grant_dirs`), so `pent run claude` starts with no rule; phase 5
kept this grant. Since step 7.9 the grant never covers a directory of pent
or a location that the guard list keeps from an exec (a credential): the
check is the one of the classes of pentd (`Classifier::subtree_holds_guard_for`,
with the directories of pent of `XDG_CONFIG_HOME`, `XDG_STATE_HOME` and the
runtime directory), not a shorter list of its own. Each candidate directory
is made absolute against the working directory of the run and resolved
before the check, and the grant names the resolved directory: the `.` of
`pent run ./script.sh` in the home directory, or a link into `~/.ssh`,
gets no grant (`tests::a_grant_never_covers_a_location_of_the_guard_list`,
`tests::a_grant_resolves_a_relative_or_linked_directory`). The check knows
the home directory of the environment of the program and the real one, so
`--env HOME=...` keeps the guards of both
(`tests::a_grant_checks_each_home_directory`). With no home directory, a
directory of pent, a parent of one or a directory inside one still gets no
grant (`tests::a_grant_without_a_home_never_covers_a_directory_of_pent`). The
list of the directories of pent is the one of the pent class of pentd
(`PentDirs::all_from_env`,
`store::tests::the_list_of_pent_dirs_holds_the_runtime_config_and_state`).

**The evidence.** `test_a_path_dir_outside_the_system_paths_is_not_in_the_base`,
`a_path_directory_below_a_private_directory_stays_hidden` and
`the_base_holds_a_path_dir_only_inside_a_system_path`.

### LS-7 — the workspace (step 4.2)

**The attack.** Landlock gave the working directory all rights in each
run. A program started in a directory that it should only read (a clone
of an unknown repository, the home directory) changed each file below it.

**The fix.** The workspace is in the base only with `pent run -w`, or
`-w=DIR` for another directory. `SandboxConfig::workspace` is `None`
without the flag, so no Landlock rule names the working directory. The
flag gives list, read, write and exec (exec goes in phase 5), and it is an
answer in advance for this run, never a rule. `--data-dir` is gone: it gave
a second read-write directory with no question.

**The evidence.** `test_the_workspace_is_in_the_base_only_with_the_flag`
(no read and no write without the flag, both with `-w`, and only DIR with
`-w=DIR`), `test_a_workspace_that_is_not_a_directory_stops_the_run` and
`a_run_with_no_workspace_gives_the_cwd_no_right`.

### LS-8 — the files of pent under a flag

**The attack.** A rule on a parent of the directories of pent stays out of
Landlock (RN-5), but a flag did not: `-w=~` or `--write ~/.local` gave the
child the rules of its key and `pent.toml`. The child could write an allow
rule for its next run.

**The fix.** The sandbox hides the config and the state directory of pent
(`pent_file_dirs`) with an empty, read-only tmpfs in each enforced run,
as it hides the runtime directory. A write there fails with EROFS. A
directory that a private tmpfs hides already gets no mask: it is not there for the child. The
pent class of the chain refuses each such access before the flags. `.pent`
of the working directory and of the workspace stays read-only also under
`--write`, because a run without `-w` can still get write access to the
working directory.

**The evidence.** `test_a_flag_over_a_parent_does_not_open_the_files_of_pent`
and `test_dot_pent_of_the_cwd_stays_read_only_under_a_write_flag`.

### LS-9 — the git directory of the workspace

**The attack.** `-w` gives the child the whole workspace, also
`<workspace>/.git/config` (`core.fsmonitor`, `core.hooksPath`, an alias)
and `<workspace>/.git/hooks`. `git status` or `git commit` of the user on
the host then runs a command of the child with all the rights of the user
(SEC-5 in `docs/audit/security-10.1.md`).

**The fix.** `linux_git.rs` finds the nearest repository of the working
directory and of the workspace (the directory itself or its nearest parent
with a `.git`). In the mount namespace of the sandbox, before FUSE covers
an area:

- the git directory, and the common directory of a worktree (from its
  `.git` file and its `commondir` file), is bound onto itself. A mount
  point cannot be renamed or removed (`EBUSY`), so the child cannot move
  the git directory away and put a new one in its place;
- `config`, `hooks` and `config.worktree` of the repository, and the `.git`
  file and the `commondir` file of a worktree, are read-only binds onto
  themselves, wherever the common directory is. A path that a private
  tmpfs hides is not there for the child and gets no mount.

A repository with a `HEAD` and no `hooks` or no `config` gets an empty one
before the mounts, as `git init` makes them. `git add`, `git commit`,
`git fetch` and the other commands that write the objects, the refs and
the index still work; `git config` and `git remote add` fail.

**The limits.** A `.git` that is a symbolic link can be replaced: a mount
point is never a link. A missing `commondir` can be made in the git
directory of a main repository, and then `git` reads the config of
another directory. The config and the hooks of a submodule
(`.git/modules`) stay writable. A repository that the child makes during
the run (`git init`) has no protection: the user must not run `git` in a
repository that a sandboxed program made.

**The evidence.** `the_git_directory_of_the_workspace_runs_no_code_of_the_program`
(the config, the hook, a move and a removal of the git directory),
`git_in_the_sandbox_still_commits_in_the_workspace` (a real `git add` and
`git commit` in the sandbox, and `git config` fails), and
`linux_git::tests::a_repository_pins_its_git_directory_and_keeps_config_and_hooks`,
`a_worktree_protects_the_common_directory_of_its_repository`,
`a_bad_git_file_adds_no_directory`.

### The CPU files and the limits of the cgroup

A runtime sizes its thread pool from `/sys/devices/system/cpu` and from the
limits of its cgroup. The base gives read on `/sys/devices/system/cpu`, and
on the limit files (`CGROUP_LIMIT_FILES`: `cpu.max`, `memory.max`,
`pids.max`, ...) of the own cgroup and of each parent. Go and the JVM walk
up the tree and take the smallest limit. The lists of processes
(`cgroup.procs`, `cgroup.threads`) stay closed: they name the processes of
the host in the same cgroup. Only the unified hierarchy (cgroup v2) gets
the files. A path in `/proc/self/cgroup` with a `.` or a `..` component
gives no file.

**The evidence.** `test_cpu_and_cgroup_limits_are_readable`,
`the_unified_cgroup_comes_from_the_line_of_cgroup_v2` and
`the_limit_files_come_from_the_cgroup_and_its_parents`.

## The mounts of the watch guard (removed)

Watch mode did not sandbox the program: it recorded what the program did
and blocked the dangerous accesses with mounts (`plan_guard`). Step 9.1
removed watch mode, the guard mounts and the recorder of the files.

**H-13 — gone with the mounts.** `plan_guard` enumerated only the direct
children of a `GuardTarget::FilesInDir` directory, so a key in a
subdirectory got no mount (fixed in `842ad66`). The mounts are gone. The
classes of pentd use `GuardRule::matches`, which matches a file at any
depth below the directory, so such an access is sensitive (CL-2 and CL-3
in [rules.md](rules.md)).

**H-14 — fixed.** `guard_rules_with` moved only the `PentFiles` rules to
the XDG directories of the session. Now each rule below `.config` and
`.local/state` follows the roots of the user (`918b6db`). CL-9 in
[rules.md](rules.md) holds it, with
`p4_persistence_rules_follow_the_xdg_config_directory`.

## Verified defenses

Each test below passes. It guards a defense that works.

| Defense | Test |
|---------|------|
| A read of a file outside the profile is denied. | `test_read_outside_the_rules_denied` |
| A write of a file outside the profile is denied. | `test_write_outside_the_rules_denied` |
| A connect to an abstract Unix socket of a host process fails. | `test_abstract_unix_socket_blocked` |
| A connect to a path Unix socket outside the profile fails. | `test_unix_socket_connect_outside_the_rules` |
| The user runtime directory `/run/user/<uid>` is an empty directory. | `test_runtime_dir_masked` |
| A host file under `/tmp` is not visible. | `test_tmp_not_shared_with_host` |
| A host socket in `/tmp` is not reachable. | `test_tmp_unix_socket_unreachable` |
| `/run` holds only the system paths that pent binds back. | `test_run_not_shared_with_host` |
| A workspace under `/tmp` still works. | `test_workspace_under_tmp_still_works` |
| A signal to a host process fails with EPERM. | `test_signal_to_host_process_denied` |
| A read of a host process environment fails with EACCES. | `test_proc_environ_of_host_process_denied` |
| A read of a host process command line fails. | `test_proc_cmdline_of_host_process_denied` |
| A background process does not outlive pent. | `test_background_process_does_not_outlive_pent` |
| The exit code and the signal of the command reach the caller. | `test_exit_status_passes_through_the_namespace`, `test_signal_status_passes_through_the_namespace` |
| The child cannot make a new mount namespace or unmount a mask. | `test_cannot_unshare_or_umount` |
| `ioctl(TIOCSTI)` fails with EPERM (no keystroke injection). | `test_tiocsti_blocked` |
| `/dev/shm` is an empty private tmpfs that the child can write. | `test_dev_shm_is_private` |
| Python `multiprocessing` works. | `test_python_multiprocessing_works` |
| The child sees a random `machine-id` for each run, read-only. | `test_machine_id_is_random_for_each_run` |
| The child reads the CPU files and the limits of its cgroup, not `cgroup.procs`. | `test_cpu_and_cgroup_limits_are_readable` |
| A directory of `PATH` outside the system paths is not in the base. | `test_a_path_dir_outside_the_system_paths_is_not_in_the_base` |
| The working directory is in the base only with `-w`. | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| A flag on a parent does not open the files of pent. | `test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |

## The next step

Every finding of this report is fixed. The open points are smaller:

- The three limits of the control of the Unix sockets (see LS-1, "What
  stays open"): `sendmmsg(2)` with a path, a message with ancillary data
  to a named path on a datagram socket, and the answer to a performed
  send.
