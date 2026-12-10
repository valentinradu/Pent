# Security audit: the Linux filesystem and process sandbox

This report covers the sandbox of `pent run`: the base, the private
directories, the PID namespace, the control of Unix sockets and the masks.
The attacker is the program in the sandbox. It wants to read or write
outside its rules, run code outside the sandbox, or reach another process.

The host of the audit is NixOS, Linux 7.1, Landlock ABI 6, with
unprivileged user namespaces and no root. The tests are in
`crates/pent/tests/security_linux_sandbox/`, unless a row names another
place. Each test runs the real `pent` binary in an isolated `HOME` and XDG
directory, and makes its own victim resource. A test skips with a message
when the sandbox or `python3` is not available.

## Findings

| ID | Severity | Attack | State | Test |
|----|----------|--------|-------|------|
| LS-1 | High | The child connects to a Unix socket with a path outside its rules. | Fixed | `test_unix_socket_connect_outside_the_rules` |
| LS-2 | Low | The child reads and changes host files under `/tmp`. | Fixed | `test_tmp_not_shared_with_host` |
| LS-3 | Medium | The child reads the command line of a host process. | Fixed on a host; in a container the protection is absent, with a warning, and the end of the orphans still holds | `test_proc_cmdline_of_host_process_denied`, `no_orphan_outlives_the_command_without_a_pid_namespace`, `the_stub_reaps_the_orphans_that_end_during_the_run`, `a_request_to_end_kills_the_command_and_the_orphans`, `the_death_of_pent_ends_the_orphans_without_a_pid_namespace`, `the_end_of_the_orphans_stops_at_the_deadline` |
| LS-4 | Low | The child reads and changes the shared memory of the host in `/dev/shm`, when a rule gives `/dev/shm`. | Fixed | `test_dev_shm_is_private` |
| LS-5 | Low | The child reads `/etc/machine-id`, a fixed identifier of the machine (and its copy in `/var/lib/dbus`, when a rule gives it). | Fixed | `test_machine_id_is_random_for_each_run` |
| LS-6 | Medium | The child reads and runs the programs of each directory of `PATH`, also `~/.local/bin`, `~/.cargo/bin` and a directory below `/tmp`. | Fixed | `test_a_path_dir_outside_the_system_paths_is_not_in_the_base` |
| LS-7 | Medium | The child reads and writes the working directory with no flag and no rule. | Fixed | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| LS-8 | High | A flag on a parent of the directories of pent (`-w=~`) lets the child read and change its rules and `pent.toml`. | Fixed | `test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |
| LS-9 | High | With `-w` the child changes `.git/config` and `.git/hooks` of the workspace, and `git` on the host runs that code (SEC-5). | Accepted by design | No test: `-w` gives the workspace; see the threat model in [README.md](README.md). |

### LS-1 — a Unix socket with a path

**The attack.** Landlock does not control `connect(2)` to a Unix socket
that has a path, and the kernel needs no file right to walk through a
directory. So the child could connect to each socket file that it could
resolve.

**The fix** (`crates/pent-sandbox/src/linux_unixconn.rs` and
`linux_unixconn/`). The supervisor
makes each permitted connection itself. An answer
`SECCOMP_USER_NOTIF_FLAG_CONTINUE` does not close the hole: the kernel
reads the address again after the answer, and another thread of the child
can change it.

1. The filter traps `connect(2)`, `sendto(2)` with an address,
   `sendmsg(2)` and `sendmmsg(2)`. The supervisor reads the address one
   time from the memory of the child.
2. The supervisor takes the family from the socket (`SO_DOMAIN` on a copy
   of the descriptor), not from the address (CT-1 in
   [containment.md](containment.md)). A socket of another family gets
   `CONTINUE`.
3. For an `AF_UNIX` socket it never answers `CONTINUE`. It resolves a
   relative path against `/proc/<tid>/cwd` and compares the canonical path
   with `SandboxConfig::unix_sockets`: the socket rules of the key and
   `--unix-socket`. A path that does not canonicalize is refused. A path
   below the runtime directory of pent never enters the list (PD-10).
4. For a path on the list it makes its own socket of the same kind,
   connects it, and gives it to the child with `SECCOMP_IOCTL_NOTIF_ADDFD`
   and `SECCOMP_ADDFD_FLAG_SETFD`. The new descriptor takes the number of
   the descriptor of the child, and `connect(2)` returns 0.
5. Another path asks the chain of deciders (RN-20 in [run.md](run.md)).
   Without an "allow" the child gets `EACCES`. An abstract name follows
   the network namespace: the supervisor makes the call on the socket of
   the child when the child has its own namespace, and refuses it with
   `--network unrestricted` (NET-4 in [network.md](network.md)).

`pent run` always starts the supervisor. The filter traps only these calls
and `connect(2)` to a loopback address, so the cost is one notification
for each such call. The filter does not refuse `socket(AF_UNIX, ...)`, and
`socketpair(2)` works: the control of the address decides what the socket
reaches.

**What the new descriptor cannot keep.** The socket of the supervisor
takes the number of the socket of the child:

- `SO_PEERCRED` on the other side names pent, not the child. The user and
  the group are the same; the process identifier is not.
- Socket options and a `bind(2)` before the `connect(2)` are lost.
- A blocking connection ends after 5 s (`CONNECT_LIMIT`) with `ETIMEDOUT`,
  so one notification cannot hold the supervisor. A non-blocking socket
  keeps its timing: the supervisor passes `EAGAIN` back.
- A refused call gives `EACCES`, also for a path that does not exist.

**A socket of the sandbox.** A socket that the child makes in one of its
private directories (`/tmp`, `/var/tmp`, `/dev/shm`, `/run`) is reachable
with no rule: only a process of the sandbox can make a socket there (the
forkserver of Python `multiprocessing`, `tmux`). The supervisor opens the
path in the view of the child (`/proc/<tid>/root`). It takes the socket
only when the socket is on the device of a private directory of the child,
and that device is not the device of the same directory on the host. It
connects through the descriptor of the checked socket. A socket of the
host that the workspace binds back, or that a link in the private `/tmp`
points to, stays under the control of the list.

**What stays open.** Three limits of the control (NET-4): `sendmmsg(2)`
with a path gets `EACCES`, also for a path on the list; a message with
ancillary data to a named path on a datagram socket gets `EOPNOTSUPP`; a
performed send comes from a socket of the supervisor, which has no name, so
an answer reaches nobody.

**The lower layer.** The private tmpfs over `/tmp`, `/var/tmp` and `/run`
and the masks of `ESCAPE_SOCKETS`, `RESOLVER_SOCKETS` and
`HOME_AGENT_SOCKETS` stay. They also hide the socket from a program that
only lists a directory.

**The evidence.** `test_unix_socket_connect_outside_the_rules`, and in
`crates/pent-sandbox/src/linux_watch/tests/unix_connect.rs`:
`unix_connect_to_a_socket_on_the_list_works`,
`unix_connect_outside_the_list_gets_eacces`,
`unix_connect_to_an_abstract_name_is_refused`,
`unix_connect_works_for_a_datagram_socket`, `a_tcp_connect_is_not_affected`,
`an_empty_list_permits_the_family_and_refuses_each_path`; and in
`linux_watch/tests/unix_send.rs`:
`sendto_a_socket_on_the_list_arrives`, `sendto_outside_the_list_gets_eacces`,
`sendmsg_outside_the_list_gets_eacces`,
`an_abstract_address_works_in_a_private_network_namespace` and
`an_abstract_address_is_refused_without_a_network_namespace`.
[containment.md](containment.md) adds
`a_second_thread_cannot_change_the_address_family` and
`sendto_cannot_reach_a_socket_outside_the_rules`.

### LS-2 — a private `/tmp` and `/run`

**The attack.** The child shared `/tmp` and `/var/tmp` with the host. It
read and changed the temporary files of other programs, and it could plant
a symbolic link that a host program wrote through later. `/tmp` also held
sockets: a socket of a terminal multiplexer makes the host server run a
command outside the sandbox.

**The fix.** The child gets an empty tmpfs over `/tmp`, `/var/tmp`,
`/dev/shm` (LS-4) and `/run` in its mount namespace (`PRIVATE_DIRS`).
`/var/run` is a link to `/run` on most systems, so the tmpfs covers it.
Pent binds back only what the session needs, each path itself and never a
parent (`bind_back_paths`, NET-3):

- the workspace of `-w` and the working directory (without `-w` the
  working directory is visible, but Landlock gives it no right, LS-7);
- each configured path (a rule, a flag, a mount);
- each directory of `PATH` whose canonical target is inside a system path
  (LS-6);
- the system paths `/run/current-system`, `/run/booted-system`,
  `/run/wrappers/bin` and the graphics drivers of NixOS.

A tmpfs hides its mount point, so the child opens an `O_PATH` descriptor
of each source before the tmpfs mounts, and binds from
`/proc/self/fd/<n>`. The `resolv.conf` of the proxy takes the same way.
When `/etc/resolv.conf` is a link into `/run`, the child makes the mount
point inside the tmpfs (NET-5 in [network.md](network.md)).

`XDG_RUNTIME_DIR`, and a `TMPDIR` inside a covered directory, become an
empty directory inside the tmpfs. A `TMPDIR` outside them stays as it is.

Each tmpfs is `nosuid` and `nodev`. `/tmp`, `/var/tmp` and `/dev/shm` have
the mode `1777`, and `/run` has `0755`. No tmpfs has a `size=` option: a
build writes large temporary files, so each tmpfs takes the default of the
kernel, half of the memory. No setting shares `/tmp` or `/run` with the
host: the list of binds already covers a workspace or a configured path
under `/tmp`. Pent drops each mask that a private tmpfs already hides.

**The evidence.** `test_tmp_not_shared_with_host`,
`test_tmp_unix_socket_unreachable`, `test_run_not_shared_with_host` and
`test_workspace_under_tmp_still_works`.

### LS-3 — the processes of the host

**The attack.** `/proc/<pid>/cmdline` is world-readable, so the child read
the command line of each process of the user. A command line can hold a
token (`mysql -p<password>`). The user namespace already protects
`/proc/<pid>/environ` and the signals to a host process.

**The fix.** The child runs in a new PID namespace with a private `proc`
mount. A new `proc` mount needs a new PID namespace, because the host PID
namespace belongs to the initial user namespace. `unshare(CLONE_NEWPID)`
does not move the caller, so the `pre_exec` hook forks twice
(`fork_pid_namespace`):

1. **The stub**, in the old PID namespace. It is the direct child of pent,
   so its status is the status of the run.
2. **PID 1 of the new namespace.** It reaps the orphans. When it exits,
   the kernel ends each other process of the namespace.
3. **The command**, PID 2. The command is never PID 1: the kernel drops
   each signal with the default action for the init of a namespace, so
   nothing could stop it.

The rules that keep this correct:

- **The exit status.** Each supervisor ends like the process that it waits
  for: the same exit code, or the same signal with the default action.
  PID 1 cannot end itself with a signal, so it sends the status to the stub
  through a pipe, and the stub ends with it.
- **The signals.** Pent forwards `SIGTERM`, `SIGHUP`, `SIGUSR1` and
  `SIGUSR2` to its child, and each supervisor passes them on. The terminal
  sends `SIGINT`, `SIGQUIT` and `SIGWINCH` to the process group, which
  holds its members across a PID namespace. A `SIGTERM` with the value of
  `pent_sandbox::request_end` (`sigqueue(3)`) becomes `SIGKILL`: pent sends
  it when a session ends early (`SessionCleanup`).
- **`PR_SET_PDEATHSIG`.** `fork` clears it, so each step sets it again.
  When pent dies, the stub gets its signal, PID 1 gets `SIGKILL`, and the
  kernel ends the namespace.
- **The supervisor.** `SECCOMP_IOCTL_NOTIF_RECV` gives the PID in the PID
  namespace of the reader, the supervisor thread of pent. So `/proc/<pid>`
  and `process_vm_readv` name the right process.
- **The descriptors.** Each supervisor closes each descriptor that it
  inherited, so the error pipe of `Command::spawn` ends.

**The evidence.** `test_proc_cmdline_of_host_process_denied`,
`test_background_process_does_not_outlive_pent`,
`test_exit_status_passes_through_the_namespace` and
`test_signal_status_passes_through_the_namespace`.

#### LS-3 in a container

A container runtime hides parts of `/proc` with its own mounts
(`/proc/acpi`, `/proc/kcore`). The kernel gives a new `proc` mount to a
process with no privilege on the host only when the mount namespace holds
a `proc` mount that hides nothing (`mount_too_revealing` in
`fs/namespace.c`). Each inherited mount of a child user namespace is
locked, so the masks make the new mount fail with `EPERM`. A mount at
another target fails the same way, and `umount` of a locked mount gives
`EINVAL`.

**The decision.** The PID namespace and the private `proc` go together.
`proc_isolation` in `linux/probe.rs` probes one time for the life of the
process: it forks, unshares a user, a mount and a PID namespace, and tries
the mount in a grandchild. With `ProcIsolation::Shared`, pent runs the
command without the PID namespace and without the private `proc`, and it
never fails the run. `pent run` and `pent check` print the same warning:

```
▲ pent cannot give the command a private /proc: the kernel refuses the mount with EPERM
▲ a mount hides a part of /proc (/proc/acpi, /proc/kcore), as a container runtime does
▲ thus the command keeps the PID namespace of this host and sees each process of it
▲ the command reads /proc/<pid>/cmdline of a neighbour, and a command line can hold a token
▲ the command can send a signal to each process of this user: pentd, the monitor, the shell
```

The warning names `EPERM`, not the text of the C library, so a reader
does not confuse it with a refused access.

**What stays and what goes.** The file rules, the network rules, the
private directories, the masks and the control of the Unix sockets hold.
The command sees each process of the container and reads
`/proc/<pid>/cmdline` of a neighbour. It can send a signal to each process
of the user, because `kill(2)` checks the user ID, not the user namespace
(SEC-8; `a_shared_proc_names_what_the_command_can_see`). A full fix traps
`kill(2)`, `tgkill(2)` and `pidfd_open(2)`; pent does not do this.

**The end of the orphans** holds without the PID namespace. The stub is
the parent of the command and a child subreaper
(`PR_SET_CHILD_SUBREAPER`, no privilege), so each orphan goes to it. When
the command exits, the stub sends `SIGKILL` to each child in
`/proc/thread-self/children`, reaps it, and repeats until it has none. Only
the stub reaps its children, so a listed PID cannot go to another process
before the kill, and the stub never calls `kill(0)` or `kill(-1)`. Without
FUSE areas the stub stays in the user namespace of pent, so the context of
a question stops at it (RN-31).

- **During the run.** Each zombie holds a PID. Without FUSE areas the stub
  reaps each child at once (`waitpid(-1)`). With FUSE areas it serves the
  grafts in a poll loop that wakes at least every 250 ms, and it reaps each
  finished child except the command.
- **The death of pent.** The parent-death signal of the stub is `SIGTERM`.
  When the parent is gone, the handler sends `SIGKILL` to the command, and
  the stub ends the orphans. Another `SIGTERM` goes on to the command.
- **An early end.** `SessionCleanup` sends the request of `request_end`
  and waits at most 2 s (`END_GRACE`). The stub kills the command and ends
  the orphans. Pent sends `SIGKILL` to the child only after the 2 s.
- **The deadline.** After the first `SIGKILL` the stub waits at most 5 s
  (`ORPHAN_DEADLINE`, a read each 10 ms). A process in an uninterruptible
  sleep does not die before the sleep ends. Then the stub writes the
  number of children that are left and ends like the command.

**The limit.** With Landlock ABI below 6 there is no signal scope, so the
program can send `SIGKILL` to the stub. The stub then dies before it ends
the orphans, and an orphan can outlive the run. A `SIGKILL` from outside
the sandbox to the stub has the same effect.

**The evidence.** In `crates/pent-sandbox/src/linux/probe.rs`, a switch that
only the tests of the crate can set turns off the PID namespace:

- `linux::tests::stub::no_orphan_outlives_the_command_without_a_pid_namespace`:
  with and without FUSE areas, a background child and a double fork. The
  status passes, the stub is the parent, and no background process writes
  after the run.
- `the_stub_reaps_the_orphans_that_end_during_the_run`: 40 orphans end
  after 0.5 s, and no zombie stays while the command runs.
- `a_request_to_end_kills_the_command_and_the_orphans`: the command
  ignores `SIGTERM`; the request ends it. It also runs with a PID
  namespace.
- `the_death_of_pent_ends_the_orphans_without_a_pid_namespace`.
- `the_end_of_the_orphans_stops_at_the_deadline` and the other unit tests
  of `end_tree`.
- `commands::session::tests::the_cleanup_kills_a_child_that_stays_after_the_grace`
  and `the_cleanup_asks_the_child_to_end_first` (crate `pent`).

`hidden_proc_paths` reads the layout from `/proc/self/mountinfo`
(`a_plain_host_hides_no_part_of_proc`,
`a_container_hides_the_masked_paths_of_proc`). The probe has
`the_probe_answers_and_leaves_no_process_behind`,
`the_probe_costs_one_fork_for_the_life_of_the_process` and
`the_mount_step_follows_the_answer_of_the_probe`. A test of the private
`proc` calls `private_proc_ready` (`crates/pent/tests/common/e2e/guards.rs`) or
`skip_without_private_proc` first. In a container they print
`SKIP (container)`, also with `PENT_REQUIRE_ALL_TESTS=1`.

## The base

The base is what each run gets with no rule and no question (section 4 of
`docs/design/pent.md`). Each directory outside the base is a FUSE area:
Landlock gives all rights on each FUSE root, and the FUSE server applies
the grants (AR-1 to AR-9 in [fuse.md](fuse.md)).

### LS-4 — `/dev/shm`

**The attack.** A rule for `/dev/shm` gave the shared memory of the host:
the segments of other programs, and a place to plant a file.

**The fix.** `/dev/shm` is a private directory (`PRIVATE_DIRS`): an empty
tmpfs with `nosuid`, `nodev` and the mode `1777`. Landlock gives it
read-write (`TEMP_PATHS`), so Python `multiprocessing` works.
`HIDDEN_ROOTS` in `pent-settings` names it too.

**The evidence.** `test_dev_shm_is_private`,
`test_python_multiprocessing_works`, and the unit tests
`test_private_dirs_cover_tmp_and_run` and `test_dev_paths_are_minimal`.

### LS-5 — `/etc/machine-id`

**The attack.** `machine-id` is a fixed identifier: a program can send it
out and link each run on the machine. A rule for `/var/lib/dbus` shows its
copy.

**The fix.** The child sees a random identifier for each run, in the
format of systemd (32 lowercase hexadecimal digits, version 4). The parent
takes 16 bytes from `getrandom(2)`. The child writes the file on a small
tmpfs inside its private `/tmp`, binds it read-only over each canonical
path of `MACHINE_ID_PATHS`, then detaches the tmpfs. When the child cannot
write the identifier, it binds `/dev/null` over the file, so the mask
never goes away in silence.

**The evidence.** `test_machine_id_is_random_for_each_run`,
`a_machine_id_has_the_form_of_systemd`, `two_plans_give_two_machine_ids`
and `the_machine_id_mask_covers_each_copy_one_time` (the only test of the
copy of D-Bus).

### LS-6 — the directories of `PATH`

**The attack.** Pent gave read and execute to each directory of `PATH`, so
the child ran the programs of `~/.local/bin` or `~/.cargo/bin` with no
rule. A directory of `PATH` below `/tmp` came back into the private tmpfs.

**The fix.** `base_path_dirs` keeps a directory of `PATH` only when its
canonical target is inside a system path (`SYSTEM_PATHS`: `/usr/bin`,
`/usr/sbin`, `/bin`, `/sbin`, `/usr/lib`, `/usr/lib64`, `/lib`, `/lib64`,
`/usr/share`, `/etc`, `/nix/store`, `/run/current-system`,
`/run/wrappers/bin`). `~/.nix-profile/bin` reaches `/nix/store` and stays;
`/usr/local/bin` does not.

The directory of the command gets read and execute (`binary_grant_dirs`),
so `pent run claude` starts with no rule. This grant never covers a
directory of pent or a location that the guard list keeps from an exec.
The check is the one of the classes of pentd
(`Classifier::subtree_holds_guard_for`, with the directories of pent from
`PentDirs::all_from_env`). Pent makes each candidate absolute against the
working directory and resolves it before the check, and the grant names
the resolved directory. The check knows the home directory of the
environment of the program and the real one, so `--env HOME=...` keeps
the guards of both.

**The evidence.** `test_a_path_dir_outside_the_system_paths_is_not_in_the_base`,
`a_path_directory_below_a_private_directory_stays_hidden`,
`the_base_holds_a_path_dir_only_inside_a_system_path`,
`tests::grants::a_grant_never_covers_a_location_of_the_guard_list`,
`tests::grants::a_grant_resolves_a_relative_or_linked_directory`,
`tests::grants::a_grant_checks_each_home_directory`,
`tests::grants::a_grant_without_a_home_never_covers_a_directory_of_pent` and
`store::tests::the_list_of_pent_dirs_holds_the_runtime_config_and_state`.

### LS-7 — the workspace

**The attack.** Landlock gave the working directory all rights, so a
program started in a clone of an unknown repository, or in the home
directory, changed each file below it.

**The fix.** The workspace is in the base only with `pent run -w`, or
`-w=DIR` for another directory. Without the flag no Landlock rule names
the working directory. The flag gives list, read, write and exec. It is an
answer in advance for this run, never a rule (RN-27, RN-28 in
[run.md](run.md)).

**The evidence.** `test_the_workspace_is_in_the_base_only_with_the_flag`,
`test_a_workspace_that_is_not_a_directory_stops_the_run` and
`a_run_with_no_workspace_gives_the_cwd_no_right`.

### LS-8 — the files of pent under a flag

**The attack.** A flag such as `-w=~` or `--write ~/.local` gave the child
the rules of its key and `pent.toml`, so it could write an allow rule for
its next run.

**The fix.** In each enforced run the sandbox hides the config and the
state directory of pent (`pent_file_dirs`) with an empty, read-only tmpfs,
as it hides the runtime directory. A write there fails with `EROFS`. The
pent class of the chain refuses each such access before the flags (RN-6).
`.pent` of the working directory and of the workspace stays read-only,
also under `--write`.

**The evidence.** `test_a_flag_over_a_parent_does_not_open_the_files_of_pent`
and `test_dot_pent_of_the_cwd_stays_read_only_under_a_write_flag`.

### LS-9 — the git directory of the workspace

**The attack.** `-w` gives the child the whole workspace, also
`.git/config` (`core.fsmonitor`, `core.hooksPath`, an alias) and
`.git/hooks`. A later `git status` of the user on the host runs a command
of the child (SEC-5 in `docs/audit/security-10.1.md`).

**The decision.** Accepted by design. A fix with read-only mounts cannot
be complete: git must write in `.git`, and `commondir`, a link, a
submodule, `core.hooksPath`, an include and a new repository each give
another way (SEC-11). Git is also not special: the source code, the build
files and `.envrc` run later too. Pent treats only two places as special:
its own files (`.pent`, LS-8) and the guard list outside the workspace.
Pent writes nothing in a repository of the user. The threat model in
[README.md](README.md) says how pent treats such a file.

### The CPU files and the limits of the cgroup

A runtime sizes its thread pool from `/sys/devices/system/cpu` and from the
limits of its cgroup. The base gives read on `/sys/devices/system/cpu` and
on the limit files (`CGROUP_LIMIT_FILES`: `cpu.max`, `memory.max`,
`pids.max`, ...) of the own cgroup and of each parent. `cgroup.procs` and
`cgroup.threads` stay closed: they name the processes of the host. Only
cgroup v2 gets the files. A path in `/proc/self/cgroup` with a `.` or a
`..` component gives no file.

**The evidence.** `test_cpu_and_cgroup_limits_are_readable`,
`the_unified_cgroup_comes_from_the_line_of_cgroup_v2` and
`the_limit_files_come_from_the_cgroup_and_its_parents`.

## Removed: the mounts of the watch guard

`pent watch` and its guard mounts (`plan_guard`) are removed.

- **H-13 — gone with the mounts.** The guard mounted only the direct
  children of a directory of file names (fixed in `842ad66`). The classes
  of pentd use `GuardRule::matches`, which matches a file at any depth
  (CL-2, CL-3 and CL-12 in [rules.md](rules.md)).
- **H-14 — fixed.** Each guard rule below `.config` and `.local/state`
  follows the XDG directories of the user (`918b6db`). CL-9 in
  [rules.md](rules.md) holds it, with
  `p4_persistence_rules_follow_the_xdg_config_directory`.

## Verified defenses

Each test below passes and guards a defense that works.

| Defense | Test |
|---------|------|
| A read of a file outside the rules fails. | `test_read_outside_the_rules_denied` |
| A write of a file outside the rules fails. | `test_write_outside_the_rules_denied` |
| A connect to an abstract Unix socket of a host process fails. | `test_abstract_unix_socket_blocked` |
| A connect to a Unix socket with a path outside the rules fails. | `test_unix_socket_connect_outside_the_rules` |
| `/run/user/<uid>` is an empty directory. | `test_runtime_dir_masked` |
| A host file under `/tmp` is not visible. | `test_tmp_not_shared_with_host` |
| A host socket in `/tmp` is not reachable. | `test_tmp_unix_socket_unreachable` |
| `/run` holds only the system paths that pent binds back. | `test_run_not_shared_with_host` |
| A workspace under `/tmp` works. | `test_workspace_under_tmp_still_works` |
| A signal to a host process fails with `EPERM`. | `test_signal_to_host_process_denied` |
| A read of the environment of a host process fails with `EACCES`. | `test_proc_environ_of_host_process_denied` |
| A read of the command line of a host process fails. | `test_proc_cmdline_of_host_process_denied` |
| A background process does not outlive pent. | `test_background_process_does_not_outlive_pent` |
| The exit code and the signal of the command reach the caller. | `test_exit_status_passes_through_the_namespace`, `test_signal_status_passes_through_the_namespace` |
| The child cannot make a new mount namespace or unmount a mask. | `test_cannot_unshare_or_umount` |
| `ioctl(TIOCSTI)` fails with `EPERM`. | `test_tiocsti_blocked` |
| `/dev/shm` is an empty private tmpfs that the child can write. | `test_dev_shm_is_private` |
| Python `multiprocessing` works. | `test_python_multiprocessing_works` |
| The child sees a random, read-only `machine-id` in each run. | `test_machine_id_is_random_for_each_run` |
| The child reads the CPU files and the limits of its cgroup, not `cgroup.procs`. | `test_cpu_and_cgroup_limits_are_readable` |
| A directory of `PATH` outside the system paths is not in the base. | `test_a_path_dir_outside_the_system_paths_is_not_in_the_base` |
| The working directory is in the base only with `-w`. | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| A flag on a parent does not open the files of pent. | `test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |
