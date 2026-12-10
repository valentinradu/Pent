# Containment audit: the private directories, the PID namespace and the supervisor

This report holds the tests of the containment of `pent run`: the private
mount namespace with the empty tmpfs over `/tmp`, `/var/tmp` and `/run`,
the PID namespace with a private `proc`, and the seccomp supervisor that
controls each call to a Unix socket. [linux-sandbox.md](linux-sandbox.md)
explains the design. For each property that `README.md` and these reports
claim, the audit asked how a program could make it false, and wrote the
test that states the property.

The host of the audit is NixOS, Linux 7.1, Landlock ABI 6, with
unprivileged user namespaces and no root.

A connection to a Unix socket or to a port of the host that no rule names
asks a question (RN-20 to RN-25 in [run.md](run.md)). The tests here use
`--network blocked` or keep pentd away, so each refusal comes at once,
with no question.

## The test files

| File | Area |
|------|------|
| `crates/pent/tests/containment_private_dirs.rs` | The private `/tmp`, `/var/tmp` and `/run`, the binds, the masks and the mounts |
| `crates/pent/tests/containment_pid_namespace.rs` | The PID namespace, the exit status, the signals and the end of the session |
| `crates/pent/tests/containment_supervisor.rs` | The control of `connect(2)` and of an addressed send to a Unix socket |
| `crates/pent/tests/containment_doc_claims.rs` | The other limits that the documents claim |

Each test runs the real `pent` binary with its own `HOME` and XDG
directories below `CARGO_TARGET_TMPDIR`. **Each test that asserts that
something is not reachable also proves in the same run that the child ran
and that a permitted access worked.** A test skips with a message when the
host cannot run it, and `PENT_REQUIRE_ALL_TESTS` makes the skip a failure.

```bash
cargo test -p pent --test 'containment_*'
```

## Findings

| ID | Severity | One line | State | Test |
|----|----------|----------|-------|------|
| CT-1 | High | A second thread changes the address family of `connect(2)` after the supervisor read it, and the child reaches each Unix socket of the host. | Fixed by `c3162d9` | `a_second_thread_cannot_change_the_address_family` |
| CT-2 | High | `sendto(2)` is not trapped, so the child sends data to each Unix socket that it can resolve. | Fixed by `bfac3e0` | `sendto_cannot_reach_a_socket_outside_the_rules` |
| CT-3 | Low | `SIGKILL` of the command gave pent the exit code 137, not the signal. | Fixed | `sigkill_of_the_command_reaches_the_caller` |
| CT-4 | Low | A socket that only `unix_sockets` names stays covered with `/dev/null`. | Fixed by `c3162d9` | `a_socket_that_the_configuration_names_is_not_hidden` |

### CT-1 — the family of the address is a time-of-check value

**The attack.** The supervisor read the address one time. When the family
was not `AF_UNIX`, it answered `SECCOMP_USER_NOTIF_FLAG_CONTINUE`, and the
kernel read the address again. One thread wrote `AF_INET` and `AF_UNIX`
into the buffer in a loop while a second thread called `connect(2)`. Of
3000 tries, 15 to 32 reached the victim socket, in about 2 s, in each run.
Thus the child reached the socket of an agent or of a terminal
multiplexer.

**The fix.** The supervisor asks the socket, not the address:
`pidfd_getfd(2)` gives a copy of the descriptor, and `SO_DOMAIN` and
`SO_TYPE` give the family and the kind. Neither changes, and the
descriptor number is a register.

- A socket of another family gets `CONTINUE`.
- A `connect(2)` on an `AF_UNIX` socket never gets `CONTINUE`. The
  supervisor connects its own socket to a path on the list. It makes each
  other call on the socket of the child itself: an abstract name, and an
  address of another family (also the `AF_UNSPEC` address that breaks the
  association of a datagram socket).
- A send uses its address only on a datagram socket. A stream socket
  refuses an address and a sequential packet socket drops it, so a send
  there runs as it is. A send on an `AF_UNIX` datagram socket never gets
  `CONTINUE`.

Without `pidfd_getfd(2)` the supervisor reads `/proc/<tid>/fd/<fd>` and
`/proc/<tid>/net/unix` (`linux_unixconn::is_unix_socket`). It then knows
the family but cannot use the socket of the child, so it refuses each call
that it cannot make itself.

### CT-2 — `sendto(2)` carries an address

**The attack.** A datagram socket needs no `connect(2)`. The child called
`sendto(2)` with the path of a victim socket, and the call never reached
the supervisor. One message of 19 bytes arrived in each run.

**The fix.** The filter traps `sendto`, `sendmsg` and `sendmmsg`, and the
supervisor applies the policy of `connect` to each (NET-4 in
[network.md](network.md)).

### CT-3 — `SIGKILL` of the command gave the exit code 137

**The cause.** `exit_like_child` in `crates/pent/src/commands/session.rs`
raised the signal only when `signal(sig, SIG_DFL)` worked. For `SIGKILL`
and `SIGSTOP` that call gives `SIG_ERR`, so pent exited with 137. A shell
or a CI runner then cannot see an out-of-memory kill.

**The fix.** `exit_like_child` skips `signal(2)` for `SIGKILL` and
`SIGSTOP` and raises the signal.

### CT-4 — a socket that only `unix_sockets` names stays covered

**The cause.** `configured_paths` in `crates/pent-sandbox/src/linux/masks.rs`
did not hold the Unix socket list, so pent bound `/dev/null` over a socket
that a socket rule or `--unix-socket` names. The connection worked, but
`ssh-add` and `gpgconf` check `S_ISSOCK` first and stop.

**The fix.** `configured_paths` holds `config.unix_sockets`, so
`is_explicitly_allowed` sees the socket and pent does not mask it. A
socket below a private directory stays hidden under the tmpfs, and the
connection works, because the supervisor connects from the host.

## Verified defenses

Each test below passes and guards a property that holds.

### The private directories (`containment_private_dirs.rs`)

| Property | Test |
|----------|------|
| A path that the rules name under `/tmp` comes back, and nothing beside it does. | `only_the_named_path_under_tmp_comes_back` |
| A workspace under `/tmp` works, and the rest of the host `/tmp` stays hidden. | `a_workspace_under_tmp_works_and_hides_the_rest` |
| A `[[sandbox.mounts]]` entry for `/tmp` does not share the host `/tmp`. | `no_setting_shares_tmp_with_the_host` |
| `XDG_RUNTIME_DIR` and a `TMPDIR` below a private directory are empty; a `TMPDIR` outside them stays. | `the_runtime_dir_is_empty_and_tmpdir_follows_the_rule` |
| Each private directory is a tmpfs with `nosuid`, `nodev` and no size limit. | `each_private_directory_is_nosuid_and_nodev` |
| The child cannot read or change the rule files and the settings of pent. | `the_child_cannot_read_or_change_the_store_of_pent` |
| An agent socket of the home directory is covered and not reachable. | `an_agent_socket_of_the_home_directory_is_covered` |
| A symbolic link in a bound path does not lead outside. | `a_symbolic_link_in_a_bound_path_does_not_lead_outside` |
| The child cannot undo a mount (`umount`, lazy `umount`, `unshare`, `mount`, `pivot_root`). | `the_child_cannot_undo_a_mount` |
| A nested user namespace does not bring the host `/tmp` back. | `a_nested_user_namespace_does_not_remove_the_private_directories` |

### The PID namespace (`containment_pid_namespace.rs`)

| Property | Test |
|----------|------|
| The child sees only the processes of the sandbox. | `the_child_sees_only_the_processes_of_the_sandbox` |
| The exit code of the command reaches the caller (0, 1, 7, 42, 127, 255). | `the_exit_code_of_the_command_reaches_the_caller` |
| Each signal of the command reaches the caller (ten signals). | `each_signal_of_the_command_reaches_the_caller` |
| The exit code passes while a grandchild still runs, and pent does not wait for it. | `the_exit_code_passes_while_a_grandchild_still_runs` |
| The signal passes while a grandchild still runs. | `the_signal_passes_while_a_grandchild_still_runs` |
| No process of the session survives the run (a background child, a session of its own, a double fork). | `no_process_of_the_session_survives_the_run` |
| Without a PID namespace (a container), no orphan survives the run either: the stub is a child subreaper, reaps each orphan during the run, ends the orphans at the end, when pent dies, or when the session ends early, and waits at most 5 s. The limit with Landlock ABI below 6 is in LS-3 of [linux-sandbox.md](linux-sandbox.md). | `pent-sandbox` `linux::tests::stub::no_orphan_outlives_the_command_without_a_pid_namespace`, `the_stub_reaps_the_orphans_that_end_during_the_run`, `a_request_to_end_kills_the_command_and_the_orphans`, `the_death_of_pent_ends_the_orphans_without_a_pid_namespace`, `linux::tests::orphans::the_end_of_the_orphans_stops_at_the_deadline` |
| A grandchild does not outlive a command that exits at once. | `a_grandchild_does_not_outlive_a_command_that_exits_at_once` |
| A process of the sandbox cannot signal a process of the host, by PID, by group or by broadcast. | `a_process_of_the_sandbox_cannot_signal_a_process_of_the_host` |
| Pent forwards `SIGTERM`, `SIGHUP`, `SIGUSR1` and `SIGUSR2` to the command. | `pent_forwards_its_signals_to_the_command` |
| A descriptor that pent inherits from its caller does not reach the command: the supervisor closes each descriptor above the standard streams. | `an_inherited_descriptor_does_not_reach_the_command` |
| `SIGKILL` of the command reaches the caller as a signal (CT-3). | `sigkill_of_the_command_reaches_the_caller` |

### The supervisor (`containment_supervisor.rs`)

| Property | Test |
|----------|------|
| A named socket works; the descriptor keeps its number, its kind, `O_NONBLOCK` and `FD_CLOEXEC`. A datagram socket keeps its kind and its data arrives. | `a_named_socket_works_and_keeps_the_kind_and_the_flags` |
| The server sees pent as the peer, not the child. | `the_server_sees_pent_as_the_peer_not_the_child` |
| Each address outside the rules gets `EACCES`: another path, a symbolic link, a relative path, a path that does not exist, an abstract name, an empty name. | `every_address_outside_the_rules_is_refused` |
| A socket that the child makes in its private `/tmp` is reachable, for a stream and a datagram. A socket of the host stays refused, also when the workspace binds it into the sandbox, and through a link in the private `/tmp`. | `a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not`, `test_python_multiprocessing_works` (the forkserver) |
| The supervisor answers each call: a descriptor that is not a socket (`EACCES`), a closed descriptor (`EACCES`), a short address (`EFAULT`), an address with no name (`EINVAL`), an address that it cannot read (`EFAULT`), a permitted path with no server (`ECONNREFUSED`), and 320 calls from four threads. | `the_supervisor_answers_every_connection` |
| A blocking connection to a full queue ends with an error, and the supervisor still serves the next call. | `a_blocking_connection_to_a_full_queue_ends_with_an_error` |
| A second thread that changes the path after the check cannot change the result (400 tries). | `a_second_thread_cannot_change_the_path_after_the_check` |
| A symbolic link that moves after the check cannot change the target (400 tries). | `a_symbolic_link_cannot_change_the_target_after_the_check` |
| An empty allowlist lets the child make an `AF_UNIX` socket for its own use; `socketpair(2)` and `AF_INET` work, and each path that no rule allows gets `EACCES` (NET-4). | `an_empty_allowlist_keeps_the_family_and_refuses_each_path` |

### The other claims of the documents (`containment_doc_claims.rs`)

| Property | Test |
|----------|------|
| The filter blocks `ioctl(TIOCSTI)` and `ioctl(TIOCLINUX)` with `EPERM`, and lets another `ioctl` through. | `the_filter_blocks_tiocsti_and_tioclinux` |
| `<workspace>/.pent` is readable and read-only. | `the_dot_pent_directory_of_the_workspace_is_read_only` |
| A link in the workspace gives no file outside it: a symbolic link reads nothing, and a hard link fails. | `a_link_in_the_workspace_gives_no_file_outside_it` |
| The example hook for Claude Code reports a refusal one time, as `additionalContext`. | `the_claude_code_hook_reports_each_new_refusal_one_time` |
| The rules cover the full process tree, three levels deep. | `the_rules_cover_the_full_process_tree` |
| Pent ignores `SIGINT`, and the command of the process group sees it. | `pent_ignores_sigint_and_lets_the_command_see_it` |
| `/tmp`, `/var/tmp` and `/dev/shm` keep the mode 1777, and `/run` keeps 0755. | `the_private_directories_keep_their_modes` |
| A directory of `PATH` below `/tmp` does not come back, and its sibling stays hidden (LS-6). | `a_path_directory_below_a_private_directory_stays_hidden` |
| `pent run --unix-socket PATH` works for a socket that the mask list covers. | `a_named_agent_socket_still_works_behind_the_mask` |
| A socket that a socket rule names gets no mask of `/dev/null` (CT-4). | `a_socket_that_the_configuration_names_is_not_hidden` |

## What stays open

Each finding of this report is fixed. The limits of the control of the
Unix sockets are in NET-4 of [network.md](network.md).
