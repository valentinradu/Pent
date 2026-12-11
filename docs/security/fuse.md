# The FUSE server and the grafts

This report lists the security properties of the FUSE server of pent, of
the graft helper and of the FUSE areas, with the test of each property.

`pent run` covers each directory outside the base with FUSE
(`FuseAreas::OutsideBase`), and the server applies the grants of the run:
the rules, the flags and `-w`. An access that no grant gives asks the
chain of deciders, which can ask pentd. The grants at the start and the
width of an answer become grafts: native mounts that skip FUSE.

## Scope

- `crates/pent-sandbox/src/linux_fuse.rs` and `linux_fuse/`: the mount
  (`mount_fuse`), the server (`serve`, `FuseTree`, `Tree`) and the tests
  (`linux_fuse/tests/`).
- `crates/pent-sandbox/src/linux_graft.rs` and `linux_graft/`: the areas
  of a session (`FileAreasSetup`, `FileAreasChild::mount_all`,
  `areas.rs`), the graft requests of pent (`FileAreas::graft`,
  `grafter.rs`), the plans of the grafts (`graft_plans`, `plan.rs`), the
  helper (`serve_grafts`, `helper.rs`), its system calls (`mount.rs`) and
  the tests (`linux_graft/tests/`).
- In `crates/pent-sandbox/src/linux/`: the areas (`fuse_areas_in`,
  `default_fuse_areas`, `areas.rs`), the rule on each FUSE root, and the
  policy of the server (`AccessPolicy::for_fuse`, `rights_in_area`,
  `ruleset.rs`), in `spawn_linux` (`spawn.rs`).
- In `crates/pent-sandbox/src/linux/`: the helper in the stub of the PID
  namespace (`fork_pid_namespace`, `supervise_outer`, `pid_namespace.rs`)
  or in one more fork (`fork_stub`, `stub.rs`, also the child subreaper of
  the orphans), and the nested user namespace of the program
  (`enter_nested_userns`, `namespaces.rs`).
- The crate `fuser` 0.19: it reads the messages of the kernel and writes
  the replies. Pent has no FUSE parser of its own, so no fuzz target reads
  the requests.

## Threat model

The program in the sandbox sends each FUSE request: the kernel makes the
request from a system call of the program. The program chooses each name
and each order of the requests. The program wants to:

- reach a file outside the real directory that the server gives, with a
  name such as `..`, a name with `/`, or a symbolic link;
- make the server act on another file than the one that it named, with a
  rename on the host between two requests;
- make a file with a set-user-ID bit or a device node that gives it more
  access;
- block the server, so that each other access of the run waits;
- remove a graft or a FUSE mount, or make a graft itself, with a symbolic
  link or the capabilities of the helper.

## How to run the tests

```bash
cargo test -p pent-sandbox linux_fuse::
cargo test -p pent-sandbox linux_graft::
```

The tests mount a FUSE tree in a user namespace with no privilege, and
`sh` does each operation on the mount. A host with no `/dev/fuse` or no
unprivileged user namespace skips them, and `PENT_REQUIRE_ALL_TESTS=1`
makes the skip a failure. The container runs of the pipeline give
`--device /dev/fuse` for this.

## The properties

| ID | Property | Test |
|---|---|---|
| FU-1 | A name in a request is one component. The server refuses an empty name, `.`, `..`, a name with `/` and a name with a NUL byte (`EINVAL`), before any system call. | `linux_fuse::tests::units::component_refuses_names_that_leave_the_directory` |
| FU-2 | The server opens each component with `O_PATH \| O_NOFOLLOW`, relative to the descriptor of its parent node. A symbolic link is a node of its own, and the server never follows it: `readlink` gives the target also when that path does not exist. | `linux_fuse::tests::operations::symlink_exec_access_and_statfs` |
| FU-3 | A node is an inode: it holds an `O_PATH` descriptor of the real inode, and each operation acts on it. So a rename on the host between two requests does not change the file of the node. The real `(st_dev, st_ino)` pair names the node, so two names of one inode give one node and one inode number. | `linux_fuse::tests::operations::a_node_follows_its_inode_after_a_host_rename` |
| FU-4 | The mount has `nosuid` and `nodev`, so a set-user-ID file or a device node in the tree gives no privilege. | `linux_fuse::tests::operations::the_mount_has_nosuid_and_nodev` |
| FU-5 | The server serves only the user that owns the session (`SessionACL::Owner`), and the mount has no `allow_other`. | No test: a test cannot make a request of another user without privilege. |
| FU-6 | A new file or directory gets the mode of the request with the umask of the program. The umask of pent does not cut it, and the server does not make it wider. | `linux_fuse::tests::operations::create_write_and_modes` |
| FU-7 | A slow request blocks no other request, also in the same directory (`FUSE_PARALLEL_DIROPS` in the answer to `INIT`). Each request that can ask or wait (a lookup, an open, a create, a change of the tree) goes to a pool of workers. The pool starts one more worker when none is idle, up to 1024. An operation on a handle or a known node runs at once in a reading thread (2 to 8). When no worker can start and none runs, the request runs in the reading thread, so it still gets its answer. | `linux_fuse::tests::operations::a_slow_lookup_blocks_no_other_lookup_in_its_directory` (the worker that cannot start: no test) |
| FU-8 | Until the first `GETATTR` of the root, the kernel refuses each write in the root of the mount. The kernel makes the root inode with UID 0, which has no map in the user namespace of the session. So the hook does one `stat` of each FUSE root before the program starts. The thread of each area starts before the spawn, so the `stat` gets its answer during the spawn. | `linux_fuse::tests::operations::a_write_in_the_root_waits_for_its_first_getattr` (it records the behavior of the kernel), `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` (the create in the second area) |
| FU-9 | A FUSE area costs little memory. Each reader thread of `fuser` allocates a zeroed buffer of 16 MiB. Pent sets the mmap threshold of glibc to 1 MiB before the first session, so each buffer is its own mapping: the kernel gives only the pages that a request touches, and a free returns them. Without this, glibc takes the next buffers from a heap, where `calloc` writes each byte (7 graft tests: 1814 MiB, and 11 MiB with the fix). So a program cannot make pent hold the memory of many areas. | `linux_fuse::tests::units::a_large_buffer_keeps_its_own_mapping_after_a_free` |

## The graft helper

| ID | Property | Test |
|---|---|---|
| GR-1 | The helper is the outer supervisor of the session: the stub outside the PID namespace of the program, or, with no such namespace, one more fork (`fork_stub`, also the child subreaper of the orphans). It keeps the capabilities of the session, never runs `exec`, and is not dumpable, so a process of the same user cannot look into it through `ptrace` or `/proc`. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| GR-2 | The program runs in a nested user namespace. It has no capability over the mounts of the session: `umount2` of a graft and of a FUSE mount gives `EPERM`. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| GR-3 | The path of a graft is relative, with no empty, `.` or `..` component; the path of the area is absolute. Pent checks both, and the helper checks them again. The helper opens the root of the area with `openat2` and `RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS`, and the source and the target below it also with `RESOLVE_BENEATH`. So a symbolic link never becomes a graft (`ELOOP`). | `linux_graft::tests::units::a_graft_path_is_relative_with_no_dot_component`, `a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| GR-4 | A read grant is read-only on each mount of the graft (`MOUNT_ATTR_RDONLY` with `AT_RECURSIVE`). | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| GR-5 | A graft keeps each mount below its subtree (`open_tree` with `AT_RECURSIVE`), so a read-only `.pent` or a mask of pent inside a read-write graft stays. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| GR-6 | A working directory in an area goes through FUSE: the hook changes to the working directory after the FUSE mounts, so it never names the real directory below FUSE. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| GR-7 | The program gets no descriptor of pent: the sockets of the areas and of the helper have `O_CLOEXEC`, and PID 1 closes them. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` (the list of `/proc/self/fd`) |
| GR-8 | When the session ends, the helper ends, and a graft request gives `HelperGone`. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| GR-9 | The server reads the real tree through the source descriptor that the child opened, so it sees the mounts of the session: a read-only `.pent` and a mask of pent stay in force through FUSE too. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |

## The grafts at the start and of the answers

| ID | Property | Test |
|---|---|---|
| GS-1 | Before the program starts, pent grafts each grant of a directory in an area (a rule, a flag, `-w`) that gives the rights to read files and to list. The hook waits for one byte of pent after the grafts, so the program starts with the grafts in place. The end of the socket also lets it start; FUSE then serves each width. | `linux_graft::tests::plans::the_grants_and_an_answer_become_grafts` (the decider is slow, so a program that does not wait sees no graft) |
| GS-2 | A graft has the access of its grant: a read grant gets `MOUNT_ATTR_RDONLY` and `MOUNT_ATTR_NOEXEC`, a write grant with no exec gets `MOUNT_ATTR_NOEXEC`, and an exec grant gets `MOUNT_ATTR_RDONLY`. The rule of the FUSE root gives all Landlock rights, so without these attributes a read graft would let the program run its files. An execute-only or a list-only grant stays with FUSE, because a graft would give the content. A write in a read graft gets `EROFS` from the kernel at once, before FUSE and with no question (a choice for speed). | `linux_graft::tests::plans::the_grants_and_an_answer_become_grafts` (`proj`, `xonly`) |
| GS-3 | The decider must agree (`AccessDecider::graft_plan`): it gives no graft, or a graft with its holes. The chain of `pent run` refuses an exact width, a width inside a sensitive place, and a width that holds a deny rule of a flag, a rule or an answer. It also refuses a width that holds a directory of pent: its mask would show an empty directory where FUSE gives `ENOENT`. With no classes of the user, or with no decider, there is no graft. | `decide::tests::sandbox::a_graft_needs_a_clean_subtree`, `classes::tests::a_graft_gets_a_hole_for_each_sensitive_place`, `linux_graft::tests::plans::the_grants_and_an_answer_become_grafts` (`nograft`, `keep`) |
| GS-4 | An allow of a question grafts the width of the rule or the answer that gave it (`AccessDecider::decide_target`). The graft runs in a new thread, because the kernel can hold the lock of a directory that the graft must look up. The access itself goes through FUSE; a later access in the width asks nothing. A width gets one graft at most. | `linux_graft::tests::plans::the_grants_and_an_answer_become_grafts` (`ans`), `decide::tests::sandbox::the_target_of_a_decision_is_the_rule_that_allowed_it` |
| GS-6 | Each sensitive place inside a graft is a hole that FUSE keeps, so each access there still asks. A place that exists (a directory or a file) is its own hole. A missing place gets a hole at its nearest existing directory below the width, so a new file there still asks. A missing place directly in the width keeps the whole width with FUSE: else a file could appear there in the graft with no question. | `classes::tests::a_graft_gets_a_hole_for_each_sensitive_place`, `linux_graft::tests::plans::a_graft_keeps_its_holes_with_fuse` |
| GS-7 | The helper builds a graft with its holes on a detached tree: a clone of the real width, its attributes, and on each hole a clone of the FUSE node of that place (resolved before the graft exists). Only then does it mount the tree, so a hole is never native, not even for a moment. When a step fails, nothing is mounted. | `linux_graft::tests::plans::a_graft_keeps_its_holes_with_fuse` |
| GS-8 | The server asks the decider for each access that the grants do not give, and the decider knows a rule, a flag or an answer before it asks. So a rule that the static grants cannot hold (a sensitive place inside it) becomes a graft with holes at its first access. | `linux_graft::tests::plans::a_graft_keeps_its_holes_with_fuse` (the fake decider knows the rule) |
| GS-5 | The helper finds the target of a graft in its mount namespace; pent holds only the source descriptors of the real directories. A descriptor of a FUSE root would keep the FUSE mount and its server session alive after the run. | No direct test: the tests of the events end when the run ends. |
| GS-9 | A graft holds the inode of the real directory, not its path. When the host moves the directory away or puts a new one at its path during a run, the watch of the parent drops the entry (NC-2). At the next lookup the server gives `ENOENT` or a new node, and the kernel drops the entry and detaches the graft. The path then shows the state of the host. In a directory with no watch, the entry lives 1 s (`TTL`), and the same check comes after that time. | `linux_graft::tests::by_hand::a_graft_goes_away_when_the_host_moves_or_replaces_its_directory` (the directory with no watch: no test) |
| GS-10 | A width that cannot be one graft stays with FUSE, and each child directory that the decider lets a graft give alone becomes a graft (`graft_plans`), at the start and for an answer. The decider checks each child as its own width (a directory of pent, a sensitive place, a deny rule), so an unsafe child stays with FUSE. A new name directly in the width still goes to the decider, and a file of pent there stays hidden. A link is never a child graft. A width gets at most 64 child grafts (`MAX_CHILD_GRAFTS`: each one is a mount) from at most its first 256 children (`MAX_CHILD_PLANS`: each plan asks the decider while the program waits). | `linux_graft::tests::plans::a_width_that_cannot_be_one_graft_grafts_its_safe_children`, `linux_graft::tests::units::the_child_plans_skip_links_and_stop_at_the_limit`, `decide::tests::sandbox::a_graft_needs_a_clean_subtree` (the children of `~/.config`) |
| GS-11 | In a graft that can write, each hole goes up to its first component in the width (`writable_holes`). So each hole is a mount point directly in the graft, and its rename fails with `EBUSY`. A deeper hole would sit in a real directory that the program can rename: the hole would move with it, and the program could make the sensitive path again in the real tree with no question. A read-only graft refuses each rename, so it keeps its deep holes. | `linux_graft::tests::plans::a_write_graft_keeps_each_hole_directly_in_the_width`, `linux_graft::tests::units::the_holes_of_a_write_graft_go_up_to_their_first_component` |

## The caches

| ID | Property | Test |
|---|---|---|
| NC-1 | A lookup of a missing name gets a negative entry for one hour, so a repeated probe makes no request. This holds only while an inotify watch of its directory holds. At the limit of the watches, or without inotify, the server gives a plain `ENOENT`, which the kernel does not keep. | `linux_fuse::tests::caches::a_missing_name_is_cached_until_the_host_makes_it` |
| NC-2 | A name that a host process makes in a watched directory (a create or a move into it) is visible at once. A thread reads the events and drops the entry: with `expire_entry` when the kernel has `FUSE_HAS_EXPIRE_ONLY` (it keeps a mount below the entry), else with `inval_entry`. An answer is stale for at most the time to read one event. | `linux_fuse::tests::caches::a_missing_name_is_cached_until_the_host_makes_it` |
| NC-3 | A directory node that the kernel forgets loses its watch, so the watches do not grow without a limit. The thread ends when the tree goes. | No test. |
| NC-4 | An open in a watched directory keeps the page cache (`FOPEN_KEEP_CACHE`), so a second read makes no `READ`. The watch sees each change of a file there (`IN_MODIFY`, `IN_ATTRIB`, `IN_CLOSE_WRITE`) and each removal or move away. The server then drops the cache of exactly that inode (`FUSE_NOTIFY_INVAL_INODE`) or that entry, so a change of the host is visible at once. In a directory with no watch, each open reads the file again. | `linux_fuse::tests::caches::a_kept_file_cache_drops_at_a_change_of_the_host` |
| NC-5 | A lookup watches its directory, and an entry in a watched directory lives one hour, so a second check of a path makes no lookup. Its attributes live 1 s (NC-9). Each change that the watch sees (a new name, a removal, a move, a write, a new mode) drops the entry, the attributes or the cache of the file, and the attributes of the directory. So the answer is never stale. | `linux_fuse::tests::caches::a_watched_entry_lives_long_and_drops_at_a_change` |
| NC-6 | An open that the grants give runs at once in the reading thread, and repeated opens of a file with the same flags share one open descriptor. An open that the grants gave once needs no new check until its node gets a new path: a rename through FUSE or on the host, or a second name. A lookup that gives a known node a new path drops each decided open, so the grants apply at the new path. | `linux_graft::tests::areas::a_file_that_the_host_moves_is_checked_again_at_its_new_path` (the speed: `e2e/bench-fuse.py`) |
| NC-7 | A lookup watches its directory before the open of the name, so a name that the host makes or removes just after the open gives an event, and no long entry stays stale. | `linux_fuse::tests::caches::a_name_made_just_after_the_first_lookup_becomes_visible` |
| NC-8 | An overflow of the inotify queue (`IN_Q_OVERFLOW`) means lost events. The server then drops each entry and each cache of a known node, and in each watched directory the entry of each name that exists now. So a lost event leaves no negative entry, no old attribute and no old page. | `linux_fuse::tests::caches::an_overflow_of_the_watch_drops_each_cache` (a hook of the tests stands for the overflow) |
| NC-9 | A write of the host through a shared `mmap` makes no inotify event. The attributes of a node live 1 s, also in a watched directory, and the server asks for `FUSE_AUTO_INVAL_DATA`: at the next `GETATTR` the kernel sees the new `mtime` and drops the kept page cache. So such a write is visible after at most 1 s. A kernel with no such flag keeps the old pages until an event. | `linux_fuse::tests::caches::a_write_through_a_shared_mmap_becomes_visible` |

The limits of the caches: a name that the host removes stays visible for
the validity time of a positive entry (1 s), unless a watch of its
directory holds. A change of a file through a hard link in a directory
with no watch leaves the attributes of the other name stale for up to one
hour. A name that the program makes through FUSE also makes an event, so
the kernel looks it up one more time.

## The kinds and the classes

| ID | Property | Test |
|---|---|---|
| KC-1 | "See" is free: a lookup, `getattr`, `readlink`, `access` and `statfs` ask nothing and give the truth. | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden` (the test of `notes.txt` asks nothing) |
| KC-2 | List, read, write and exec ask when no grant gives the access. The server asks the chain of `pent run` (`SandboxConfig::file_decider`) in the thread of the request, with no deadline (KC-13). An allow serves the access; a deny gives `EACCES`. `--network blocked` does not stop the file questions: the file decider is apart from the decider of the sockets and the ports. | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden`, `pentd::file_questions::a_file_in_the_home_asks_and_the_answer_decides`; `--network blocked`: no test |
| KC-3 | The files of pent give `ENOENT` for each operation, also a lookup, and a listing does not show their names. The server checks this before the grants, so a flag on a parent (`-w=~`) does not open them. See also RN-28 ([run.md](run.md)) and LS-8 ([linux-sandbox.md](linux-sandbox.md)). | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden`, `security_linux_sandbox::files::test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |
| KC-4 | pentd computes the class of each question (QU-16), so the question of a credential in an area is sensitive, and only the human answers it with the exact target. A sensitive location is never grafted (GS-3, GS-6). | `pentd::file_questions::a_file_in_the_home_asks_and_the_answer_decides` |
| KC-5 | A temporary sibling that the program creates in this run gets the answer of its target; a file of the host never takes the answer of a similar name. The target is the longest candidate (`.claude.json.tmp.1` for `.claude.json`; `notes.txt~` and `.notes.txt.swp` for `notes.txt`) that is a regular file in the directory or that a grant lets the program write. The write, the rename and the removal of the sibling get that answer, so an atomic write of one file works in a directory with no rule. The stand-in holds only for the file that the program made: a create that finds a file of the host (`EEXIST` with no `O_EXCL`) checks the open of that file as itself, and a failed create keeps no stand-in. A rename removes the stand-ins of the source, the destination and each path below them. The destination keeps the stand-in only when the moved file had that answer already (the backup `notes.txt` to `notes.txt~`). So no rename gives the answer of another name to a file that the program may only delete, to an exchange or to the child of a moved directory. A sibling takes the answer only when a write of its own path is in the normal class (`AccessDecider::normal_write`, SEC-2). A name of the guard list (`evil.pth` next to `evil` in the Python user site) or of the pent class asks as itself, by a create and by a rename. With no decider, no sibling takes an answer. | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden` (`.claude.json`, and `notes.txt.secret` asks as itself), `linux_fuse::tests::policy::a_file_of_the_host_never_takes_the_answer_of_its_sibling`, `linux_fuse::tests::policy::a_rename_keeps_no_stand_in_for_another_file`, `linux_fuse::tests::policy::a_sibling_in_the_guard_list_does_not_take_the_answer_of_its_target`, `decide::tests::sandbox::the_sandbox_sees_the_class_of_a_sibling_and_of_a_moved_directory` |
| KC-6 | Each decision of the decider is an event of the run, with the operation (also `FsOp::List`), the path and the process: pent reads the name in the `/proc` of the child, because the PID of a request is in the PID namespace of the child. `pent denials` shows each refusal. | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden` (the event of the listing, the program `cat`) |
| KC-7 | A rule that only lists (`TRAVERSAL`) gives no listing in an area: the default rule on `/`, the traversal that a rule gives to each parent of its path (the area root and each directory down to the path, such as `~/.local/share`), and a `list` rule. A listing there asks, and a `list` rule decides through the chain (KC-8). | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden` (`private`), `linux::tests::rules::a_listing_right_on_the_area_root_lists_nothing_in_the_area` |
| KC-8 | In an area the chain applies each file rule, also one that the static layers cannot hold (a deny inside its width, an exact directory, a sensitive path inside). `pent run` warns about such a rule only outside the areas. | `differential_profile_kernel::limits::a_rule_on_the_whole_home_directory_gives_no_sensitive_file`, `an_exact_rule_on_a_directory_gives_no_child`, `a_deny_rule_inside_an_allow_rule_wins` |
| KC-9 | `PENT_QUESTION_LIMIT_MS` gives each question of a run a limit, at most 600 s. Only the tests set it (300 ms), so a probe of a refusal does not wait for an answer that nobody gives. | No test. |
| KC-10 | The check of the pent class for each request is quick: it classifies the path as it is, with no link resolution and no menu (`Classes::is_pent_unlinked`). The quick check is enough: a path of the FUSE server holds only real names, and the classes hold each directory of pent as given and as resolved. | `classes::tests::the_quick_check_of_the_pent_class_takes_the_real_names` |
| KC-11 | A rename checks a write of the old and of the new entry, and a write of a directory that holds a location of the guard list is sensitive (CL-11 in [rules.md](rules.md), SEC-4). So a move of `~/.ssh` out, or of a new tree in as `~/.ssh` or `~/.config/git`, asks with a warning, and only the exact target answers it. | `decide::tests::sandbox::a_rename_of_a_directory_with_a_guard_location_asks_as_sensitive`, `class::tests::guard_spots::a_write_of_a_directory_that_holds_a_guard_location_is_sensitive` |
| KC-12 | A rule of the guard list that matches file names at any depth (`*.pth` in `~/.local/lib`, the keys in `~/.ssh`) does not see a directory that moves with one `renameat2(2)`. So a rename of a directory between places that are not in the same such directories gets `EXDEV` (`AccessDecider::moves_guard`, SEC-4). `mv` and other tools then copy each file, and each file asks as itself. A rename of a directory that holds a directory of pent (`~/.config`), out or in, also gets `EXDEV`, so the files of pent never move and no tree takes their place. A file, a directory that moves inside the same such directory (an installer in `site-packages`), and a directory elsewhere move as usual. With no classes of the user (no home directory), no rename gets `EXDEV`. | `linux_fuse::tests::policy::a_directory_moves_no_name_of_the_guard_list`, `class::tests::guard_spots::a_subtree_inside_a_directory_of_file_names_holds_its_location` |
| KC-13 | A question does not hold a program that ends. The kernel waits for the reply to a FUSE request that the server has read, also after a signal killed the caller, and `fuser` answers no `FUSE_INTERRUPT`. A question has no deadline, so the decider asks a `Waiter` every 100 ms whether the caller still waits: the request checks its caller in the `/proc` of the child, and when a signal that asks the caller to stop (SIGHUP, SIGINT, SIGQUIT, SIGTERM: `STOP_SIGNALS`) and that it does not block waits for it (`SigPnd` or `ShdPnd` without `SigBlk`), or the caller is gone, the request ends with `EINTR`. Another signal keeps the wait: SIGWINCH of a resize, SIGCHLD of a child and SIGTSTP of Ctrl-Z do not make an open fail. This covers a SIGKILL (the kernel turns SIGINT, SIGTERM and SIGHUP into one when the task does not catch them), a caught signal (the Ctrl-C handler of Python and Node, which runs only after the request), and Ctrl-\\ (SIGQUIT). The call then fails with `EINTR`, as a slow call does after a signal: Python and Go try it again. The question stays open. A decision that a rule, a flag or an answer knows comes first, also for a caller that is gone. The request of the PID 0 (a process outside the PID namespace of the child) waits until the answer, because pent cannot check it. **The limits:** a signal that the caller blocks, or a signal that `STOP_SIGNALS` does not hold (SIGUSR1, SIGALRM), does not end the wait, and a program that does not try a call again after `EINTR` fails that call. | `linux_fuse::tests::ask::a_question_stops_to_wait_when_its_caller_is_gone`, `a_caller_with_no_pid_waits_for_its_decision`, `decide::tests::wait::a_known_decision_needs_no_waiting_caller`, `linux_procfacts::tests::a_pending_kill_shows_in_the_status`, `a_pending_signal_that_the_task_does_not_block_ends_the_wait`, `a_caught_signal_of_a_real_task_ends_the_wait`, `linux_procfacts::tests::a_task_ends_when_it_is_gone` |

## The areas

| ID | Property | Test |
|---|---|---|
| AR-1 | The areas are each directory below `/` that the base does not name and that holds no path of the base (`/home`, `/root`, `/opt`, `/srv`, `/mnt`, `/boot`, `/usr/local`, `/var/lib`, ...), and the home directory when no area holds it. The walk never enters the base or a private directory. A file or a symbolic link at those levels gets no area, and Landlock refuses it. A home directory below a private directory (the tests) becomes an area, and the child binds it back before FUSE covers it. | `linux::tests::rules::the_areas_are_the_directories_outside_the_base` |
| AR-2 | Landlock gives all rights on each FUSE root. The child opens the path after the FUSE mounts, so the rule binds to the FUSE root and covers each graft below it: a graft that no grant names is readable. | `linux_graft::tests::areas::an_area_of_the_host_applies_the_grants_and_its_rule_covers_a_graft` |
| AR-3 | The server applies the grants. It computes the Landlock rights of the same rules (without the rules of the FUSE roots) at the path of the node, and checks the right of the operation: `READ_FILE`, `WRITE_FILE` or `EXECUTE` for an open (an open for `execve` has `__FMODE_EXEC`), `TRUNCATE` for a new size, `READ_DIR` for a listing, a `MAKE_*` or `REMOVE_*` right at the path of a new or removed entry, and `REFER` at both ends of a move to another directory. An access with no right gets `EACCES`. A test of a path gives the truth. | `linux_graft::tests::areas::the_home_area_applies_the_grants_and_its_rule_covers_a_graft`, `an_area_of_the_host_applies_the_grants_and_its_rule_covers_a_graft`, `differential_profile_kernel::table::the_rules_and_the_kernel_agree`, `diff_1_a_test_of_a_path_gives_the_truth_and_no_denial` |
| AR-4 | A rule on a path that does not exist yet applies: `write ~/made/**` lets the program make `~/made`. Landlock skips such a rule, so the server applies it. | the two tests of AR-3, the row `made-in-the-run-write` of `the_rules_and_the_kernel_agree` |
| AR-5 | A rule on a file holds after a rename puts a new inode at its path (an atomic replace): the server checks paths, not inodes. | the two tests of AR-3 (the file `cfg`) |
| AR-9 | A rule on a path that is not a directory at the start gives only that path, as Landlock gives only the inode of the file (SEC-3). A directory that the program puts at that path gets no right below it. An exact rule on a missing path stays out of the static grants (`HeldBack::Missing`, RN-34 in [run.md](run.md)), and the chain answers it for that path alone. A rule on a directory and a subtree on a missing path keep their trees (AR-4). | `linux::tests::rules::a_rule_on_a_file_gives_nothing_below_its_path_in_an_area`, `decide::tests::sandbox::an_exact_rule_on_a_missing_directory_gives_no_tree` |
| AR-6 | The rules of a private directory above an area (all rights on the empty tmpfs of `/tmp`) do not reach into the area. | `linux_graft::tests::areas::the_home_area_applies_the_grants_and_its_rule_covers_a_graft` |
| AR-7 | No run has an overlay or a staging directory: the server writes each file in place. A write-listed file outside the areas (`/etc/app.conf`) gets only a Landlock rule on its inode, so an atomic replace of it fails. | `e2e_linux::signals::sigterm_ends_the_child_and_cleans_up` |
| AR-8 | A symbolic link, a named pipe and a Unix socket need `MAKE_SYM`, `MAKE_FIFO` and `MAKE_SOCK` at their path. A device node gets `EPERM`. A hard link gets `EPERM` (not implemented). | the two tests of AR-3 (`ln -s`, `mkfifo`); the device and the hard link: no test |

Each test of the operations also checks that the session ends cleanly when
the mount namespace goes: `lookup_getattr_and_read`, `create_write_and_modes`,
`rename_unlink_mkdir_and_rmdir`, `setattr_mode_size_and_times`,
`readdir_lists_all_names`.

## The limits

- **The cost of FUSE.** Each spawn mounts one FUSE area for each directory
  outside the base, and an access in an area that no graft covers goes
  through FUSE. `e2e/bench-fuse.py` measures the cost.
- **The validity of a graft.** The kernel checks the entry under a graft
  again when its validity time ends or when the watch drops it. The server
  gives the same node, so the graft stays. When the host moves or
  replaces the real directory, the kernel drops the entry and the graft
  with it (GS-9).
- **The Landlock rules in an area.** The Landlock step of the hook opens
  each path of its rules in the child, after the FUSE mounts. A rule in an
  area thus binds to a FUSE node, and its open sends requests to pent;
  this works only because pent serves the areas during the spawn.
- **An execute-only grant** runs a binary, not a script: the interpreter
  needs a read, as with Landlock.
- **A program outside `$HOME`.** A program can take the home directory
  from the password database (`curl` reads `~/.ssh/known_hosts` there).
  That path is in an area too, so it asks.
- **The inode number of a listing.** `stat` gives the number of the node,
  because `fuser` uses one number for both. A listing gives the number of
  the node when the node exists, else the real inode number, so `ls -i` can
  differ from `stat` for a name that no lookup has seen.
