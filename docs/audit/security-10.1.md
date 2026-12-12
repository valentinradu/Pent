# The security audit of 2026-12-08

This file is an audit of the code of the branch `next` at commit `f7622c3`
(2026-12-08). It gives the state of each finding now.

**The scope.** The audit looks at the new surface as one system: the FUSE
server and the grafts, the seccomp supervisor (Unix sockets, the
loopback), the stub and the orphans, the chain of deciders and the context
of a question, pentd (the queue, the groups, the answers), `agent.sock`,
the advisor, the proxy and DNS, the rules and the workspaces. The audit
looked first for attacks that cross two parts.

**The threat model.** The program in the sandbox is hostile. It controls
each path, name, command line, socket address, file content and timing
that it can make. It has the user ID of the user. It cannot reach
`pentd.sock`, the rules or the settings. A process of the same user
outside the sandbox is not in the threat model.

**The method.** Claude read the code, not only the reports. Each finding of
the severity Medium or higher got a test of the secure behaviour first,
with `#[ignore = "OPEN SEC-n: ..."]` ([ghost-tests.md](../testing/ghost-tests.md),
rule 7). Each test failed for the reason that its section gives. The fix
removed each `#[ignore]`. Claude took each fix out by hand, ran its test,
and saw it fail.

## The state of the findings

| ID | Severity | Finding | State | Tests | Claim |
|---|---|---|---|---|---|
| SEC-1 | Medium | A key of `pent monitor` answers a question that the human did not read. | Fixed | `monitor::model::tests::confirm::a_key_after_the_selected_question_goes_answers_no_other_question`, `a_selection_that_the_human_did_not_make_needs_a_confirmation`, `a_group_answer_needs_the_group_of_the_last_key` | MO-9 (`pentd.md`) |
| SEC-2 | High | A sibling in the guard list takes the answer of its normal target. | Fixed | `linux_fuse::tests::policy::a_sibling_in_the_guard_list_does_not_take_the_answer_of_its_target`, `class::tests::guard_spots::a_subtree_inside_a_directory_of_file_names_holds_its_location` | KC-5 (`fuse.md`), CL-12 (`rules.md`), RN-35 (`run.md`) |
| SEC-3 | High | An exact rule on a path that is not a directory becomes a tree in a FUSE area. | Fixed | `decide::tests::sandbox::an_exact_rule_on_a_missing_directory_gives_no_tree`, `linux::tests::rules::a_rule_on_a_file_gives_nothing_below_its_path_in_an_area` | AR-9 (`fuse.md`), RN-34 (`run.md`) |
| SEC-4 | Medium | A rename moves a guard location with its directory. | Fixed | `class::tests::guard_spots::a_write_of_a_directory_that_holds_a_guard_location_is_sensitive`, `decide::tests::sandbox::a_rename_of_a_directory_with_a_guard_location_asks_as_sensitive`, `linux_fuse::tests::policy::a_directory_moves_no_name_of_the_guard_list` | CL-11 (`rules.md`), KC-11, KC-12 (`fuse.md`), RN-36 (`run.md`) |
| SEC-5 | High | `-w` lets the program change `.git/config` and `.git/hooks` of the workspace. | Accepted by design | `containment_doc_claims::workspace::a_link_in_the_workspace_gives_no_file_outside_it` (the links only) | LS-9 (`linux-sandbox.md`) |
| SEC-6 | Low | A planted `.git` in a parent directory moves the workspace of later runs. | Accepted | No test: two runs and a human answer | QU-18 (`pentd.md`) |
| SEC-7 | Low | The `agent.sock` of another run is not in the pent class. | Fixed | `class::tests::classes::the_agent_socket_of_another_run_is_in_the_pent_class` | CL-13 (`rules.md`), AG-11 (`agent.md`) |
| SEC-8 | Low | Without the PID namespace, the program can signal each process of the user. | Warning fixed; the trap of `kill(2)` is open | `linux::tests::proc::a_shared_proc_names_what_the_command_can_see` | LS-3 (`linux-sandbox.md`) |
| SEC-9 | Informational | A group deny resolves questions of other kinds. | Fixed | `monitor::model::tests::answers::a_group_deny_decides_only_the_questions_of_the_group` | MO-10 (`pentd.md`) |
| SEC-10 | Informational | The program and the context of a question can come from two processes. | Accepted | No test: both values are untrusted text | MO-3 (`pentd.md`) |
| SEC-11 | High | The rest of SEC-5: other ways for the program to make git on the host run its code. | Accepted by design | No test: the decision of SEC-5 | LS-9 (`linux-sandbox.md`) |

The claims are in [`docs/security/`](../security/README.md).

## SEC-1 — a key of the monitor answers a question that the human did not read (Medium, fixed)

**The attack.** The program makes a harmless question A, then a question B
(for example a read of `~/.ssh/id_ed25519`). The human selects A and
presses `a`. Just before the key, the agent sends `pent deny A` on
`agent.sock`. `Model::remove` selects the next question, B, and the key
allows B with the scope `remember`. Two other paths gave the same result:
`Model::apply` selected a new question on an empty list, and
`refresh_groups` could make the target of a group wider just before `A`.

**The fix.** The model keeps a flag `unconfirmed`
(`crates/pent/src/monitor/model.rs`). The flag goes up when another
question takes the place of the selected one, when the first question
comes, and when pentd sends the selected question again with other
content. Then the next answer key sends nothing and shows "the selection
changed". A move key, Enter or the same answer key again confirms. `A` and
`D` also send nothing when the members or the target of the group changed
since the last key of the human, and show "the group changed".

## SEC-2 — a sibling in the guard list takes the answer of its target (High, fixed)

**The attack.** The human allows `write .../site-packages/**`. The program
makes `evil`, then opens `evil.pth` with `O_CREAT`. `Tree::require` calls
`sibling_target`, and `sibling_candidates("evil.pth")` gives `evil`. The
decider thus sees "write `.../evil`", and the rule allows it. Each later
Python process on the host runs the code in `evil.pth`. A rename of `evil`
to `evil.x.pth` works in the same way.

**The fix.** `AccessDecider::normal_write` gives the class of a write of a
path. The FUSE server lets a sibling take the answer of its target only
when the own path of the sibling is in the normal class. The fix found a
second way: a subtree inside a directory of a rule of file names did not
hold the `*.pth` location for a static grant or a graft.
`subtree_holds_guard_for` and `guard_spots_in` now count such a subtree.

## SEC-3 — an exact rule on a path that is not a directory becomes a tree (High, fixed)

**The attack.** The program asks to make `~/.config/git`, and the human
allows the exact target with `remember`. The program does not make the
directory. In the next run `Grants::of` puts the missing path into
`SandboxPaths::read_write`, and `AccessPolicy::rights_in_area` gives each
path below it all rights in the FUSE area. The program then writes
`~/.config/git/config` or a hook, and git on the host runs it. A path that
is a regular file at the start gave the same tree, after a replace by a
directory.

**The fix.** An exact rule on a path that is missing at the start stays out
of `SandboxPaths` (`HeldBack::Missing` in `decide/grants.rs`), so the chain
decides that path alone. A rule on a path that is a file at the start gives
only its own path in a FUSE area (the `leaves` of `AccessPolicy` in
`linux/ruleset.rs`), as Landlock gives only the inode.

## SEC-4 — a rename moves a guard location with its directory (Medium, fixed)

**The attack.** A write of `~/.ssh` (the directory entry) was in the normal
class. After one normal answer, the program renamed `~/.ssh` to
`~/x/keys`, where the keys had a normal path. In the other direction, it
renamed a tree with `authorized_keys` to `~/.ssh`. The same worked for
`~/.config/git` and `~/.cargo`.

**The fix.** A write of a path that holds a location of the guard list gets
the strictest class of those locations (`Classifier::classify`). The FUSE
server checks a rename as a write of both entries, so only the exact target
answers, with a warning. A static grant and a graft keep the class of the
base alone (`classify_alone`): their holes already check the locations
below. For a rule of file names (`*.pth`, the keys at any depth of
`~/.ssh`), the FUSE server gives `EXDEV` to a rename of a directory from or
to such a place (`AccessDecider::moves_guard`). A tool then copies each
file, and each file asks as itself.

## SEC-5 and SEC-11 — the git directory of the workspace (High, accepted by design)

**The attack.** The user runs `pent run -w -- claude` in a git repository.
The program adds `fsmonitor = <command>` to `.git/config`, or writes
`.git/hooks/pre-commit`. The next `git status` of the user on the host runs
the command outside the sandbox.

**The decision.** A first fix made `config`, `hooks` and `config.worktree`
of the repository read-only with mounts. Its review found more ways around
it (SEC-11):

- The program makes `.git/commondir`, so git reads the config of another
  directory.
- The program replaces a `.git` that is a symbolic link.
- The config and the hooks of a submodule (`.git/modules/NAME`) stay
  writable.
- A repository that the program makes during the run has no guard.
- The config names normal files of the workspace: `core.hooksPath =
  .husky/_` or `[include] path = ...`.
- A repository below the workspace (`-w ~/src` with many clones) gets no
  guard.
- When `.git/hooks` or `.git/config` is a symbolic link, the bind lands on
  the target. The program removes the link and makes a new `hooks`
  directory.
- The guard wrote an empty `hooks` and `config` into a repository of the
  host, also without `-w`.

The user decided: git is not special. With `-w` the workspace is the work
of the program, also its `.git`. Pent decides a later read of a file when
it happens, if pent runs the program that reads it. Only the files of pent
and the guard list outside the workspace are special. The fix is removed.
LS-9 and the threat model in [`docs/security/README.md`](../security/README.md)
give the decision. `a_link_in_the_workspace_gives_no_file_outside_it`
shows that a link in the workspace gives no file outside it.

## SEC-6 — a planted `.git` moves the workspace of later runs (Low, accepted)

**The attack.** `workspace_of_run` (`run/start.rs`) takes the nearest parent of
the working directory where `.git` exists. With a write answer in `~/work`,
the program makes `~/work/.git`. Later runs below `~/work` then share the
workspace `~/work`, and each `remember here` rule of one project holds in
the others.

**The reason.** The attack needs a human answer for a write in a parent
directory. The monitor shows the workspace of each question before a
`remember here` answer (QU-18). A rule of the wrong workspace gives only
what a human allowed for a sibling project of the same key. A possible
fix: take `.git` only when it is a directory with a `HEAD` file, or the
file of a worktree that names a real directory.

## SEC-7 — the `agent.sock` of another run (Low, fixed)

**The attack.** The program of run A connects to the `agent.sock` of run B.
After one normal answer, it reads the refusals of run B and denies or skips
its questions.

**The fix.** A Unix socket in a directory `pent-agent-*`
(`AGENT_DIR_PREFIX` in `class.rs`) next to the runtime directory of pent or
in `/tmp` is in the pent class. The socket of the run is on the list of the
sandbox, which the supervisor checks first.

## SEC-8 — signals without the PID namespace (Low, the warning fixed)

**The attack.** In a container the kernel refuses the private `proc`, and
pent runs without the PID namespace. `kill(2)` checks the user ID, not the
user namespace, so the program can send `SIGKILL` to pentd, to
`pent monitor` or to the shell of the user.

**The state.** The warning of such a run and `pent check` say: "the command
can send a signal to each process of this user: pentd, the monitor, the
shell". The full fix is open: trap `kill(2)`, `tgkill(2)` and
`pidfd_open(2)` in the supervisor, and refuse a PID outside the tree.

## SEC-9 — a group deny resolves questions of other kinds (Informational, fixed)

**The attack.** `width_group` found the target of a group for an allow. A
deny of a read also refuses a write and an exec (RU-2), so `D` also
resolved open questions that the group did not show.

**The fix.** Before `D` sends one deny for the target of a group, the
monitor checks with `Resolving` and `Decision::Deny` if the target resolves
an open question outside the group. Then each member gets an exact deny.

## SEC-10 — the program and the context of a question can differ (Informational, accepted)

**The attack.** Two processes of the program make the same access. The
first caller that reads `/proc` gives the context (`Decider::context_of`),
and the first ask that reaches pentd names the program (QU-10). A question
can thus name `cargo` and show the chain of another process.

**The reason.** Both values are untrusted text, the screen marks them so
(MO-3), and neither one changes the class, the menu or the target of the
question. A fix needs a context for each process of a waiting request, for
a small gain.

## The attacks that hold

| Attack | The defense | Tests |
|---|---|---|
| An answer is wider than its question, or a menu of the session offers a wide target for a sensitive access. | pentd computes the class and the menu itself and checks each answer (QU-3, QU-5, QU-16). | `queue::tests::answers::an_answer_is_checked`, `a_sensitive_question_takes_only_its_exact_target_whatever_its_menu`, `pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session` |
| A group pulls a sensitive question, a question of another key, or a target outside its part. | A group holds only normal questions of one key and one session, and its target stays below its part (MO-7, MO-8). | `group::tests::a_group_never_holds_a_sensitive_question_or_two_kinds_or_two_keys`, `the_target_of_a_tool_place_stays_below_its_root` |
| A rule or an answer of one key applies to another key. | `Resolving` needs the same key; a key has a fixed set of characters and one file. | `queue::tests::answers::the_scope_decides_which_sessions_share_the_answer`, `rule::tests::values::a_rule_path_is_absolute_and_normal` |
| The program chooses the workspace of `remember here`. | `pent run` finds the workspace at the start, outside the sandbox, and sends it in its hold (QU-18). See SEC-6 for a later run. | `pentd::queue::remember_here_writes_the_workspace_of_the_run`, `queue::tests::answers::remember_here_resolves_only_the_same_run` |
| The agent makes a deny or a skip hit a question of another run, or reuses an old code. | pentd accepts a deny or a skip only for an open question of the session of the relay (AG-4); a code is random in 887,503,681 values. | `hub::tests::agent::the_agent_of_a_session_denies_only_its_own_questions`, `the_deny_of_the_agent_names_the_exact_target`, `pentd::agent::the_agent_can_deny_and_skip_but_never_allow` |
| The agent allows, or reaches `pentd.sock`. | `agent.sock` has no allow verb; the runtime directory is masked and never on the list of the supervisor (AG-1, AG-2, PD-10). | `pentd::agent::the_agent_can_deny_and_skip_but_never_allow`, `the_program_cannot_see_the_socket_of_pentd`, `linux_unixconn::tests::the_policy_never_takes_a_socket_in_the_files_of_pent` |
| The program reaches the advisor, or its note decides or widens an answer. | The port of the advisor is in the pent class; a note is text on one question; no code of the groups or of the queue reads a note. | `decide::tests::grants::no_rule_opens_the_port_of_the_advisor`, `queue::tests::advisor::only_the_newest_consult_keeps_its_advice`, `view::tests::the_note_of_the_model_shows_as_untrusted_text` (At the tag `v0.3.0`; the next release removes the advisor and these tests.) |
| A graft of an answer exposes a sensitive path or a file of pent. | `graft_plan` needs a normal base, no deny inside, no file of pent; each sensitive spot is a hole; a write graft keeps each hole directly in the width, so a rename of a hole fails with `EBUSY`; the helper refuses a link in the path. | `decide::tests::sandbox::a_graft_needs_a_clean_subtree`, `linux_graft::tests::plans::a_graft_keeps_its_holes_with_fuse`, `a_write_graft_keeps_each_hole_directly_in_the_width`, `the_holes_of_a_write_graft_go_up_to_their_first_component`, `the_child_plans_skip_links_and_stop_at_the_limit` |
| A hard link gives a credential a normal name. | The FUSE server has no `link` operation (`ENOSYS`), and a link between two mounts fails with `EXDEV`. | No test. |
| The stub or the end of the orphans signals a process of the host. | `end_tree` sends `SIGKILL` only to a PID of its own children list, above 0, before it reaps; only the stub reaps its children. See SEC-8 for the program itself. | `linux::tests::orphans::the_end_of_the_orphans_reaches_each_level_of_the_tree`, `the_end_of_the_orphans_ends_on_an_empty_or_a_broken_list`, `linux::tests::stub::no_orphan_outlives_the_command_without_a_pid_namespace` |
| The program blocks the FUSE server or pentd, so that a deadline becomes an allow. | The pool of workers grows to 1024; an operation on a handle runs in a reader thread; each deadline, each failure of pentd and a stopped runtime give a deny. | `client::tests::each_deadline_gives_a_refusal_at_its_time_and_not_before`, `a_failure_of_pentd_refuses_at_once`, `decide::tests::chain::a_question_of_the_supervisor_ends_with_a_deny_when_the_runtime_stops`, `without_pentd_an_open_access_is_a_refusal_of_the_base` |
| The program changes the path of a Unix socket after the check, or uses a link. | The supervisor takes the family from the socket, pins the socket before the decision, and only the canonical form can allow. | `linux_unixconn::tests::a_pinned_socket_keeps_its_target_after_a_swap_of_the_path`, `a_pin_refuses_a_link_in_the_path_and_a_file_that_is_no_socket`, `the_policy_compares_canonical_paths`, `containment_supervisor::refused::a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not` |
| A run with another home makes a class looser. | pentd and `pent run` classify with both homes; the strictest class wins (QU-16). | `hub::tests::classes::a_session_classifies_with_its_own_home_too`, `run::tests::the_classes_of_a_run_guard_both_homes` |
| Untrusted text reaches the terminal as a control sequence. | Each text of the program goes through `safe`, and the screen marks the facts, the reason and the note as untrusted (CC-7, MO-3, AG-5). | `view::tests::the_details_show_the_facts_of_the_question_as_untrusted_text`, `answer::tests::a_question_shows_its_menu_and_escapes_the_program`, `view::tests::a_skip_of_the_agent_shows_its_reason_as_untrusted_text` |
| The notification hook carries text of the program. | The hook gets only the number of open questions (NH-2). | `pentd::notify::one_burst_gives_one_run_with_the_number_of_open_questions` |
