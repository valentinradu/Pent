# The security audit of the new surface (step 10.1)

Date: 2026-12-08, the branch `next`, commit `f7622c3`. The audit looks at
the new surface as one system: the FUSE server and the grafts, the
seccomp supervisor (Unix sockets, the loopback), the stub and the orphans,
the chain of deciders and the context of a question, pentd with its queue,
its groups and its answers, `agent.sock`, the advisor, the proxy and DNS,
and the rules, the profiles and the workspaces. The audit looked first for
attacks that cross two parts, because the report of one step cannot see
them.

**The threat model.** The program in the sandbox is hostile. It controls
each path, name, command line, socket address, file content and timing
that it can make. It has the user ID of the user. It cannot reach
`pentd.sock`, the rules or the settings. A process of the same user
outside the sandbox is not in the threat model.

**The method.** Claude read the code, not only the reports. Each finding
of the severity Medium or higher has a test in the module or the test file
of its part. The test states the secure behaviour, and it has
`#[ignore = "OPEN SEC-n: ..."]`, so `cargo test --workspace` still passes
(`docs/testing/ghost-tests.md`). Claude ran each test one time with
`--include-ignored`, and each one failed for the reason that its section
gives. Run them with:

```bash
cargo test -p pent --bin pent monitor::model::tests::a_key_after_the_selected_question_goes_answers_no_other_question -- --include-ignored
cargo test -p pent-sandbox --lib linux_fuse::tests::a_sibling_in_the_guard_list_does_not_take_the_answer_of_its_target -- --include-ignored
cargo test -p pent --bin pent commands::decide::tests::an_exact_rule_on_a_missing_directory_gives_no_tree -- --include-ignored
cargo test -p pent-rules --lib class::tests::a_write_of_a_directory_that_holds_a_guard_location_is_sensitive -- --include-ignored
cargo test -p pent --test containment_doc_claims the_git_directory_of_the_workspace_runs_no_code_of_the_program -- --include-ignored
```

This step changed no production code. The commit after `5e79191` ("fix:
the findings of the audit of step 10.1") fixes SEC-1 to SEC-5 and SEC-7
to SEC-9, removes each `#[ignore]` of the tests above, and adds a test for
each fix of a finding of the severity Low or Informational. The commands
above now run the tests with no `--include-ignored`. SEC-6 and SEC-10 stay
as accepted risks; their sections give the reason. The section "The state
of the findings" below gives each fix and its test.

## The findings

| ID | Severity | Finding | Parts | Test | Result |
|---|---|---|---|---|---|
| SEC-1 | Medium | When the selected question goes, `pent monitor` selects the next one, and the next key answers it. The agent can end its own question at a time that it chooses. | `agent.sock`, pentd (the verdicts to the watchers), `pent monitor` | `monitor::model::tests::a_key_after_the_selected_question_goes_answers_no_other_question`, `a_selection_that_the_human_did_not_make_needs_a_confirmation`, `a_group_answer_needs_the_group_of_the_last_key` | **Fixed** |
| SEC-2 | High | A temporary sibling takes the answer of its target, and the class of the sibling's own path never counts: `evil.pth` in the Python user site gets the answer of `evil`. | the FUSE server (KC-5), the guard list, the chain of deciders | `linux_fuse::tests::a_sibling_in_the_guard_list_does_not_take_the_answer_of_its_target`, `class::tests::a_subtree_inside_a_directory_of_file_names_holds_its_location` | **Fixed** |
| SEC-3 | High | An exact rule on a path that is not a directory at the start becomes a tree in a FUSE area: each path below it gets all rights, with no class check. | the rules (`Grants::of`), `SandboxPaths`, the policy of the FUSE server, the guard list | `commands::decide::tests::an_exact_rule_on_a_missing_directory_gives_no_tree`, `linux::tests::a_rule_on_a_file_gives_nothing_below_its_path_in_an_area` | **Fixed** |
| SEC-4 | Medium | A write of a directory entry is in the normal class, also when the directory holds a guard location. A rename then moves the location out of the guard list, or a new tree into it. | the FUSE server (`rename`), the classes | `class::tests::a_write_of_a_directory_that_holds_a_guard_location_is_sensitive`, `decide::tests::a_rename_of_a_directory_with_a_guard_location_asks_as_sensitive`, `linux_fuse::tests::a_directory_moves_no_name_of_the_guard_list` | **Fixed** |
| SEC-5 | High | `-w` lets the program change `<workspace>/.git/config` and `<workspace>/.git/hooks`, which `git` runs on the host at the next command of the user. | the flags (`-w`), the sandbox (the read-only `.pent`), the guard list | `containment_doc_claims::the_git_directory_of_the_workspace_runs_no_code_of_the_program`, `git_in_the_sandbox_still_commits_in_the_workspace`, `linux_git::tests::*` | **Partly fixed**: the rest is SEC-11 |
| SEC-6 | Low | The program can plant a `.git` in a parent directory in one run. Later runs below it then share one workspace for `remember here`. | the workspace of a run (`run.rs`), the file grants, the rules | No test: two runs and a human answer; the monitor shows the workspace (QU-18). | **Accepted** |
| SEC-7 | Low | The `agent.sock` of another run is not in the pent class. After one human answer, the program can read the refusals of that run and deny or skip its questions. | `agent.sock`, the Unix supervisor, the classes | `class::tests::the_agent_socket_of_another_run_is_in_the_pent_class` | **Fixed** |
| SEC-8 | Low | Without the PID namespace (a container), the program can send a signal to each process of the user: pentd, `pent monitor`, the shell. The warning of the run does not say so. | the stub and the PID namespace, pentd | `linux::tests::a_shared_proc_names_what_the_command_can_see` (the warning) | **Fixed** (the warning); the trap of `kill(2)` stays open |
| SEC-9 | Informational | A group deny (`D`) uses the target that the group found for an allow. A deny of a kind refuses the wider kinds too (RU-2), so it also resolves open write and exec questions that the group does not show. | `pent monitor` (groups), the queue | `monitor::model::tests::a_group_deny_decides_only_the_questions_of_the_group` | **Fixed** |
| SEC-10 | Informational | The program of a question and its context can come from two processes: the first ask that reaches pentd names the program, and the first caller that reads `/proc` gives the context. | the chain of deciders (`context_of`), the queue (QU-10) | No test: both values are untrusted text, and the screen says so. | **Accepted** |
| SEC-11 | High | The rest of SEC-5: the program can make `.git/commondir` (git then reads the config of another directory), replace a `.git` that is a symbolic link, change the config and the hooks of a submodule (`.git/modules`), or make a new repository during the run; git on the host then runs code of the program. | the sandbox (the git guard of step 10.1), git | no test yet | Open |

## SEC-1 — a key of the monitor answers a question that the human did not read (Medium)

**The attack.**

1. The program makes a harmless question A and, after it, a question B
   that the human must not allow (for example a read of
   `~/.ssh/id_ed25519`, sensitive, with its exact target).
2. The human selects A in `pent monitor`, reads it, sets the scope to
   `remember` and presses `a`.
3. Just before the key, the agent sends `pent deny A` on `agent.sock`.
   pentd resolves A and sends the verdict to each watcher.
4. `Model::remove` sees that A was selected and selects the next question
   on the screen: B. The key `a` arrives after the verdict and sends an
   allow of B with the scope `remember`. pentd checks the answer (the
   menu, the exact target of a sensitive question) and writes the rule.

The agent does not know when the human presses a key, but it can repeat
the trick for each question, and one hit is enough. Two other paths give
the same result:

- `Model::apply` selects a new question when nothing is selected, so a key
  on an empty list answers the question that came in the same moment.
- `refresh_groups` makes the groups again for each new question. A new
  question below the same tool place can make the target of the group
  wider just before `A`.

**The code.** `crates/pent/src/monitor/model.rs`: `Model::remove` (the
next selection), `Model::apply` (`Message::Question` when nothing is
selected), `Model::answer` and `Model::answer_group` (they read the state
at the time of the key). `crates/pent/src/daemon/hub.rs`, `Hub::apply`:
each verdict, also the deny of the agent, goes to each watcher.

**The test.** `a_key_after_the_selected_question_goes_answers_no_other_question`
selects A, applies the verdict of A, presses `a`, and asserts that no
answer goes to B. Today the model sends an allow of B with the scope
`remember`.

**The fix.** An answer key must act only on the question (and the group
target) that the screen showed:

- When the selected question goes, select nothing, show "the question
  went", and make the human move the selection before `a`, `d`, `A` or `D`
  works again.
- Do not select a new question by itself; or let an answer key work only
  when the selected row was on the screen for a short time (for example
  500 ms).
- Keep the target of a group as the screen drew it, and send the answer
  only when the group is still the same.

## SEC-2 — a sibling in the guard list takes the answer of its normal target (High)

**The attack.**

1. The run has an answer, a rule or a flag that lets the program write the
   normal file `~/.local/lib/python3.X/site-packages/evil`. For example,
   for `pip install --user`, the human allows `write
   .../site-packages/**`. The width holds the `*.pth` pattern of the guard
   list, so no graft gives it, and the FUSE server serves it.
2. The program makes `evil`.
3. The program opens `evil.pth` with `O_CREAT`. `Tree::require` sees a
   create and calls `sibling_target`. `sibling_candidates("evil.pth")`
   gives `evil`, which is a regular file. The subject of the decision is
   thus `evil`, not `evil.pth`: the decider gets "write `.../evil`", and
   the rule allows it.
4. The program writes `import os; os.system(...)` into `evil.pth`. Each
   later Python process on the host runs it. A rename of `evil` to
   `evil.x.pth` works in the same way (the rename checks the destination
   as a create).

The sensitive class says that only an exact answer of the human, with a
warning, may make a `*.pth` file. Here the human sees no question. In the
same way, a question about a sibling names the target, not the path that
the program makes.

**The code.** `crates/pent-sandbox/src/linux_fuse.rs`: `Tree::require`
(the stand-in before the decider), `Tree::sibling_target`,
`sibling_candidates`. Only `hidden(&subject)` and `grants(&subject)` are
checked; the class of `path` is not.

**The test.** `a_sibling_in_the_guard_list_does_not_take_the_answer_of_its_target`
gives the tree a decider that allows only the file `evil`, as an exact
answer does. The create of `evil.pth` and the rename to `evil.x.pth` must
fail. Today both work, and the decider never sees a `.pth` path.

**The fix.** A stand-in is safe only when the sibling's own path is in the
normal class. Add a method to `AccessDecider` that gives the class of a
path (pent run has `Classes`), and use the stand-in only when the class of
`path` is normal. Else decide `path` itself. Add the test to KC-5.

## SEC-3 — an exact rule on a path that is not a directory becomes a tree (High)

**The attack.**

1. Run 1: the program asks to make `~/.config/git`. The class of a write
   of `~/.config/git` is normal (the guard list names `config` and `hooks`
   below it, not the directory). The menu has only the exact target,
   because `~/.config` holds the files of pent. The human allows it with
   `remember`. The program does not make the directory, or it removes the
   directory before the end of the run (the exact answer allows the
   removal).
2. Run 2: `Grants::of` checks the exact rule. The class of the path is
   normal, and `is_dir` is false, so `file_held_back` gives `None`. The
   path goes into `SandboxPaths::read_write`, which has no width.
3. `add_ruleset_rules` gives the path `access::ALL`.
   `AccessPolicy::for_fuse` keeps a path that does not exist, and
   `rights_in_area` adds the rights of each parent path, as Landlock does
   for a directory. Thus each path below `~/.config/git` has all rights.
4. The program makes `~/.config/git/config` with `core.fsmonitor` or
   `core.hooksPath`, or a hook in `~/.config/git/hooks`. The FUSE server
   allows it from the grants, before any class check. `git` runs the code
   on the host at the next command of the user.

A path that is a regular file at the start gives the same tree: the
program removes the file and makes a directory with the same name. Outside
a FUSE area Landlock does not have this problem, because its rule binds to
the inode of the file, and it skips a missing path.

**The code.** `crates/pent/src/commands/decide.rs`: `Grants::of`,
`file_held_back` (only a directory gets `HeldBack::Directory`).
`crates/pent-sandbox/src/linux.rs`: `add_ruleset_rules`,
`AccessPolicy::for_fuse` (`keep_missing`), `AccessPolicy::rights_in_area`.
`crates/pent-sandbox/src/linux_fuse.rs`: `Tree::require` (`grants(&path)`
comes before the decider).

**The test.** `an_exact_rule_on_a_missing_directory_gives_no_tree` builds
the grants of an exact write rule on `/home/u/.config/git` that does not
exist, and asserts that the path does not go into the static list. Today
it does. The FUSE side (a rule of the policy gives each path below it) is
the documented behaviour of `rights_in_area`.

**The fix.** Keep the width of a rule up to the FUSE server. For example,
give `SandboxPaths` a list of exact paths, which the FUSE policy matches by
equality and which Landlock gets only for an existing regular file. Or
hold back each exact rule whose path is not an existing regular file, and
let the decider decide it. Then change the test to state the chosen form.

## SEC-4 — a rename moves a guard location with its directory (Medium)

**The attack.**

1. The exfiltration: the program asks to write `~/.ssh` (the directory
   entry itself). The class is normal: the guard list names the keys in
   `~/.ssh` and some files in it, but not the directory. The question
   shows no warning. The program also needs a place in the same FUSE area
   where it can make an entry, for example an exact answer for `~/x`, or a
   write width that FUSE serves.
2. The program renames `~/.ssh` to `~/x/keys`. The FUSE server checks the
   two entries and makes one `renameat2(2)` on the host. The keys are now
   at `~/x/keys/id_ed25519`, a normal path: a rule of `~/x/**` gives them,
   or a question with no warning.
3. The persistence: the program makes `~/x/t/authorized_keys` and renames
   `~/x/t` to `~/.ssh` after one normal question "write
   `/home/u/.ssh`". The same works for `~/.config/git` (`config`,
   `hooks`) and for `~/.cargo` (`config.toml`, `bin`).

A rename between a FUSE area and a graft fails with `EXDEV`, so both paths
must be in the FUSE server. `writable_holes` already stops the same trick
inside a write graft, where a hole could move with its directory.

**The code.** `crates/pent-rules/src/class.rs`: `Classifier::file` (the
class of the path only). `crates/pent-sandbox/src/linux_fuse.rs`:
`Tree::rename`.

**The test.** `a_write_of_a_directory_that_holds_a_guard_location_is_sensitive`
asserts that a write of `~/.ssh`, `~/.config/git` and `~/.cargo` is in a
sensitive class. Today each one is normal.

**The fix.** Give a write of a directory that holds a guard location the
strictest class of the locations below it (`subtree_holds_guard_for` with
the write kind already finds them). Then only an exact answer with a
warning moves or makes such a directory. If the fix goes into the FUSE
rename instead, change the test to state that form.

## SEC-5 — `-w` gives the program `.git/config` and `.git/hooks` (High)

**The attack.**

1. The user runs `pent run -w -- claude` in a git repository.
2. The program adds `fsmonitor = <command>` to `.git/config`, or writes
   `.git/hooks/pre-commit`.
3. The user runs `git status` or `git commit` on the host. `git` runs the
   command with all the rights of the user, outside the sandbox.

The threat model of `docs/security/README.md` names "code that runs
later" as a goal of the program. The guard list protects only the home
directory, and the flags allow even a sensitive path. Pent already makes
`<workspace>/.pent` read-only for the same reason. The `-w` flag is older
than phase 8, but no report names this gap.

**The code.** `crates/pent-sandbox/src/linux.rs`: `add_ruleset_rules`
(`ALL` on the workspace) and the read-only bind of `<workspace>/.pent`.
`crates/pent/src/commands/decide.rs`: `FlagLists::rules`.

**The test.** `the_git_directory_of_the_workspace_runs_no_code_of_the_program`
runs a shell with `-w` in a workspace with `.git/`. A write of a normal
file works (the control). Today the writes of `.git/config` and of
`.git/hooks/pre-commit` work too.

**The fix.** Bind `<workspace>/.git/config` and `<workspace>/.git/hooks`
read-only, as `.pent`, also for the git root that the workspace of the
rules finds. A write then needs an exact answer of the human. Name the
claim in `linux-sandbox.md` and in the README.

## SEC-6 — a planted `.git` moves the workspace of later runs (Low)

**The attack.** `workspace_of_run` takes the nearest parent of the working
directory where `.git` exists (`exists()` follows a link, and a file
counts). In one run the program, with a write answer in a parent directory
(for example `~/work`), makes `~/work/.git`. Each later run in a directory
below `~/work` with no `.git` of its own then has the workspace `~/work`,
and each `remember here` rule of one project holds in the others.

**Why no test.** It needs two runs and a human answer. The monitor shows
the workspace before a `remember here` answer (QU-18), so the human can
see it.

**The fix.** Take `.git` only when it is a directory with a `HEAD` file,
or a file of a worktree that names a real directory. Print the workspace
of the rules at the start of a run.

## SEC-7 — the `agent.sock` of another run (Low)

**The attack.** The socket of a run is
`$XDG_RUNTIME_DIR/pent-agent-CODE/agent.sock` (or a path in `/tmp`). The
directory is not in the pent class. The program of run A connects to the
socket of run B. The supervisor asks a normal question that names the
path. After an allow, the program reads the refusals of run B (paths,
programs) and denies or skips the questions of run B: run B relays them
with its own session, and AG-4 accepts them.

**Why no test.** It needs a human answer, and the effect stays inside run
B (a denial of service and the refusals of B).

**The fix.** Put each `pent-agent-*` directory into the pent class for a
Unix socket. The own socket of a run stays reachable: the supervisor takes
it from its list before the decider.

## SEC-8 — the program can signal the processes of the user without the PID namespace (Low)

**The attack.** In a container the kernel refuses the private `proc`, and
pent runs without the PID namespace (it says so). `kill(2)` checks the user
ID, not the user namespace, so the program can send `SIGKILL` to pentd, to
`pent monitor` or to the shell of the user. The stub does not help it:
`end_tree` sends a signal only to a PID of its own children list (see the
defenses below).

**Why no test.** The host of the audit gives the PID namespace. A test
needs the switch of the crate that turns the namespace off.

**The fix.** Name the signals in the warning of the run and in
`linux-sandbox.md` (the list "what the user loses"). A full fix traps
`kill(2)`, `tgkill(2)` and `pidfd_open(2)` in the supervisor and refuses a
PID outside the tree when the run has no PID namespace.

## SEC-9 — a group deny resolves questions of other kinds (Informational)

**The attack.** `width_group` finds the target of a group with
`Decision::Allow`. `D` sends a deny with the same width. A deny of a read
also refuses a write and an exec (RU-2), so pentd also resolves the open
write and exec questions in the width, which the group did not show.

**Why no test.** The effect is a refusal. With `remember` it is a deny
rule that the human chose.

**The fix.** Find the group of `D` with `Decision::Deny` in `Resolving`.

## SEC-10 — the program and the context of a question can differ (Informational)

**The attack.** Two processes of the program make the same access. The
first caller that reads `/proc` gives the context (`Decider::context_of`),
and the first ask that reaches pentd names the program (QU-10). The two can
be other processes, so a question can name `cargo` and show the chain of
another process.

**Why no test.** Each value is untrusted text, and the screen marks it so
(MO-3).

**The fix.** Send the context with the name of its own process, or let the
first caller that reads the context also send the ask first.

## The state of the findings

Each fix holds a test that passes with the fix and fails without it.
Claude took each fix out by hand, ran its test, and saw it fail.

- **SEC-1 (fixed).** `pent monitor` keeps a flag `unconfirmed`. The flag
  goes up when the selected question goes and another one takes its
  place, when the first question comes and nothing was selected, and when
  pentd sends the selected question again with other content. Then the
  next answer key (`a`, `d`, `A`, `D`) sends nothing and shows "the
  selection changed"; a move key, Enter or the same answer key again
  confirms. The model also keeps the group of the selection at the last
  key of the human. `A` and `D` send nothing when the members or the
  target of the group changed since that key, and show "the group
  changed"; the same key again answers. `a` and `d` do not depend on the
  group. A human who moved to a question answers it at once. MO-9 in
  `docs/security/pentd.md`.
- **SEC-2 (fixed).** `AccessDecider::normal_write` gives the class of a
  write of a path; the default says no. The FUSE server lets a sibling
  take the answer of its target only when the sibling's own path is in
  the normal class, for a new stand-in and for a kept one. `evil.pth` and
  `evil.x.pth` thus ask as themselves. The fix found a second way to the
  same place: a subtree inside the directory of a rule of file names
  (`write ~/.local/lib/python3.13/site-packages/**`) did not hold the
  `*.pth` location for a static grant or a graft, so it gave `evil.pth`
  with no question. `subtree_holds_guard_for` and `guard_spots_in` now
  count such a subtree (CL-12 in `rules.md`): the chain checks each file
  of it. KC-5 in `fuse.md`, RN-35 in `run.md`.
- **SEC-3 (fixed), both halves.** An exact rule on a path that is missing
  at the start stays out of `SandboxPaths` (`HeldBack::Missing`), so the
  chain answers it for that path alone. A rule on a path that is a file at
  the start gives only its own path in a FUSE area
  (`AccessPolicy::leaves`), as Landlock gives only the inode: a directory
  that the program puts in its place gets no right below it. A rule on a
  directory and a subtree on a missing path keep their trees. The test of
  the audit holds unchanged; a second test holds the half of the FUSE
  policy. AR-9 in `fuse.md`, RN-34 in `run.md`.
- **SEC-4 (fixed), in the form of the test.** A write of a path that
  holds a location of the guard list gets the strictest class of those
  locations (`Classifier::classify`): a write of `~/.ssh`,
  `~/.config/git` or `~/.cargo` is sensitive, and a write of a directory
  that holds a directory of pent is in the pent class. The FUSE server
  checks a rename as a write of both entries, so a move of `~/.ssh` out or
  of a tree in as `~/.ssh` asks with a warning, and only the exact target
  answers. A static grant and a graft keep the class of the base alone
  (`classify_alone`): their holes and `subtree_holds_guard_for` already
  check the locations below, and a mount cannot move. A rule of file
  names (`*.pth` below `~/.local/lib`, the keys at any depth of `~/.ssh`)
  does not see a directory that moves with its names: the FUSE server
  gives `EXDEV` to a rename of a directory from or to a place inside such
  a directory (`AccessDecider::moves_guard`), so a tool copies each file,
  and each file asks as itself. CL-11 in `rules.md`, KC-11 and KC-12 in
  `fuse.md`, RN-36 in `run.md`.
- **SEC-5 (fixed).** `linux_git.rs` finds the nearest repository of the
  working directory and of the workspace. The git directory, and the
  common directory of a worktree, is bound onto itself, so it cannot be
  moved or removed (`EBUSY`). `config`, `hooks` and `config.worktree`, and
  the `.git` file and the `commondir` file of a worktree, are read-only
  binds, also when the common directory is outside the workspace (a bind
  there is harmless when the run cannot write it). A repository with a
  `HEAD` gets an empty `hooks` and `config` when they are missing. `git
  add` and `git commit` work in the sandbox; `git config` fails. The
  limits (LS-9 in `linux-sandbox.md`): a `.git` that is a link, a new
  `commondir` in a main repository, the config of a submodule, and a
  repository that the program makes during the run. The test of the audit
  also checks that `.git` cannot move.
- **SEC-6 (accepted).** The workspace of a later run needs a planted
  `.git` and a human answer for a write in a parent directory, and the
  monitor shows the workspace of each question before a `remember here`
  answer (QU-18). A rule of the wrong workspace gives only what a human
  allowed for a sibling project of the same key.
- **SEC-7 (fixed).** A Unix socket in a directory `pent-agent-*` next to
  the runtime directory of pent or in `/tmp` is in the pent class
  (`AGENT_DIR_PREFIX`), so it gets the refusal of the base with no
  question. The socket of the run is on the list of the sandbox, which
  the supervisor checks first. CL-13 in `rules.md`, AG-11 in `agent.md`.
- **SEC-8 (fixed: the warning).** The warning of a run without the PID
  namespace has a fifth line: "the command can send a signal to each
  process of this user: pentd, the monitor, the shell". `pent check`
  prints the same lines. The trap of `kill(2)`, `tgkill(2)` and
  `pidfd_open(2)` in the supervisor is not done; `linux-sandbox.md` names
  it.
- **SEC-9 (fixed).** Before `D` sends one deny with the target of a
  group, the monitor checks with `Resolving` and `Decision::Deny` whether
  the target resolves an open question outside the group. Then each
  member gets an exact deny. MO-10 in `pentd.md`.
- **SEC-10 (accepted).** The program and the context of a question are
  both untrusted text, the screen marks them so (MO-3), and neither one
  changes the class, the menu or the target of the question. A fix needs
  a context for each process of a waiting request, for a small gain.

## The attacks that hold

| Attack | The defense | Test |
|---|---|---|
| An answer is wider than its question, or a menu of the session offers a wide target for a sensitive access. | pentd computes the class and the menu itself and checks each answer (QU-3, QU-5, QU-16). | `queue::tests::an_answer_is_checked`, `a_sensitive_question_takes_only_its_exact_target_whatever_its_menu`, `pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session` |
| A group pulls a sensitive question, a question of another key, or a target outside its part. | A group holds only normal questions of one key and one session, and its target stays below its part (MO-7, MO-8). | `group::tests::a_group_never_holds_a_sensitive_question_or_two_kinds_or_two_keys`, `the_target_of_a_tool_place_stays_below_its_root` |
| A rule or an answer of one key applies to another key. | `Resolving` needs the same key; a key has a fixed set of characters and one file. | `queue::tests::the_scope_decides_which_sessions_share_the_answer`, `rule::tests::a_rule_path_is_absolute_and_normal` |
| The program chooses the workspace of `remember here`. | pent run finds the workspace at the start, outside the sandbox, and sends it in its hold; pentd writes the workspace of the run of the question (QU-18). See SEC-6 for a later run. | `pentd::queue::remember_here_writes_the_workspace_of_the_run`, `queue::tests::remember_here_resolves_only_the_same_run` |
| The agent makes a deny or a skip hit a question of another run, or reuses an old code. | pentd accepts a deny or a skip only for an open question of the session of the relay (AG-4); a code is random in 887,503,681 values. | `hub::tests::the_agent_of_a_session_denies_only_its_own_questions`, `the_deny_of_the_agent_names_the_exact_target`, `pentd::the_agent_can_deny_and_skip_but_never_allow` |
| The agent allows, or reaches `pentd.sock`. | `agent.sock` has no allow verb; the runtime directory is masked and never on the list of the supervisor (AG-1, AG-2, PD-10). | `pentd::the_agent_can_deny_and_skip_but_never_allow`, `the_program_cannot_see_the_socket_of_pentd`, `linux_unixconn::tests::the_policy_never_takes_a_socket_in_the_files_of_pent` |
| The program reaches the advisor, or its note decides or widens an answer. | The port of the advisor is in the pent class; a note is text on one question and ticket; no code of the groups or of the queue reads a note. | `decide::tests::no_rule_opens_the_port_of_the_advisor`, `queue::tests::only_the_newest_consult_keeps_its_advice`, `view::tests::the_note_of_the_model_shows_as_untrusted_text` |
| A graft of an answer exposes a sensitive path or a file of pent. | `graft_plan` needs a normal base, no deny inside, no file of pent; each sensitive spot is a hole; a write graft keeps each hole directly in the width, so a rename of a hole fails with `EBUSY`; the helper refuses a link in the path. | `decide::tests::a_graft_needs_a_clean_subtree`, `linux_graft::tests::a_graft_keeps_its_holes_with_fuse`, `a_write_graft_keeps_each_hole_directly_in_the_width`, `the_holes_of_a_write_graft_go_up_to_their_first_component`, `the_child_plans_skip_links_and_stop_at_the_limit` |
| A hard link gives a credential a normal name. | The FUSE server has no `link` operation (`ENOSYS`), and a link between two mounts fails with `EXDEV`. | No test. |
| The stub or the end of the orphans signals a process of the host. | `end_tree` sends `SIGKILL` only to a PID of its own children list, above 0, before it reaps; only the stub reaps its children (`SIGCHLD` keeps the default action). See SEC-8 for the program itself. | `linux::tests::the_end_of_the_orphans_reaches_each_level_of_the_tree`, `the_end_of_the_orphans_ends_on_an_empty_or_a_broken_list`, `no_orphan_outlives_the_command_without_a_pid_namespace` |
| The program blocks the FUSE server or pentd, so that a deadline becomes an allow. | The pool of workers grows to 1024; an operation on a handle runs in a reader thread; `/proc` is read only for an open or a change; each deadline, each failure of pentd and a stopped runtime give a deny. | `client::tests::each_deadline_gives_a_refusal_at_its_time_and_not_before`, `a_failure_of_pentd_refuses_at_once`, `decide::tests::a_question_of_the_supervisor_ends_with_a_deny_when_the_runtime_stops`, `without_pentd_an_open_access_is_a_refusal_of_the_base` |
| The program changes the path of a Unix socket after the check, or uses a link. | The supervisor takes the family from the socket, pins the socket before the decision, and only the canonical form can allow. | `linux_unixconn::tests::a_pinned_socket_keeps_its_target_after_a_swap_of_the_path`, `a_pin_refuses_a_link_in_the_path_and_a_file_that_is_no_socket`, `the_policy_compares_canonical_paths`, `containment_supervisor::a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not` |
| A run with another home makes a class looser. | pentd and pent run classify with both homes; the strictest class wins (QU-16). | `hub::tests::a_session_classifies_with_its_own_home_too`, `run::tests::the_classes_of_a_run_guard_both_homes` |
| Untrusted text reaches the terminal as a control sequence. | Each text of the program goes through `safe`, and the screen marks the facts, the reason and the note as untrusted (CC-7, MO-3, AG-5). | `view::tests::the_details_show_the_facts_of_the_question_as_untrusted_text`, `answer::tests::a_question_shows_its_menu_and_escapes_the_program`, `view::tests::a_skip_of_the_agent_shows_its_reason_as_untrusted_text` |
| The notification hook carries text of the program. | The hook gets only the number of open questions (NH-2). | `one_burst_gives_one_run_with_the_number_of_open_questions` |

## The files of this step

- `docs/audit/security-10.1.md`: this report.
- `crates/pent/src/monitor/model.rs`: the test of SEC-1.
- `crates/pent-sandbox/src/linux_fuse.rs`: the test of SEC-2 and its
  decider `OneFile`.
- `crates/pent/src/commands/decide.rs`: the test of SEC-3.
- `crates/pent-rules/src/class.rs`: the test of SEC-4.
- `crates/pent/tests/containment_doc_claims.rs`: the test of SEC-5.

The fix of each finding adds its claim, with the test, to its report
(`fuse.md`, `rules.md`, `run.md`, `pentd.md`, `agent.md`,
`linux-sandbox.md`, `containment.md`), and `docs/security/README.md` gives
the state of the audit.

## SEC-11 — the rest of SEC-5 (High, open)

**State: open.** The fix of SEC-5 makes `config`, `hooks` and
`config.worktree` of the repository of the workspace read-only, and it
pins the git directory, so the program cannot move it. Four ways stay, and
each one makes git on the host run code of the program:

- The program makes the file `.git/commondir`. git reads it in each
  repository, so the config of the directory that it names counts.
- A `.git` that is a symbolic link can be replaced.
- The config and the hooks of a submodule (`.git/modules/NAME`) stay
  writable.
- A repository that the program makes during the run has no guard.

The review of the fixes (`origin/next..HEAD` after `89b7d0f`) found four
more ways:

- The files that the config names are normal files of the workspace:
  `core.hooksPath = .husky/_` (husky does this) or `[include] path = ...`.
  The program changes the hooks or the included config, not `.git/config`.
- A repository below the workspace (`-w ~/src` with many clones, a vendored
  clone) gets no guard: pent looks only up from the working directory and
  from the workspace.
- When `.git/hooks` or `.git/config` is a symbolic link, the read-only bind
  lands on the target of the link. The program removes the link in the
  pinned git directory and makes a new `hooks` directory.
- The guard writes an empty `hooks` directory and an empty `config` file in
  a repository of the host when they are missing, also without `-w` and
  also in a repository that the run does not use (a `~/.git` of
  dotfiles).

A full fix is hard, because git must still write its objects, its refs
and its index inside `.git`. A fix needs a decision of the user: for
example a guard of each file of `.git` that git reads as a setting (a
list), a run of git on the host with `GIT_CONFIG_NOSYSTEM` and
`core.hooksPath` checks, or a warning after each run that names the
settings files of each repository that the run changed.
