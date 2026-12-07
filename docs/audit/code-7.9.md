# The audit of the code (step 7.9)

Date: 2026-11-30, the branch `next`, after step 7.8b. The audit looked for
four things: duplicates (two code paths for one task), dead code, the parts
of the old flow that phase 8 must reuse or replace, and documents that do
not match the code. Each finding below has its result: **fixed** in step
7.9, **kept** with a reason, or a **later step** that names it.

Four read-only searches made the first list. Claude checked each finding
in the code before the fix; two findings were partly wrong (D5, D21), and
the text says so.

## Duplicates

| ID | Finding | Result |
|---|---|---|
| D1 | `request_of` (`commands/decide.rs`) used the loopback check of std, not `pent_profile::is_loopback` and `is_localhost_name`: `::ffff:127.0.0.1` and `x.localhost` got the wrong kind of request. | **Fixed.** RN-30, `decide::tests::a_loopback_connection_is_a_port_request`. |
| D2 | The automatic grant of the directory of the command (`pent-sandbox`, `is_too_broad`) had a list of 11 sensitive home paths of its own, which missed most of the guard list (`.pgpass`, `.vault-token`, `~/.config/gh`, `~/.kube`, the shell start files). | **Fixed.** The check is `Classifier::subtree_holds_guard_for` (an exec grant) and `holds_pent_dir`, with the directories of pent of the XDG variables, on the resolved directory (the review of step 7.9 found that a relative or linked directory passed the check as text; `tests::a_grant_resolves_a_relative_or_linked_directory`). `tests::a_grant_never_covers_a_location_of_the_guard_list`; the note in linux-sandbox.md. The copy in `summary.rs` goes with step 9.1. |
| D3 | Two `PrivateDestinations` enums, one in `pent-settings` and one in `pent-proxy`, mapped by hand. | **Fixed.** `pent-proxy` re-exports the type of the settings. |
| D4 | The map of an operation to an access of the guard list, twice (`linux_watch.rs`, `summary.rs`), and weaker than `guard_checks` of the classes. | **Step 9.1:** both copies are of the old flow. |
| D5 | Two lists of the directories of pent (`class::PENT_HOME_DIRS` with `~/.local/share/pent`, `guard.rs` without it). The search said that a menu could offer `~/.local/share/**`; the test `a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential` shows that it cannot. | **Fixed:** `guard.rs` reads `PENT_HOME_DIRS`, so the lists cannot differ. |
| D6 | The codec of a line, twice (`protocol.rs`, `agent.rs`), and three line readers, of which the client of `agent.sock` had no limit. | **Fixed.** One codec (`encode_frame`, `decode_frame`) with the version of each socket; one bounded reader (`daemon::read_line`) for both ends of both sockets. AG-7. |
| D7 | Two types for a domain wildcard (`DomainWidth` of the rules, `PatternKind` of the proxy) and three matchers. | **Fixed in step 9.4:** one wildcard type and one matcher, `DomainWidth` and `DomainWidth::covers` of the rules, for the proxy too. |
| D8 | Three domain validators with other rules: the proxy took `_dmarc.example.com`, the rules refused it, and the access got a refusal with no question. | **Fixed:** a label of `DomainName` may hold `_`. RU-5, `rule::tests::a_domain_name_is_normalized_and_checked`. One validator for all: `DomainName` since step 9.4. A label that starts or ends with `-` is still refused with no question: it is no valid host name, and the refusal is safe. |
| D9 | The home directory of the child, computed in five ways. | **Fixed in step 9.4:** one function, `pent_settings::child_home`, for the FUSE area, the classes and the agent sockets. |
| D10 | "Expand `~`, then join a relative path with a base", five times. | **Fixed in step 9.4:** one helper, `pent_settings::expand_and_join`. |
| D11 | The path as written and its resolved form, built in several places. | **Fixed in step 9.4:** one type, `pent_profile::PathForms`. |
| D12 | The parse of `host:port` and of IPv6 brackets, four times in the proxy and the settings. | **Fixed in step 9.4:** one parser, `pent_profile::parse_authority`. |
| D13 | The HTTP parse of the advisor (replies) and of the proxy (requests). | **Kept:** other direction, other trust; only a byte search is shared. |
| D14 | The trace log printed a program name and a path raw; the parser of a note and the check of a model name refused control characters, not the format characters that `safe` escapes. | **Fixed.** `format_trace_line` escapes each text (RN-29); `pent_profile::is_unsafe_char` is public, and the note and the model name use it (AD-11). |
| D15 | The trace parses the text of a refusal of the proxy back. | **Step 9.1:** `--trace` goes with the old flow. |
| D16 | The policy of the ports on localhost, twice (`LocalhostPorts` of the sandbox, the list of the proxy). | **Fixed in step 9.4:** one type, `pent_profile::LocalhostPorts`. |
| D17 | The check of the user of a peer, twice (`pentd.sock`, `agent.sock`), and a raw `libc::getuid`. | **Fixed:** `daemon::is_same_user` and `current_uid`. AG-8 has a test now. |
| D18 | Two equal `errno` helpers in the sandbox. | **Fixed:** the graft helper uses the one of `linux_unixconn`. `errno_now` (default `EPERM`) is kept on purpose. |
| D19 | The `open_how` struct twice (graft, overlayfs). | **Step 9.1:** the overlayfs copy goes. |
| D20 | Three lexical normalizers of a path. | **Fixed in step 9.4:** one normalizer, `pent_profile::lexical_normal`; `RulePath::new` keeps its own check, because a rule refuses `..` and a socket address may hold it. |
| D21 | `FsOp` to `FileKind` by hand in two places. The search took them for inverses; they are not: the open of FUSE maps a list to a read on purpose. | **Fixed:** `impl From<FsOp> for FileKind`; the map of FUSE has a comment. |
| D22 | Lower value: two `read_optional` with other policies; two connects to pentd; two wrappers of `getrandom`; `GuardClass` beside `Sensitive`; `AgentReason` for the reason of the agent and the note of the advisor. | `read_optional`: **kept in step 9.4**, with names that say their policies (`read_store_file`, strict, and `read_config_file`, lenient). `AdvisorNote`: **fixed in step 9.4**, with its own limit (`MAX_NOTE_LEN`). `GuardClass`: **fixed in step 9.2:** each guard rule carries its `Class`, and `GuardClass` is gone. The connects and `getrandom` (two crates): **kept.** |

## Dead code

| ID | Finding | Result |
|---|---|---|
| X1 | `home_of` in `tests/containment_guard.rs`: no caller. | **Removed.** |
| X2 | `RuleSet::whole_allows`: only its tests; the code uses `is_whole`. | **Removed** from the API; the tests keep a helper. |
| X3 | `Target::from_str`, `RuleError::InvalidTarget`, its test and the fuzz target `target_text`: no reader since step 7.5. | **Removed.** FUZZ-4 stays as a record. |
| X4 | `PentConfig::save`: only a test. | **Removed.** |
| X5 | `SettingsError::Trust`: nothing makes it. | **Removed.** |
| X6 | `ProfileStore::denied_log`, `read_denied`, `clear_denied` and `pent trust --review`: nothing writes the log since step 3.1, so `--review` always sees an empty log. | **Step 9.1:** the old flow goes. |
| X7 | `Hold::Daemon`, `Hold::Unit` and `Role::Holder`: nothing sends them; `pent daemon` and the systemd unit hold pentd with `holds_itself`. | **Removed.** |
| X8 | `Source::Model`: no producer since step 7.5. | **Kept:** rule files of steps 7.2 to 7.4 can hold it, and `NotHuman` refuses an answer with it. |
| X9 | Each `allow(dead_code)` of the workspace. | **Kept**, each with its reason (test-only fields, a handle that the drop needs, an x86_64 constant, the fuzz include). |
| X10 | The protocol, the flags of the CLI and the fields of the settings. | **Clean:** each has a sender and a reader. |

## The old flow and phase 8

Phase 8 must reuse or replace these parts, not copy them. The steps of the
plan name them.

- **Reuse as is:** the width menu (`Classifier::widths`), the resolution of
  many questions by one answer (`queue.rs`), `RuleStore`, the chain of
  deciders, `psl.rs`, `safe`, the command line of a session
  (`Hold::Run.command`), and the recent events of `denials.rs`.
- **Take out of the old flow before step 9.1 deletes it:** the grouping
  rules of `summary.rs` (a directory tree, `~/.cache/NAME`, a directory of
  a version, a base domain), `known_socket`, and `repo_root` (the git root);
  `safe` (in `render.rs`), `write_atomic_private` (in `trust.rs`), and
  `GENERIC_COMMANDS` (in `name.rs`, onto `RuleKey`). `guard.rs` and
  `event.rs` are not old-flow files: the classes and the run use them.
- **Replace:** `ProfileName`, `ProfileStore`, `ProfileDoc` and the trust
  store do not fit the profiles of step 8.3; a profile is a `RuleSet` with
  a name. The review of `pent watch` (a prompt after the run) does not fit
  live questions.
- **Missing, for step 8.1:** an access knows only the `comm` of its program.
  Nothing collects the parent programs, the program file, the working
  directory or the command line of the process, and a network access has
  no process at all. Nothing finds injected text without a model.

## The documents

| Finding | Result |
|---|---|
| A claim of containment.md (the empty allowlist) named an old test, and said that an empty allowlist refuses the `AF_UNIX` family. | **Fixed:** the claim of today and `an_empty_allowlist_keeps_the_family_and_refuses_each_path`. |
| FUZZ-2 was fixed by `918b6db`, but three documents called it open and named a removed test. | **Fixed;** the EDNS half of its fix is still open, and the documents say so. |
| FUZZ-3 (a wrong line in the documentation of the filter) was open, and the index said "no finding is open". | **Fixed:** the line of `filter.rs`, and the index. |
| The index and pentd.md said "no question yet"; the index described the old race of a Unix socket. | **Fixed.** |
| advisor-models.md showed the measurement of step 7.4 as the command of today, and the old limit of 60 s. | **Fixed.** |
| differential.md named a removed test in the present tense; mutation.md named `may_graft` with no note. | **Fixed.** |
| Six properties in two reports. | QU-17 now points to PR-14; AG-2, CC-5, RU-8 and KC-3 point to the other claim; LS-7 and LS-8 are records of findings and stay. |
| The phase and step numbers, and the fuzz targets. | **Clean.** |

## The review of step 7.9

The review of step 7.9 (2026-11-30) gave 9 findings, each with a fix:

- The grant check took a directory as text: `.` (for `pent run ./x` in
  the home directory) or a link into `~/.ssh` got a grant. The check now
  resolves each directory, uses the directories of pent of the XDG
  variables, and builds the classifier one time for each spawn (D2).
- `request_of` took a name below `localhost` from the SNI of a connection
  to a public address as a port on localhost: the proxy now names such a
  connection by its address (RN-30).
- The shared line reader took a line that the end of the stream cut: it
  refuses it now (AG-7).
- The error of a model name with a format character named only
  "printable characters": it names the class of the character now.
- The reader of a reply took an interim `1xx` reply as the final one: it
  skips it now, in a loop (AD-4).
- The tests that keep pentd alive held a session: they hold a plain
  connection now, and the design text says how `pent daemon` and the unit
  keep pentd alive. The search said that no test covers a pentd that keeps
  itself alive; `a_foreground_pentd_has_a_private_socket_and_stops_on_a_signal`
  does.
- This report said that D2 was fixed with no true test; the test above is
  that test.

## The second review of step 7.9

The second review (2026-12-01) gave 9 findings, each with a fix:

- A traversal rule on the root of a FUSE area (a rule on a file in the
  home gives one to the home) listed `~/.ssh` with no question. The rule
  now lists nothing in the area (KC-7).
- A create that found a file of the host, or failed, kept the stand-in of
  a sibling; a rename kept the stand-in of the destination, of an
  exchange and of the children of a moved directory. A stand-in now holds
  only for the file that the program made under its name (KC-5).
- `agent.sock` wrote a reply with no limit, so a peer that did not read
  kept its place. The write has the idle limit now (AG-7).
- With no home directory, the grant check did not check the directories
  of pent (D2).
- The classes of `pent run` and of pentd used the real home, and the FUSE
  area the home of the environment. Both now use both homes (QU-16): the
  hold of a run carries its home.
- The end of the read of an advisor reply parsed each interim reply
  again at each read; it keeps its place now (AD-4).
- The answers of a run checked a question again in a list, and they found
  the cause of a decision in quadratic time; a set and one pass now
  (RN-10).
- Six `let _ =` in the FUSE server had no reason, and one in `lib.rs`;
  each has a comment now. A comment has no test.

## The review of step 7.9b

The review of step 7.9b (2026-12-01) gave 9 findings, each with a fix:

- The fix of KC-7 dropped the traversal only on the area root and above.
  The traversal of each parent inside the area (`~/.local/share` for a
  rule on `~/.local/share/foo/file`) still listed `~/.local/share/keyrings`.
  In an area no rule that only lists gives a right now (KC-7).
- The fuzz target `advisor_reply` built 1xx replies, which the reader
  skips: it builds only final statuses now.
- `pent run` sent `home` in each hold, and a pentd of before the field
  refuses it. It sends `home` only for another home now (QU-16).
- The supervisor resolved a relative Unix socket path against the
  directory of pent: it joins it to the directory of the task now (RN-20).
- A localhost name in the SNI hid a good name of the DNS cache (RN-30).
- A snapshot of the host ports of up to 1 s refused a port that an answer
  allowed: a known allow does not wait for it now, and a miss is read
  again after 100 ms (RN-21).
- pentd built the classes of a session again for each question: one time
  at the hold now (QU-16).
- The list of the directories of pent was in two places: one function in
  `pent-settings` now (D2).
- 87 `let _ =` in the code and the tests had no reason: each has one now.
  A comment has no test.
