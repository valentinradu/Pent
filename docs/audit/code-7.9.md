# The code audit of 2026-11-30

This file is an audit of the code of the branch `next` on 2026-11-30. It
gives the state of each finding now.

The audit looked for duplicates (two code paths for one task), dead code,
parts of the old flow that the new design must reuse or replace, and
documents that do not match the code. Four read-only searches made the
first list. Claude checked each finding in the code before the fix; two
findings were partly wrong (D5, D21). The old flow of 0.2.x is removed
since 2026-12-06.

## Duplicates

| ID | Finding | State now |
|---|---|---|
| D1 | `request_of` (`decide/events.rs`) used the loopback check of std: `::ffff:127.0.0.1` and `x.localhost` got the wrong kind of request. | **Fixed:** `pent_rules::is_loopback` and `is_localhost_name`. RN-30, `decide::tests::events::a_loopback_connection_is_a_port_request`. |
| D2 | The grant of the directory of the command (`is_too_broad`, `pent-sandbox`) had its own list of 11 home paths and missed most of the guard list. | **Fixed:** `Classifier::subtree_holds_guard_for` (an exec grant) and `holds_pent_dir`, on the resolved directory, with the directories of pent of the XDG variables. `tests::grants::a_grant_never_covers_a_location_of_the_guard_list`, `tests::grants::a_grant_resolves_a_relative_or_linked_directory`. |
| D3 | Two `PrivateDestinations` enums (settings, proxy). | **Fixed:** `pent-proxy` re-exports the type of the settings. |
| D4 | The map of an operation to a guard access, twice in the old flow. | **Removed** with the old flow. |
| D5 | Two lists of the directories of pent (`class::PENT_HOME_DIRS`, `guard.rs`). A menu could not offer `~/.local/share/**` (`a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential`). | **Fixed:** `guard.rs` reads `PENT_HOME_DIRS`. |
| D6 | The codec of a line twice (`protocol.rs`, `agent.rs`), and three line readers; the client of `agent.sock` had no limit. | **Fixed:** one codec (`encode_frame`, `decode_frame`) and one bounded reader (`daemon::read_line`). AG-7. |
| D7 | Two types for a domain wildcard and three matchers. | **Fixed:** `DomainWidth` and `DomainWidth::covers` of the rules, also for the proxy. |
| D8 | Three domain validators: the proxy took `_dmarc.example.com`, the rules refused it, and the access got a refusal with no question. | **Fixed:** one validator, `DomainName`; a label may hold `_`. RU-5, `rule::tests::domain::a_domain_name_is_normalized_and_checked`. A label that starts or ends with `-` gets a refusal with no question: it is no valid host name. |
| D9 | The home directory of the child, computed in five ways. | **Fixed:** `pent_settings::child_home`. |
| D10 | "Expand `~`, then join with a base", five times. | **Fixed:** `pent_settings::expand_and_join`. |
| D11 | The path as written and its resolved form, built in several places. | **Fixed:** `pent_rules::PathForms`. |
| D12 | The parse of `host:port` and of IPv6 brackets, four times. | **Fixed:** `pent_rules::parse_authority`. |
| D13 | The HTTP parse of the advisor (replies) and of the proxy (requests). | **Kept:** other direction, other trust. |
| D14 | The note and the model name refused control characters, not the format characters that `safe` escapes. | **Fixed:** `pent_rules::is_unsafe_char` (AD-11). The trace log of the finding is removed with the old flow. |
| D15 | The trace parsed the text of a refusal of the proxy back. | **Removed** with `--trace`. |
| D16 | The policy of the localhost ports, twice. | **Fixed:** `pent_rules::LocalhostPorts`. |
| D17 | The check of the user of a peer, twice, and a raw `libc::getuid`. | **Fixed:** `daemon::is_same_user` and `current_uid`. AG-8. |
| D18 | Two equal `errno` helpers in the sandbox. | **Fixed.** `errno_now` (default `EPERM`) stays on purpose. |
| D19 | The `open_how` struct twice (graft, overlayfs). | **Removed** with the overlay. |
| D20 | Three lexical normalizers of a path. | **Fixed:** `pent_rules::lexical_normal`. `RulePath::new` keeps its own check: a rule refuses `..`, and a socket address may hold it. |
| D21 | `FsOp` to `FileKind` by hand in two places. They are not inverses: the open of FUSE maps a list to a read on purpose. | **Fixed:** `impl From<FsOp> for FileKind`; the map of FUSE has a comment. |
| D22 | Lower value: two `read_optional`; two connects to pentd; two `getrandom` wrappers; `GuardClass` beside `Sensitive`; one type for the reason of the agent and the note of the advisor. | `read_store_file` (strict) and `read_config_file` (lenient): **kept**, with names that give their policy. `AdvisorNote` with `MAX_NOTE_LEN`: **fixed**. `GuardClass`: **fixed** (each guard rule carries its `Class`). The connects and `getrandom`: **kept**. |

## Dead code

| ID | Finding | State now |
|---|---|---|
| X1 | `home_of` in `tests/containment_guard.rs`: no caller. | **Removed.** |
| X2 | `RuleSet::whole_allows`: only its tests. | **Removed** from the API. |
| X3 | `Target::from_str`, `RuleError::InvalidTarget` and the fuzz target `target_text`: no reader. | **Removed.** FUZZ-4 stays as a record. |
| X4 | `PentConfig::save`: only a test. | **Removed.** |
| X5 | `SettingsError::Trust`: nothing makes it. | **Removed.** |
| X6 | The denied log and `pent trust --review`. | **Removed** with the old flow. |
| X7 | `Hold::Daemon`, `Hold::Unit`, `Role::Holder`: nothing sends them. | **Removed.** `pent daemon` and the systemd unit keep pentd alive with `holds_itself`. |
| X8 | `Source::Model`: no producer. | **Kept:** old rule files can hold it, and `NotHuman` refuses an answer with it. |
| X9 | Each `allow(dead_code)` of the workspace. | **Kept**, each with its reason. |
| X10 | The protocol, the flags of the CLI and the fields of the settings. | **Clean:** each has a sender and a reader. |

## The old flow

The new design reuses these parts of the old flow: the width menu
(`Classifier::widths`), the resolution of many questions by one answer
(`queue.rs`), `RuleStore`, the chain of deciders, `psl.rs`, `safe`
(`text.rs`), `write_atomic_private` (`private_file.rs`),
`GENERIC_COMMANDS` (`rule.rs`), `known_socket` (`place.rs`) and the
grouping rules (`monitor/group.rs`). The profiles, the trust store and the
review after a run are removed. The context of a question (`context.rs`)
fills the gap that the audit found: an access knew only the `comm` of its
program. Pent still finds no injected text without a model (see
`docs/testing/advisor-models.md` at the tag `v0.3.0`; the next release
removes the advisor and that file).

## The documents

The audit fixed each document that did not match the code: a claim of
`containment.md` with an old test (now
`an_empty_allowlist_keeps_the_family_and_refuses_each_path`), the state of
FUZZ-2 and FUZZ-3, the text of the index and of `pentd.md`, the old
command of `advisor-models.md`, two removed test names, and six properties
that two reports held.

## The reviews of the audit

Three reviews (2026-11-30, 2026-12-01, 2026-12-01) gave 27 findings. Each
one has a fix:

- The grant check (D2) took a directory as text, did not check the
  directories of pent without a home, and had a second list of those
  directories. It now resolves each directory, and one function of
  `pent-settings` gives the list.
- `request_of` took a name below `localhost` in the SNI of a public address
  as a localhost port, and it hid a good name of the DNS cache (RN-30).
- The shared line reader took a cut line, and `agent.sock` wrote a reply
  with no limit (AG-7).
- The reader of an advisor reply took an interim `1xx` reply as the final
  one, and it parsed each interim reply again at each read (AD-4). The fuzz
  target `advisor_reply` builds only final statuses now.
- A traversal rule in a FUSE area listed `~/.ssh` or
  `~/.local/share/keyrings` with no question. A rule that only lists gives
  no right in an area now (KC-7).
- A stand-in of a sibling held after a create or a rename. It now holds
  only for the file that the program made under its name (KC-5).
- The classes of `pent run`, of pentd and of the FUSE area used other homes.
  All use both homes now, pentd builds the classes one time at the hold, and
  `pent run` sends `home` only for another home (QU-16).
- The answers of a run took quadratic time (RN-10).
- The supervisor resolved a relative Unix socket path against the
  directory of pent, not of the task (RN-20).
- A snapshot of the host ports refused a port that an answer allowed
  (RN-21).
- The error of a model name with a format character named the wrong class.
- The test of a pentd that keeps itself alive is
  `a_foreground_pentd_has_a_private_socket_and_stops_on_a_signal`.
- 94 `let _ =` had no reason. Each one has a comment now.
