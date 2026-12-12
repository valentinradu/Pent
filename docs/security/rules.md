# The rules, the classes and the rule files

This report lists the security properties of the rule model, of the
classes and the width menu, of the guard list, and of the rule files and
the profiles, with the test of each property. [run.md](run.md) has the
properties of the rules in `pent run`.

## Scope

- `crates/pent-rules/src/rule.rs` and its modules in `rule/`: the rule,
  the key, the widths and the decision of a set of rules.
- `crates/pent-rules/src/rule_file.rs` and its modules in `rule_file/`:
  the TOML form of a set of rules.
- `crates/pent-rules/src/class.rs` and its modules in `class/`: the class
  of an access and the width menu of a question.
- `crates/pent-rules/src/guard.rs` and `guard_list.rs`: the guard list,
  the source of the sensitive class.
- `crates/pent-rules/src/psl.rs`: the subset of the public suffix list.
- `crates/pent-settings/src/store.rs` (`RuleStore`): the files in
  `~/.local/state/pent/rules/`, and the profiles in
  `~/.local/state/pent/profiles/` with the file of the links
  (`ProfileLinks`).
- `crates/pent/src/commands/rules.rs`: `pent rules profile`, and the rules
  of a run with the rules of its profiles (`run_rules`).

## Threat model

A rule decides what a program can do in each later run, with no question.
Thus:

- A rule must cover only the accesses that its answer named. A wider rule
  gives access that nobody gave.
- The program must not write a rule. The rule files are in the pent class
  (CL-1, RF-15), so the sandbox cannot see them. pentd is the only writer
  of the rules of a key (QU-6 in [pentd.md](pentd.md)).
- An answer must not be wider than the question. The width menu is the
  only source of the targets of an answer: the human picks a number, and
  nobody writes a path.
- A user edits a rule file by hand. A bad edit must give an error that
  names the problem, never a rule that differs from the text.
- Another process of the user can put a link, a FIFO or a very large file
  at the path. Pent must not follow the link, block, or read without a
  limit.

## How to run the tests

```bash
cargo test -p pent-rules rule
cargo test -p pent-rules class
cargo test -p pent-rules psl
cargo test -p pent-rules --lib guard_list::
cargo test -p pent-settings store::tests::rules

# In the dev shell (nix develop), and only for a fuzz run that you want:
devkit fuzz rule_file 150
```

## The rule model

| ID | Property | Test |
|---|---|---|
| RU-1 | In a set, a deny always wins over an allow: also over an exact allow, and over an allow inside the width of the deny. Thus the width and the order of the rules do not change a decision. The defaults and the layers are in [policy.md](policy.md). | `rule::tests::decide::a_deny_always_wins`, `deny_wins_a_tie`, `rule::tests::whole::a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows` |
| RU-2 | A rule covers only its kind. A list rule gives the names, not the content, and a read rule does not permit a write. An allow of a write or an exec includes reads, and each allow includes the listings inside its width. A deny goes the other way: it also refuses each kind that includes its kind (a deny of a read refuses the write and the exec), and a deny of a write does not refuse a read. | `each_file_kind_covers_the_expected_kinds`, `a_deny_refuses_its_kind_and_the_wider_kinds_only`, `deny_wins_a_tie`, `an_exact_list_rule_covers_only_that_directory`, `a_subtree_covers_the_paths_below_it_and_not_its_siblings` |
| RU-3 | A subtree compares whole path components: `~/.cargo/registry` does not cover `~/.cargo/registry-old`. | `a_subtree_covers_the_paths_below_it_and_not_its_siblings` |
| RU-4 | A rule path is absolute, with no `..` component and no NUL byte, so it cannot leave its width. A path has one normal form (`//a//b/` becomes `/a/b`), so one rule has one text in a question and in a rule file. | `a_rule_path_is_absolute_and_normal`, `a_rule_path_has_one_normal_form_and_no_nul`, `rule_file::tests::read::a_value_of_the_wrong_type_or_form_is_an_error` |
| RU-5 | The domain forms follow the proxy: `*.base` is one more label, `**.base` is any depth, and neither covers `base`. A wildcard compares whole labels: `*.npmjs.org` does not cover `evilnpmjs.org`. A label may hold `_` (`_dmarc.example.com`), as in DNS and the proxy, so such a name gets a question, not a silent refusal. No label starts or ends with `-`. One validator (`DomainName`) and one matcher (`DomainWidth::covers`) serve the rules, the classes and the proxy. | `domain_widths_follow_the_proxy`, `a_domain_width_parses_the_form_of_the_proxy`, `rule::tests::domain::a_domain_name_is_normalized_and_checked`, `a_domain_width_covers_whole_labels_below_its_base`, `a_bad_domain_name_names_its_problem` |
| RU-6 | A wildcard cannot cover a public suffix (`*.com`, `*.co.uk`, `*.github.io`), also in a file that a user edits. The proxy, its allowlist and `--allow` use the same type, so they refuse the same forms, also `*` and `**`. | `a_wildcard_cannot_cover_a_public_suffix`, `rule_file::tests::read::a_value_of_the_wrong_type_or_form_is_an_error`, `filter::tests::patterns::a_wildcard_over_a_public_suffix_is_refused`, `filter_properties::the_catch_all_patterns_are_refused` |
| RU-7 | A socket rule and a port rule match exactly, and a file rule never answers a socket access. | `sockets_and_ports_match_exactly` |
| RU-8 | A key has 1 to 64 characters from `[A-Za-z0-9._+@~-]` and does not start with `.`, so it is always a safe file name, and the usual names fit (`g++`, `clang++`, `x86_64-linux-gnu-gcc`). A space, a `/`, a `:`, a shell character and a non-ASCII letter are refused. For a program name that is not a valid key, `pent run` stops and names `--key NAME` (RN-1 in [run.md](run.md)). | `a_key_comes_from_the_file_name_of_the_command`, `run::tests::a_key_comes_from_the_flag_or_the_command` |

## The classes and the width menu

| ID | Property | Test |
|---|---|---|
| CL-1 | Each path in a directory of pent is in the pent class, for each kind: `~/.config/pent`, `~/.local/state/pent`, `~/.local/share/pent`, the real XDG directories and the directory of `pentd.sock`. A sibling with a longer name (`~/.config/pentagon`) is not. | `class::tests::classes::the_files_of_pent_are_in_the_pent_class_for_each_kind` |
| CL-2 | A credential of the guard list is sensitive to a read, a list, a write and an exec. A write can create or replace a token (`gh auth login`). | `a_credential_is_sensitive_to_read_list_write_and_exec` |
| CL-3 | A file of the guard list that runs code later is sensitive to a write. An exec of a tool that gives more privilege is sensitive. | `a_start_file_is_sensitive_to_write_only` |
| CL-4 | Each socket of `ESCAPE_SOCKETS`, `RESOLVER_SOCKETS` and `HOME_AGENT_SOCKETS`, and each port of `CONTROL_PORTS`, is sensitive. The sandbox masks and the classes use the same lists in `class.rs`. | `the_sockets_of_the_lists_are_sensitive`, `a_control_port_is_sensitive_and_a_domain_is_normal` |
| CL-5 | A sensitive access gets only the exact target in its menu, and a pent access gets an empty menu. | `a_sensitive_access_gets_only_the_exact_target_and_pent_gets_none` |
| CL-6 | A file menu has no subtree on `/`, on a directory directly below `/`, on the home directory or on a parent of it, or on a directory that holds a directory of pent or a location of the guard list (for example `~/.config/**`, `~/.local/**`, `~/.cargo/**`). | `a_file_menu_goes_up_to_the_home_directory`, `a_file_menu_outside_home_stops_below_the_root`, `a_list_menu_starts_with_the_directory_itself`, `a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential` |
| CL-7 | A domain menu stops at the registrable domain, and no wildcard covers a public suffix or a shared host (`*.github.io`). | `a_domain_menu_stops_at_the_registrable_domain` |
| CL-8 | Each entry of a menu covers the access that made the menu, so an answer always answers its question. | `each_menu_entry_covers_the_access` |
| CL-9 | The guard list covers each location that the design names: the SSH keys (also with names other than `id_*`, and in a subdirectory), the cloud, registry and other credential stores, the keyrings, the browser profiles, the shell history, the shell rc and session start files, `authorized_keys`, the autostart and systemd user directories, the `PATH` directories in the home directory, the tool files that run code (the Python user site, the editor and git configurations), the schedulers, the files of pent and the privilege escalation tools. Each location gets the class of its kind of access. Each rule below `~/.config` and `~/.local/state` follows `$XDG_CONFIG_HOME` and `$XDG_STATE_HOME`. The rows came from the review of the removed watch flow (G-1 to G-10, H-14). | `guard_list::p4_guard_covers_the_named_locations`, the ten `p4_gap_*` tests, `p4_persistence_rules_follow_the_xdg_config_directory` |
| CL-10 | The public suffix subset holds the common tunnel and hosting services (`trycloudflare.com`, `ngrok.dev`, `app.github.dev`, `hf.space` and more, from the list of 2026-10-22), six names that left the list but still give one name to each customer (`psl::FORMER_SUFFIXES`), and the platforms with a wildcard rule (`psl::NO_WILDCARD_BELOW`). So no menu and no rule file gets a wildcard such as `*.trycloudflare.com` (RU-6, CL-7). Compare the subset with the current <https://publicsuffix.org/list/public_suffix_list.dat> from time to time. | `psl::tests::common_services_give_no_wildcard_on_the_suffix`, `psl::tests::platforms_with_a_wildcard_rule_give_no_wildcard` |
| CL-11 | A write of a directory entry is also its rename and its removal (SEC-4). A write of a path that holds a location of the guard list gets the strictest class of those locations: a write of `~/.ssh`, `~/.config/git` or `~/.cargo` is sensitive, with only the exact target in its menu. A write of a directory that holds a directory of pent (`~/.config`, `~/.local/share`) is not in the pent class, so a program can make a missing one after a question (sensitive for `~/.config`, which holds `~/.config/git`). No single rename moves such a directory (KC-12 in [fuse.md](fuse.md)), and each file of pent stays in the pent class. A list, a read and the path alone (`Classifier::classify_alone`) stay normal. A static grant and a graft use the path alone, and check the locations below with `subtree_holds_guard_for` and with holes. | `class::tests::guard_spots::a_write_of_a_directory_that_holds_a_guard_location_is_sensitive` |
| CL-12 | A rule of file names (`GuardTarget::FilesInDir`) matches a file at any depth of its directory, so a subtree inside that directory holds the location (`subtree_holds_guard_for`, `guard_spots_in`). Thus `write ~/.local/lib/python3.13/site-packages/**` gets no static grant and no graft, the chain checks each file, and `evil.pth` asks as a sensitive access. The menu still offers such a subtree. `Classifier::name_areas` names the directories of such rules that hold a place, for KC-12 in [fuse.md](fuse.md). | `class::tests::guard_spots::a_subtree_inside_a_directory_of_file_names_holds_its_location` |
| CL-13 | The `agent.sock` of a run is in a directory `pent-agent-CODE` (`AGENT_DIR_PREFIX`) next to the runtime directory of pent or in `/tmp`. A Unix socket in such a directory is in the pent class (SEC-7), so no answer and no rule opens the `agent.sock` of another run. The socket of the run itself is on the list of the sandbox, which the supervisor checks before the classes (AG-11 in [agent.md](agent.md)). | `class::tests::classes::the_agent_socket_of_another_run_is_in_the_pent_class` |

## The rule files and the profiles

| ID | Property | Test |
|---|---|---|
| RF-1 | The parser is strict. An unknown key, a value of the wrong type, a bad default, a default in a workspace section and a bad value (a relative path, a `..`, a wildcard over a public suffix, a port out of 1 to 65535, a socket with `/**`) give an error that names the place, as `files.allow.read[2]`. A `~` with no known home directory is an error. | `rule_file::tests::read::an_unknown_key_is_an_error_that_names_its_place`, `a_value_of_the_wrong_type_or_form_is_an_error`, `store::tests::rules::a_bad_file_is_an_error_that_names_the_file_and_the_field` |
| RF-2 | Pent reads the version before the other keys. A file of another version, or with no version, gives the version error, not an unknown key. Pent reads only the version 2, and it keeps no compatibility with another version. | `the_version_comes_first_and_must_be_known` |
| RF-3 | The date of a line is only a comment (`# added YYYY-MM-DD`), in UTC, from 1970 to 9999. It has no effect on a decision, and a user can remove it. | `the_date_is_in_utc_from_1970_to_9999`, `an_added_line_goes_on_its_own_line_below_its_date` |
| RF-4 | The file has the mode `0600`, the directory `0700` and the lock file `0600`. | `store::tests::rules::the_rules_survive_a_round_trip_in_a_private_file` |
| RF-5 | Pent reads a rule file with `O_NOFOLLOW`. A symbolic link at the path is an error, also when its target is valid, and the target does not change. | `a_symbolic_link_at_the_path_is_not_followed` |
| RF-6 | The write is a rename of a new file with a name that nobody can guess (`write_atomic_private`). A link that appears at the path after the read is replaced, and its target does not change. | `a_link_that_appears_during_an_update_is_replaced` |
| RF-7 | Pent reads only a regular file of at most 4 MiB. A directory and a FIFO give an error at once (`O_NONBLOCK`), and a larger file gives an error. `RuleStore::keys` lists only regular files. | `a_directory_or_a_fifo_at_the_path_is_refused_at_once`, `a_file_above_the_limit_is_refused`, `a_file_with_a_name_that_is_not_a_key_or_not_a_file_is_skipped` |
| RF-8 | A change holds a lock on the key (`flock`) from the read to the write, so parallel changes lose no rule. The test fails when the lock is removed. | `parallel_updates_lose_no_rule` |
| RF-9 | A change reads the file again, so it keeps an edit of the user that came after an earlier load. Pent does not write over a file that it cannot read. | `an_update_sees_an_edit_that_came_after_a_load`, `rule_file::tests::update::an_update_refuses_a_file_that_is_not_valid` |
| RF-10 | A change keeps the comments and the form of each line that stays, also an inline table. A line stays only when the set holds each of its rules: when one rule of an `allow.all` line goes, the line goes, and the other rule gets its own line. A removed line loses the comment above it. An empty list goes, and an empty table goes when it has no comment. A new line goes into the list of its area, its side and its kind, on a line of its own. | `an_update_keeps_the_comments_and_the_form_of_each_kept_line`, `an_update_with_no_change_gives_the_same_text`, `a_line_with_two_rules_splits_when_one_goes`, `an_update_to_no_rules_drops_the_empty_lists_and_keeps_the_comments`, `an_update_of_an_inline_table_stays_inline`, `store::tests::rules::a_save_keeps_the_comments_of_the_user` |
| RF-11 | A file that the parser accepts gives the same rules and the same defaults after a new render and after an update with no change. After an update that removes or adds a rule, the file holds the same rules with the same count of each rule, in any order. | The fuzz target `rule_file` checks this property. It has no run on the format version 2 yet. `each_kind_survives_a_round_trip` and `an_update_keeps_one_line_for_each_copy_of_a_rule` hold the cases. |
| RF-12 | A profile is a rule file in its own directory (`~/.local/state/pent/profiles/NAME.toml`), with the parser, the limits and the checks of a rule file (RF-1 to RF-11), and a name in the form of a key. It never shows as a key, and the file of the links (`.uses.toml`) is never a profile. pentd writes only the rule files of the keys, never a profile or a link. Only a command of the user writes a profile or a link: under a lock, atomically, with the mode `0600`. | `store::tests::rules::a_profile_is_a_rule_file_apart_from_the_keys`, `the_links_survive_the_file_and_keep_their_order` |
| RF-13 | The file of the links has a version and a table of keys, each with a list of profiles. An unknown version, an unknown field and a name that is not a valid key (`../x`, `a/b`) are errors, and pent does not write over a file that it cannot read. | `store::tests::rules::a_bad_file_of_links_is_an_error` |
| RF-14 | A run of a key gets its own rules, then the rules of each profile of the key in the order of the links; the set decides as for its own rules. A change of a profile reaches the next run of each key that uses it. A profile that pent cannot read stops the run, as a rule file does. `pent rules profile save` copies rules of a key into a profile, one time each, and the key keeps its rules; `delete` removes the links before the file. A rule is already in the profile only when the target, the decision and the workspace are the same, so `save` copies the rule of each workspace. | `rules::tests::a_run_adds_the_rules_of_its_profiles_after_its_own`, `save_copies_the_selected_rules_once`, `save_copies_the_same_target_of_another_workspace` |
| RF-15 | The profiles and the links are in the pent class: the sandbox cannot read or change them, and no answer opens them. | `class::tests::classes::the_files_of_pent_are_in_the_pent_class_for_each_kind` |
| RF-16 | A rule can hold a workspace: the section `[workspace."PATH".AREA]`, where PATH is an absolute, normal path, with the checks of a rule path (RU-4). Such a rule holds only for a run in the same workspace: a directory below it is another workspace, and a run with no workspace gets only the rules with none (`Rule::holds_in`). A run keeps only the rules of its key and of its profiles that hold in its workspace. A new rule of a workspace goes into the section that the file has for it, also when the file writes the path with `~`. `pent rules show`, `pent rules profile show` and the rules tab of `pent monitor` show the workspace after the target (`in /srv/app`). `pent rules forget KEY N` removes only the rules with the target and the workspace of rule N (CC-5 in [pentd.md](pentd.md)). | `rule::tests::values::a_rule_holds_in_its_workspace_or_everywhere`, `rule_file::tests::update::an_added_rule_of_a_workspace_goes_to_its_section`, `rules::tests::a_run_adds_the_rules_of_its_profiles_after_its_own`, `rules::tests::a_rule_shows_its_number_decision_and_target`, `store::tests::rules::forget_of_one_rule_keeps_the_other_workspaces`, `a_forget_by_number_keeps_the_rules_of_the_other_workspaces` |
| RF-17 | One line of a file can hold more than one rule, and the reader gives each rule. `allow.all` is a write and an exec. `deny.all` is a deny of a listing, which refuses each kind (RU-2). A deny has no `list` key. `~` is the home directory, and pent writes `~/` for a path below it. Each area (`files`, `network`, `localhost`, `sockets`) can have a `default` (`allow`, `ask` or `deny`), only at the top of the file. | `a_hand_file_is_read`, `the_form_of_a_new_file_is_stable`, `each_kind_survives_a_round_trip`, `an_update_sets_and_removes_a_default` |

## The limits

- **The editor of the user.** The lock holds against other pent processes,
  not against a text editor. An editor that saves during the write of pent
  can lose the change of pent, or pent can lose the edit. The window is the
  time of one write.
- **Duplicate rules.** A file can hold two equal rules. They give the same
  decision, and an update keeps the first copies in the file.
- **The order.** Each list of the file groups its lines, so the order of
  the rules in a file is not the order in which pent added them. The
  order has no effect on a decision.
- **The defaults.** The format holds the defaults. The decision of a run
  does not use them yet (step 2 of `PLAN.md`).
