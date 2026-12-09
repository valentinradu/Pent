# The rules, the classes and the rule files

Status: the branch `next`, steps 1.1 to 1.3 of `PLAN.md` (2026-11-22), and steps 8.3 (2026-12-05) and 8.4 (2026-12-06), and step 9.1 (2026-12-06).
This report lists the security properties of the rule model, of the classes
and the width menu, and of the rule files, the test of each property, and
the properties that later steps must add.

`pent run` reads the rules of its key since step 3.1. [run.md](run.md) has
the properties of the rules in `pent run`.

## Scope

- `crates/pent-rules/src/rule.rs`: the rule, the key, the widths and the
  decision of a set of rules.
- `crates/pent-rules/src/rule_file.rs`: the TOML form of a set of rules.
- `crates/pent-rules/src/class.rs`: the class of an access and the width
  menu of a question.
- `crates/pent-rules/src/guard.rs`: the guard list, the source of the
  sensitive class.
- `crates/pent-rules/src/psl.rs`: the subset of the public suffix list.
- `crates/pent-settings/src/store.rs`, the type `RuleStore`: the files in
  `~/.local/state/pent/rules/`, and the profiles in
  `~/.local/state/pent/profiles/` with the file of the links
  (`ProfileLinks`, step 8.3).
- `crates/pent/src/commands/rules.rs`: `pent rules profile`, and the rules
  of a run with the rules of its profiles (`run_rules`).

## Threat model

A rule decides what a program can do in each later run, without a
question. Thus:

- A rule must cover only the accesses that its answer named. A rule that is
  wider than the answer gives the program access that nobody gave.
- The program must not write a rule. Later steps hide the rule files from
  the sandbox (the pent class, step 1.3) and make pentd the only writer
  (step 2.2). Until then, nothing in the sandbox reads or writes them.
- An answer must not be wider than the question. The width menu is the
  only source of the targets of an answer, so the model and the human pick
  a number, and nobody writes a path.
- A user edits a rule file by hand. A bad edit must give an error that
  names the problem, never a rule that differs from the text.
- Another process of the user can put a link, a FIFO or a very large file at
  the path. Pent must not follow the link, block, or read without a limit.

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
| RU-1 | When more than one rule matches, the most specific rule wins: an exact path before a subtree, a deeper subtree before a shallower one, an exact domain before a wildcard. On a tie, `Deny` wins. | `rule::tests::the_most_specific_rule_wins`, `deny_wins_a_tie` |
| RU-2 | A rule covers only its kind. A list rule gives the names, not the content. A read rule does not permit a write. An allow of a write or an exec includes reads, and each allow includes the listings inside its width. A deny goes the other way: a deny of a kind also refuses each kind that includes it (a deny of a read refuses the write and the exec, because they read the file), and a deny of a write does not refuse a read. | `each_file_kind_covers_the_expected_kinds`, `a_deny_refuses_its_kind_and_the_wider_kinds_only`, `deny_wins_a_tie`, `an_exact_list_rule_covers_only_that_directory`, `a_subtree_covers_the_paths_below_it_and_not_its_siblings` |
| RU-3 | A subtree compares whole path components: `~/.cargo/registry` does not cover `~/.cargo/registry-old`. | `a_subtree_covers_the_paths_below_it_and_not_its_siblings` |
| RU-4 | A rule path is absolute and has no `..` component and no NUL byte, so a path cannot leave its width. A path has one normal form (`//a//b/` becomes `/a/b`), so one rule has one text in a question and in a rule file. | `a_rule_path_is_absolute_and_normal`, `a_rule_path_has_one_normal_form_and_no_nul`, `rule_file::tests::bad_values_are_errors` |
| RU-5 | The domain forms follow the proxy. `*.base` is one more label, `**.base` is any depth, and neither covers `base`. A wildcard compares whole labels: `*.npmjs.org` does not cover `evilnpmjs.org`. A label may hold `_` (`_dmarc.example.com`), as DNS and the proxy allow, so such a name gets a question and not a silent refusal (step 7.9). Since step 9.4 one validator (`DomainName`) and one matcher (`DomainWidth::covers`) serve the rules, the classes and the proxy; no label starts or ends with `-`. | `domain_widths_follow_the_proxy`, `a_domain_width_parses_the_form_of_the_proxy`, `rule::tests::a_domain_name_is_normalized_and_checked`, `a_domain_width_covers_whole_labels_below_its_base`, `a_bad_domain_name_names_its_problem` |
| RU-6 | A wildcard cannot cover a public suffix (`*.com`, `*.co.uk`, `*.github.io`), also in a file that a user edits. Since step 9.4 the proxy, its allowlist and `--allow` use the same type, so they refuse the same forms (also `*` and `**`, which the proxy took before). | `a_wildcard_cannot_cover_a_public_suffix`, `rule_file::tests::bad_values_are_errors`, `filter::tests::a_wildcard_over_a_public_suffix_is_refused`, `filter_properties::the_catch_all_patterns_are_refused` |
| RU-7 | A socket rule and a port rule match exactly, and a file rule never answers a socket access. | `sockets_and_ports_match_exactly` |
| RU-8 | A key has 1 to 64 characters from `[A-Za-z0-9._+@~-]` and does not start with `.`, so a key is always a safe file name in the rule directory, and the well-known names fit (`g++`, `clang++`, `x86_64-linux-gnu-gcc`). A space, a `/`, a `:`, a shell character and a non-ASCII letter are refused. When the name of the program is not a valid key, `pent run` stops and names `--key NAME` (RN-1 in [run.md](run.md)). See also RN-1 ([run.md](run.md)). | `a_key_comes_from_the_file_name_of_the_command`, `run::tests::a_key_comes_from_the_flag_or_the_command` |

## The classes and the width menu

| ID | Property | Test |
|---|---|---|
| CL-1 | Each path in a directory of pent is in the pent class, for each kind: `~/.config/pent`, `~/.local/state/pent`, `~/.local/share/pent`, the real XDG directories and the directory of `pentd.sock`. A sibling with a longer name (`~/.config/pentagon`) is not. | `class::tests::the_files_of_pent_are_in_the_pent_class_for_each_kind` |
| CL-2 | A credential of the guard list is sensitive to a read, a list, a write and an exec. A write is sensitive because it can create or replace a token (`gh auth login`). | `a_credential_is_sensitive_to_read_list_write_and_exec` |
| CL-3 | A file of the guard list that runs code later is sensitive to a write. An exec of a tool that gives more privilege is sensitive. | `a_start_file_is_sensitive_to_write_only` |
| CL-4 | Each socket of `ESCAPE_SOCKETS`, `RESOLVER_SOCKETS` and `HOME_AGENT_SOCKETS`, and each port of `CONTROL_PORTS`, is sensitive. The three socket lists moved from `pent-sandbox` to `class.rs`, so the sandbox masks and the classes use one list. | `the_sockets_of_the_lists_are_sensitive`, `a_control_port_is_sensitive_and_a_domain_is_normal` |
| CL-5 | A sensitive access gets only the exact target in its menu, and a pent access gets an empty menu. | `a_sensitive_access_gets_only_the_exact_target_and_pent_gets_none` |
| CL-6 | A file menu has no subtree on `/`, on a directory directly below `/`, on the home directory or on a parent of it, or on a directory that holds a directory of pent or a location of the guard list (for example `~/.config/**`, `~/.local/**`, `~/.cargo/**`). | `a_file_menu_goes_up_to_the_home_directory`, `a_file_menu_outside_home_stops_below_the_root`, `a_list_menu_starts_with_the_directory_itself`, `a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential` |
| CL-7 | A domain menu stops at the registrable domain, and no wildcard covers a public suffix or a shared host (`*.github.io`). | `a_domain_menu_stops_at_the_registrable_domain` |
| CL-8 | Each entry of a menu covers the access that made the menu, so an answer always answers its question. | `each_menu_entry_covers_the_access` |
| CL-9 | The guard list covers each location that the design names: the SSH keys (also with other names than `id_*`, and in a subdirectory), the cloud and registry credentials and the other credential stores, the keyrings, the browser profiles, the shell history, the shell rc files and the session start files, `authorized_keys`, the autostart and systemd user directories, the directories of `PATH` in the home directory, the tool files that run code (the Python user site, the editor and git configurations), the schedulers, the files of pent and the privilege escalation tools. Each such location gets the class of its kind of access. Each rule below `~/.config` and `~/.local/state` follows `$XDG_CONFIG_HOME` and `$XDG_STATE_HOME`. These rows came from the review of the old flow (G-1 to G-10, H-14, 2026-10-25). | `guard_list::p4_guard_covers_the_named_locations`, the ten `p4_gap_*` tests, `p4_persistence_rules_follow_the_xdg_config_directory` |
| CL-10 | The public suffix subset holds the common tunnel and hosting services (`trycloudflare.com`, `ngrok.dev`, `app.github.dev`, `hf.space` and more, from the list of 2026-10-22), also six names that left the list but still give one name to each customer (`psl::FORMER_SUFFIXES`), and the platforms with a wildcard rule (`psl::NO_WILDCARD_BELOW`). Thus no menu and no rule file gets a wildcard such as `*.trycloudflare.com` (RU-6, CL-7). Compare the subset with the current <https://publicsuffix.org/list/public_suffix_list.dat> from time to time. | `psl::tests::common_services_give_no_wildcard_on_the_suffix`, `psl::tests::platforms_with_a_wildcard_rule_give_no_wildcard` |
| CL-11 | A write of a directory entry is also its rename and its removal (SEC-4). A write of a path that holds a location of the guard list gets the strictest class of those locations: a write of `~/.ssh`, `~/.config/git` or `~/.cargo` is sensitive, with only the exact target in its menu, A write of a directory that holds a directory of pent (`~/.config`, `~/.local/share`) is not in the pent class, so a program can make a missing one after a question (sensitive for `~/.config`, which also holds `~/.config/git`); KC-12 in [fuse.md](fuse.md) moves no such directory with one rename, and each file of pent stays in the pent class. A list and a read of such a directory stay normal, and so does the path alone (`Classifier::classify_alone`), which a static grant and a graft use: they check the locations below with `subtree_holds_guard_for` and with holes. | `class::tests::a_write_of_a_directory_that_holds_a_guard_location_is_sensitive` |
| CL-12 | A rule of file names (`GuardTarget::FilesInDir`) matches a file at any depth of its directory. A subtree inside that directory thus holds the location (`subtree_holds_guard_for`, `guard_spots_in`): `write ~/.local/lib/python3.13/site-packages/**` gets no static grant and no graft, so the chain checks each file of it, and `evil.pth` asks as a sensitive access. The menu still offers such a subtree. `Classifier::name_areas` names the directories of such rules that hold a place, for KC-12 in [fuse.md](fuse.md). | `class::tests::a_subtree_inside_a_directory_of_file_names_holds_its_location` |
| CL-13 | The `agent.sock` of a run is in a directory `pent-agent-CODE` (`AGENT_DIR_PREFIX`) next to the runtime directory of pent or in `/tmp`. A Unix socket in such a directory is in the pent class (SEC-7), so no answer and no rule opens the `agent.sock` of another run. The socket of the run itself is on the list of the sandbox, which the supervisor checks before the classes (AG-11 in [agent.md](agent.md)). | `class::tests::the_agent_socket_of_another_run_is_in_the_pent_class` |

## The rule files

| ID | Property | Test |
|---|---|---|
| RF-1 | The parser is strict. An unknown field, a missing field, a field of another kind and an unknown value give an error that names the field. | `rule_file::tests::an_unknown_field_is_an_error_that_names_it`, `a_field_of_another_kind_or_a_missing_field_is_an_error`, `store::tests::rules::a_bad_file_is_an_error_that_names_the_file_and_the_field` |
| RF-2 | Pent reads the version before the fields. A file of a newer version gives the version error, not an unknown field. | `the_version_must_be_known` |
| RF-3 | A date must be a full date and time with an offset, from 1970 to 9999 in UTC. Pent drops a fraction of a second on the load, so a load, a save and a load give the same rule. | `bad_values_are_errors`, `a_fraction_of_a_second_is_dropped_on_the_load`, `a_time_out_of_range_cannot_be_written` |
| RF-4 | The file has the mode `0600`, the directory `0700` and the lock file `0600`. | `store::tests::rules::the_rules_survive_a_round_trip_in_a_private_file` |
| RF-5 | Pent reads a rule file with `O_NOFOLLOW`. A symbolic link at the path is an error, also when its target is valid, and the target does not change. | `a_symbolic_link_at_the_path_is_not_followed` |
| RF-6 | The write is a rename of a new file with a name that nobody can guess (`write_atomic_private`). A link that appears at the path after the read is replaced, and its target does not change. | `a_link_that_appears_during_an_update_is_replaced` |
| RF-7 | Pent reads only a regular file of at most 4 MiB. A directory and a FIFO give an error at once (`O_NONBLOCK`), and a larger file gives an error. `RuleStore::keys` lists only regular files. | `a_directory_or_a_fifo_at_the_path_is_refused_at_once`, `a_file_above_the_limit_is_refused`, `a_file_with_a_name_that_is_not_a_key_or_not_a_file_is_skipped` |
| RF-8 | A change holds a lock on the key (`flock`) from the read to the write, so parallel changes lose no rule. The test fails when the lock is removed. | `parallel_updates_lose_no_rule` |
| RF-9 | A change reads the file again, so it keeps an edit of the user that came after an earlier load. Pent does not write over a file that it cannot read. | `an_update_sees_an_edit_that_came_after_a_load`, `rule_file::tests::an_update_refuses_a_file_that_is_not_valid` |
| RF-10 | A change keeps the comments and the form of each rule that stays. A removed rule loses its table and the comment above it. | `an_update_keeps_the_comments_and_the_form_of_each_kept_rule`, `an_update_with_no_change_gives_the_same_text`, `store::tests::rules::a_save_keeps_the_comments_of_the_user` |
| RF-11 | A file that the parser accepts gives the same rules after a new render and after an update with no change. After an update that removes or adds a rule, the file holds the same rules with the same count of each rule. | The fuzz target `rule_file`: 2,014,385 inputs in 151 seconds, no finding (2026-11-22). **The record is stale:** step 8.4 adds the field `workspace`; the target did not run with it yet (phase 10.2). An earlier run found that the order can change when a file has equal rules; the property now says "the same rules", and `an_update_with_equal_rules_keeps_the_first_copies` holds the case. |
| RF-12 | A profile (step 8.3) is a rule file in its own directory, `~/.local/state/pent/profiles/NAME.toml`, with the parser, the limits and the checks of a rule file (RF-1 to RF-11), and a name in the form of a key. It never shows as a key, and the file of the links (`.uses.toml`) is never a profile. pentd never writes a profile or a link, so pentd stays the only writer of the rules of each key; only the commands of the user write them, under a lock, atomically, with the mode `0600`. | `store::tests::rules::a_profile_is_a_rule_file_apart_from_the_keys`, `the_links_survive_the_file_and_keep_their_order` |
| RF-13 | The file of the links has a version and a table of keys, each with a list of profiles. An unknown version, an unknown field and a name that is not a valid key (`../x`, `a/b`) are errors, and pent does not write over a file that it cannot read. | `store::tests::rules::a_bad_file_of_links_is_an_error` |
| RF-14 | A run of a key gets its own rules, then the rules of each profile that the key uses, in the order of the links; the set decides as for its own rules. A change of a profile reaches the next run of each key that uses it. A profile that pent cannot read stops the run, as a rule file does. `pent rules profile save` copies rules of a key into a profile, one time each, and the key keeps its rules; `delete` removes the links before the file. A rule is in the profile already only when the target, the decision and the workspace are the same, so `save` copies the rule of each workspace. | `rules::tests::a_run_adds_the_rules_of_its_profiles_after_its_own`, `save_copies_the_selected_rules_once`, `save_copies_the_same_target_of_another_workspace` |
| RF-15 | The profiles and the links are in the pent class: the sandbox cannot read or change them, and no answer opens them. | `class::tests::the_files_of_pent_are_in_the_pent_class_for_each_kind` |
| RF-16 | A rule can hold a workspace (step 8.4): an absolute, normal path in the field `workspace` of its entry, with the checks of a rule path (RU-4). A rule with a workspace holds only for a run in the same workspace; a directory below it is another workspace, and a run with no workspace gets only the rules with none (`Rule::holds_in`). A run keeps only the rules that hold in its workspace, of its key and of its profiles. A rule with no workspace writes no field, so the old files keep their form. `pent rules show`, `pent rules profile show` and the rules tab of `pent monitor` show the workspace of a rule after its target (`in /srv/app`). `pent rules forget KEY N` removes only the rules with the target and the workspace of the rule N; the rules of the same target in another workspace, and the rule with no workspace, stay (CC-5 in [pentd.md](pentd.md)). | `rule::tests::a_rule_holds_in_its_workspace_or_everywhere`, `rule_file::tests::a_workspace_survives_a_round_trip_and_must_be_absolute`, `rules::tests::a_run_adds_the_rules_of_its_profiles_after_its_own`, `rules::tests::a_rule_shows_its_number_target_source_and_date`, `store::tests::rules::forget_of_one_rule_keeps_the_other_workspaces`, `a_forget_by_number_keeps_the_rules_of_the_other_workspaces` |

## The limits

- **The editor of the user.** The lock holds against other pent processes,
  not against a text editor. An editor that saves during the write of pent
  can lose the change of pent, or pent can lose the edit. The window is the
  time of one write.
- **Duplicate rules.** A file can hold two equal rules. They give the same
  decision, and an update keeps one table for each copy that stays in the
  set: the first copies in the file. Thus the order of the rules can change,
  and the order has no effect on a decision.

## The properties that later steps add

| Step | Property |
|---|---|
| 5.4 | A sensitive access is answered only by an exact rule also in the FUSE server (RN-5 and RN-7 in [run.md](run.md) hold it for the static layers and the chain). |
| 5.4 | The program gets `ENOENT` for each path of the pent class (CL-1). |
| 2.5, 7.2 | `pent monitor` and the advisor take the targets of an answer only from the width menu. |
| 2.2 | pentd is the only writer of the rules. A late answer becomes a rule for the next run. |
