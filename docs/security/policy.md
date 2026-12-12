# The policies and their layers

This report lists the security properties of the layers of a run: the
flags, the global layer (the global policy and the remembered answers) and
the project layers, with the test of each property. [rules.md](rules.md)
has the rule model and the rule files.

## Scope

- `crates/pent-rules/src/policy.rs`: the layers and the effective verdict.
- `crates/pent-rules/src/rule/set.rs`: the verdict of one set.
- `crates/pent-rules/src/rule_file/global.rs`: the global policy file.
- `crates/pent-settings/src/store/policy.rs`: the read of the global
  policy.
- `crates/pent-rules/src/rule_file/project.rs`: the project policy file.
- `crates/pent-settings/src/store/project.rs`: the read of the project
  policies of a workspace.
- `crates/pent-settings/src/store/sign.rs` and its modules: the key, the
  allowed signers, the signatures and the state of the projects.
- `crates/pent-rules/src/policy/explain.rs`: a policy in plain words and
  its changes.
- `crates/pent/src/commands/policy.rs`: `pent key init` and `pent policy`.
- `crates/pent/src/commands/run/projects.rs`: the trust of each project
  layer of a run.
- `crates/pent/src/commands/rules.rs` (`global_layer`),
  `crates/pent/src/commands/decide.rs`, `crates/pent/src/commands/run/start.rs`
  (`project_layers`) and `crates/pent/src/commands/run/narrow.rs`: the
  layers of a run.

## Threat model

- The program in the sandbox cannot read or write the files of pent
  (`~/.config/pent`, CL-1 in [rules.md](rules.md)), so it cannot change the
  global policy.
- The program can write the files of the project. A project layer must
  never give an access that the user did not give.
- A layer that narrows an access must also narrow the static layers
  (Landlock, the grafts, the list of the proxy): a grant that the kernel
  holds cannot ask the chain.

## How to run the tests

```bash
cargo test -p pent-rules policy
cargo test -p pent-rules rule_file
cargo test -p pent-settings policy
cargo test -p pent --bin pent rules::tests decide::tests
cargo test -p pent-settings project sign
cargo test -p pent-rules explain
cargo test -p pent --bin pent narrow
cargo test -p pent --test e2e_linux policy
```

## The layers

| ID | Property | Test |
|---|---|---|
| LY-1 | The user's layers come first, in order: the flags of `pent run`, then the global layer. The first of them with an opinion gives the verdict of the user. The effective verdict is the strictest verdict of the user and of each project layer, in the order `allow` < `ask` < `deny`. A project layer never allows. A verdict of `ask` goes on to the answers of the run, and then to a question. | `policy::tests::the_strictest_layer_wins_and_a_project_never_allows`, `decide::tests::chain::a_default_of_the_global_layer_decides_with_no_rule` |
| LY-2 | In one layer, the order is: a deny rule, then the `only` list of the area, then an allow rule, then the default of the area. A deny always wins over an allow, also over an allow inside its width (RU-1 in [rules.md](rules.md)). A default applies only to an access that no rule names. An `only` list allows nothing by itself. | `a_default_applies_only_where_no_rule_names_the_access`, `the_strictest_layer_wins_and_a_project_never_allows` |
| LY-3 | For a sensitive access, only an exact allow rule allows, and a default of `allow` has no effect: the access asks. A flag allows a sensitive access: the user named the path for this run. | `a_sensitive_access_needs_an_exact_allow_and_ignores_an_allow_default`, `decide::tests::chain::a_missing_parent_of_a_directory_of_pent_can_be_made` |
| LY-4 | An allow rule goes into a static layer only when it holds on its whole width against each layer: no deny rule of a layer covers a point inside it, its width is inside the `only` list of each layer that has one for the area, and no layer before it or project layer has a default of `deny` for the area. For a rule of the user, a project default of `ask` also keeps it out; for an answer of the run, it does not. A graft checks the project layers too. | `a_rule_is_whole_only_when_no_layer_narrows_its_width`, `an_answer_is_not_whole_under_a_deny_of_the_user`, `a_domain_width_is_within_another` |

## The global policy

| ID | Property | Test |
|---|---|---|
| GP-1 | The global policy is `~/.config/pent/policy.toml` (`$XDG_CONFIG_HOME/pent/policy.toml`). Pent only reads it, as it reads a rule file: no link, only a regular file, at most 4 MiB. A missing file is an empty policy. The parser is the parser of a rule file, with the same strict checks, in the sections `[default]` and `[program.KEY]`. A file that is not valid stops the run, and the message names the file and the place. | `rule_file::tests::global::the_global_policy_has_a_default_section_and_program_sections`, `a_bad_global_policy_names_its_place`, `store::policy::tests::a_missing_policy_is_empty_and_a_bad_one_names_the_file`, `the_global_policy_applies_and_a_deny_wins` |
| GP-2 | The global layer of a run of a key holds the rules of the key and of its profiles, then the rules of `[program.KEY]`, then the rules of `[default]`, each when it holds in the workspace of the run. A default and an `only` list come from the first of these sources that has one for the area. | `rules::tests::the_global_layer_adds_the_policy_after_the_rules_of_the_key`, `the_global_policy_applies_and_a_deny_wins` |
| GP-3 | An `only` list is valid only for `network`, `localhost` and `sockets`, and only at the top of a section, not in a workspace section. An update of a rule file by pentd keeps each `only` list and its comments. | `rule_file::tests::read::an_only_list_is_read_at_the_top_of_its_area`, `rule_file::tests::update::an_update_keeps_an_only_list_and_writes_a_new_one` |

## The project policies

| ID | Property | Test |
|---|---|---|
| PJ-1 | Pent looks for `.pent.toml` in the workspace of the run and in each parent folder below the home directory. A workspace outside the home directory gets only its own folder. A home directory that is a link gives the same parents: pent compares each folder with the home directory and with its real path. Pent reads each file as a rule file: no link, only a regular file, at most 4 MiB. | `store::project::tests::pent_looks_in_the_workspace_and_its_parents_below_home`, `a_home_that_is_a_link_still_gives_the_parent_folders`, `a_project_policy_is_read_and_a_link_is_refused` |
| PJ-2 | A project file can only narrow. An area has only `deny`, `only` and a `default` of `ask` or `deny`. An `allow` list, a default of `allow`, a workspace section and an unknown key are errors that name the place: "a project file cannot allow". A run with such a file uses the last signed copy, or ignores the file, and says so (SG-3). | `rule_file::tests::project::a_project_file_cannot_allow`, `a_signed_project_file_narrows_the_workspace` (an allow line and no copy: "pent ignores") |
| PJ-3 | A path of a project file can start with `./`: the folder of the file. The result has the checks of a rule path, so `./../x` is an error. | `a_project_file_narrows_with_paths_in_its_folder`, `a_project_file_cannot_allow` |
| PJ-4 | A project layer that narrows a flag (`--read`, `--write`, `--execute`, `--allow`, `--unix-socket`, `--localhost`) or the workspace of `-w` keeps that width out of the static grants, and pent warns. Pent checks the path of a flag as written and its real path, so a link does not hide a narrowed folder. A project `only` list of localhost also closes a `--localhost` port. The flag still applies in the chain, so the chain decides each access there, and the project deny wins. FUSE serves a narrowed workspace: pent adds it to the FUSE areas when no area holds it. | `run::narrow::tests::a_flag_that_a_project_narrows_leaves_the_static_lists`, `a_flag_path_through_a_link_is_narrowed_by_the_real_folder`, `no_project_changes_nothing`, `e2e_linux::policy::a_project_only_list_closes_a_localhost_flag`, `a_project_file_narrows_the_workspace` (it fails when the workspace stays in the base) |

## The signatures

| ID | Property | Test |
|---|---|---|
| SG-1 | A project layer applies only with a valid signature of a key in `~/.config/pent/allowed_signers`. The signature is an SSH signature (`sshsig`, Ed25519) with the namespace `pent-policy`, over a header with the raw bytes of the absolute folder and the time, and the exact bytes of `.pent.toml`. A changed byte, another folder, another time, another key and another namespace are refused. Pent does not sign a folder with a path that is not UTF-8, and a run ignores a file there. In the allowed signers, pent skips a line with another namespace, a `cert-authority` line, a line outside its `valid-after` and `valid-before` times, a line with an option that pent does not know, and a line with a key that pent cannot read. The other lines stay valid. | `store::sign::tests::a_changed_byte_another_folder_or_another_key_is_refused`, `a_signer_of_another_namespace_is_skipped`, `the_signed_text_holds_the_exact_folder`, `store::sign::keys::tests::the_times_of_a_line_limit_it`, `a_certificate_authority_or_an_unknown_option_is_skipped`, `a_key_that_pent_cannot_read_skips_only_its_line` |
| SG-2 | Pent refuses a signature that is older than the newest valid signature that it saw for the folder, so a program cannot put back an old signed version. A new signature always gets a time after the last one, also when the clock goes back. Pent also refuses a signature of the same time as the last one for another text. | `an_older_signature_is_refused_and_the_copy_stays`, `a_signature_of_the_same_time_for_another_text_is_refused` |
| SG-3 | Pent keeps a copy of the last verified content of each folder in its state directory. When the file changes, when its signature is missing, not valid or cannot be read (a link, a directory, a file that is not UTF-8), when the file is missing, and when it is not a valid policy, a run uses that copy and says so. With no copy, the run ignores the file and says so. Thus a change of the file never removes a signed restriction and never stops a run. Only `pent policy forget` removes a copy. | `a_missing_signature_keeps_the_verified_copy`, `a_signature_file_that_cannot_be_read_keeps_the_copy`, `a_signed_project_file_narrows_the_workspace` |
| SG-4 | `ssh-keygen -Y verify` accepts the signature of pent for the same signed text, so a human can check a signature without pent. The test skips when `ssh-keygen` is absent. | `ssh_keygen_accepts_the_signature_of_pent` |
| SG-5 | `pent key init` makes an Ed25519 key in `~/.config/pent/keys/id_ed25519` with the mode `0600` and adds its public key to the allowed signers. It never writes over a key. The config and the state directory of pent are in the pent class (CL-1 in [rules.md](rules.md)), so a program in the sandbox cannot read the key, change the signers or change the copies. Pent never signs with a key of `ssh-agent`. | `a_signature_survives_its_file_and_names_its_signer`, `class::tests::classes::the_files_of_pent_are_in_the_pent_class_for_each_kind` |
| SG-6 | `pent policy sign` shows the policy in plain words and each change since the last signed copy. A change that gives more than before is marked "REMOVES a restriction". It signs only after a confirmation on a terminal, or with `--yes`. | `policy::explain::tests::a_policy_reads_as_plain_words`, `a_change_that_gives_more_is_marked` |
| SG-7 | A project file with no valid signature makes `pent run` wait at its start for an answer through pentd. After `signed`, the run checks the signature again, so a client that says `signed` with no signature gets the last signed copy. After `verified`, the run uses the last signed copy. pentd takes a policy question only from a session and its answer only from a client that is not a session, and it drops the question when the run ends. | `a_run_waits_for_the_answer_about_a_project_file`, `hub::tests::policy::a_session_cannot_answer_a_policy_question`, `the_end_of_a_run_drops_its_policy_question` |
| SG-8 | `pent monitor` shows the policy question in place of the requests, with the policy in plain words and each change since the last signed copy; a change that removes a restriction is red. `S` signs the text of the question with the key of the user, and `d` answers `verified`. A policy that came less than 1.5 s ago needs the key twice (SEC-1), and pent signs only a valid policy. Each text of the file is escaped. | `monitor::model::tests::policy::s_signs_and_d_declines_after_a_confirmation`, `a_policy_that_is_not_valid_cannot_be_signed`, `monitor::view::tests::a_project_policy_shows_in_place_of_the_requests_with_its_removals_in_red`, `pent_monitor_signs_a_project_policy` |

## The monitor

| ID | Property | Test |
|---|---|---|
| MN-1 | The event of a refusal by a policy layer names the layer (the global policy, or the `.pent.toml` of a folder) and the line: the deny rule, the `only` list or the default of an area. A refusal by a flag, an allow and a question name none. `pent monitor` and `pent denials` show it. | `decide::tests::events::a_policy_refusal_names_its_layer_and_its_line`, `monitor::view::tests::the_events_tab_names_each_loss_and_escapes_the_program` |
| MN-2 | `pent run` sends the layers of its policy to pentd: the global layer and each project layer, with its signature (or "the last signed copy"), its defaults and its `only` lists. pentd takes them only from the session itself and sends the session to each watcher again. `pent monitor` shows them in the details of a request and in the events tab of the session. | `hub::tests::policy::the_layers_of_a_run_reach_each_watcher_in_its_session`, `a_run_waits_for_the_answer_about_a_project_file`, `monitor::view::tests::the_details_of_a_request_name_the_layers_of_its_run` |
| MN-3 | The rules tab of `pent monitor` shows the remembered answers of each key, the global policy, and the project policy of the workspace of each live session with its trust, in plain words. Each text of a file is escaped. | `monitor::view::tests::the_rules_tab_shows_the_rules_of_the_selected_key`, `pent_monitor_signs_a_project_policy` |

## The limits

- **The flags win over the global layer.** A flag of `pent run` allows
  also an access that the global policy refuses: the user gave the flag
  for this run.
- **A narrowed workspace is slower.** FUSE serves each access of the
  workspace and the chain decides it, so a build in such a workspace is
  slower than in the base.
- **A move of a project** needs a new signature: the folder is in the
  signed text.
- **A new machine** has no state: it accepts each valid signature of a
  trusted key once, also an old one.
