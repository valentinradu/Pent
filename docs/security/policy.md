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
- `crates/pent/src/commands/rules.rs` (`global_layer`) and
  `crates/pent/src/commands/decide.rs`: the layers of a run.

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

## The limits

- **The flags win over the global layer.** A flag of `pent run` allows
  also an access that the global policy refuses: the user gave the flag
  for this run.
- **No project layer yet.** The code has the type of a project layer,
  but no run reads a project file yet.
