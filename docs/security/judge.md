# The judge

Status: the branch `next`, steps 7.2 and 7.3 of `PLAN.md` (2026-11-28).
This report lists the security properties of the judge of pentd
(`docs/design/pent.md`, section 8) and the test of each property.

**The backend is not in the code.** Step 7.1 ran the model in the process
of pentd with llama.cpp, on the CPU. On 2026-11-28 the user moved the judge
to a local llama.cpp server (`llama-server`, `llama-swap`), which uses the
GPU and loads the models itself; the code of the model in the process went
(the GGUF reader, the size limit, the load on demand). Step 7.1b adds the
server. Until then pentd has no judge, and each question goes to the
human. The properties below hold for the parts that do not depend on the
backend; their tests use a fake judge.

## Scope

- `crates/pent/src/judge/advice.rs`: the input (`Case`, `Prediction`), the
  instructions, the grammars and the parsers of the answers.
- `crates/pent/src/judge/mod.rs`: the trait `Advisor`, the settings.
- `crates/pent/src/daemon/hub.rs` and `queue.rs`: the advice for each
  question, the decisions of the mode `auto`, the predictions and the
  proposals before a run.
- `crates/pent/src/commands/decide.rs` and `daemon/client.rs`: the grants
  before the start in `pent run`.
- `Target::from_str` in `crates/pent-profile/src/rule.rs`.

## Threat model

The model reads text that the program controls (paths, names, the command
line, the reason of the agent, the names in the workspace), so its answers
are untrusted. A server on loopback can also be another process of the
user. The program wants to:

- make the judge allow a wide target, or a target of its own;
- make the judge allow a sensitive access;
- make a rule that lasts for later runs;
- put control characters into the screen of the human.

## The input and the output

| ID | Property | Test |
|---|---|---|
| JU-10 | The input is typed fields in one JSON object (the key, the command line, the program, the access, the class, the menu, at most 32 rules, the reason of the agent). A text that tries to close the JSON or to add a field stays a string, and each field has at most 512 bytes. The instructions say that the object is data and name the fields that an attacker controls. | `advice::tests::the_fields_stay_data_and_a_long_field_is_cut` |
| JU-11 | A grammar (GBNF) forces the answer: a choice, a place of the menu, and a reason of at most 160 bytes in one line of plain characters. In the mode `auto` the choice is only `allow` or `deny`. pentd checks the answer again and refuses a place out of the menu or a choice that the mode does not have. | `advice::tests::the_grammar_names_each_place_of_the_menu_and_the_choices_of_the_mode`, `advice::tests::an_answer_out_of_the_menu_or_the_mode_is_refused` |
| JU-12 | In the mode `recommend` the judge only advises: each watcher gets the advice, the question stays open, and `pent monitor` and `pent questions` show it with its reason marked as untrusted. | `hub::tests::in_the_mode_recommend_the_judge_only_advises`, `view::tests::the_advice_of_the_judge_shows_with_its_choice_and_its_width` |
| JU-13 | In the mode `auto` the judge decides only a normal access, with the target of its place in the menu, the scope `remember` and the source `model`. A sensitive access gets only the advice, also when the judge chooses `allow`; a `skip` decides nothing. | `hub::tests::in_the_mode_auto_the_judge_decides_only_a_normal_access` |
| JU-14 | After a skip of the agent, the judge in the mode `recommend` reads the reason of the agent and gives its advice again. | `hub::tests::in_the_mode_recommend_the_judge_only_advises` |
| JU-15 | A question that came before the hub had its judge gets its advice when the hub gets it. | `hub::tests::a_question_during_the_load_gets_its_advice_later` |

## The grants before the start (step 7.3)

| ID | Property | Test |
|---|---|---|
| JU-17 | A run of a key with no rules asks the judge before the program starts, with the command line and the names at the top of the workspace (at most 64 names of 255 bytes). A key with rules, a run with no judge, or `--no-proposals` starts at once. pentd gives the hub its judge before its first connection. | `hub::tests::a_run_with_no_judge_or_with_rules_gets_no_prediction`; the order at the start: no test |
| JU-18 | The model writes its targets in the syntax of a rule, forced by a grammar (at most 16 lines; a file target starts with `/` or `~/`, a domain has a dot). Each line must parse as a target of a rule file (an absolute normal path, a valid domain, no wildcard over a public suffix), or it goes. | `advice::tests::a_prediction_keeps_only_the_targets_of_a_rule`, `advice::tests::the_grammar_of_a_prediction_has_a_limit_of_lines_and_no_space_in_a_target`, `rule::tests::a_target_reads_back_from_its_text` |
| JU-19 | In each mode pentd drops a target in the pent class, and a subtree of `/`, of a directory directly below `/`, or of the home directory. In the mode `auto` it also drops a sensitive target and a subtree that holds a sensitive place. | `hub::tests::in_the_mode_auto_the_prediction_grants_only_narrow_normal_targets`, `hub::tests::in_the_mode_recommend_the_prediction_waits_for_the_human` |
| JU-20 | In the mode `auto` the targets are grants of this run, after the rules in the chain, so a deny rule wins. At the end, only a grant that an access used becomes a rule with the source `model`, and pentd takes only a target that it granted to that session. | `decide::tests::a_grant_before_the_start_allows_after_the_rules_and_is_recorded`, `hub::tests::in_the_mode_auto_the_prediction_grants_only_narrow_normal_targets` |
| JU-21 | In the mode `recommend` the targets are one proposal for the human, and the run waits with no deadline: no clock of the program runs yet. The human accepts the marked grants (`pent monitor`, where each grant starts unmarked) or the listed ones (`pent accept ID [N...]`), or rejects (`pent reject ID`). An accepted grant becomes a grant of the run, and with the scope `remember` (the default) a rule with the source `human`. A session cannot accept. The end of the session closes its proposal. A lost connection to pentd ends the wait with no grant. | `hub::tests::in_the_mode_recommend_the_prediction_waits_for_the_human`, `client::tests::a_run_waits_for_its_grants_and_hears_of_a_proposal`, `view::tests::a_proposal_sends_only_the_marked_grants` |

## For step 7.1b (the server)

- **Loopback only**, and the port of the judge in the pent class for the
  sandbox (design, section 8.1): each needs a claim and a test.
- **The end-to-end tests** with a real model went with the code in the
  process (`pentd::the_judge_advises_on_a_question_of_a_real_run`,
  `pentd::a_run_asks_the_judge_before_it_starts`); step 7.1b writes them
  again against a server, and CI needs a server (or a fake one).
- **What the tests in the process showed** (2026-11-28, Qwen2.5-0.5B on
  the CPU): about 4 s for each advice and 15 s for each prediction on a
  busy machine; the model chose a wide target for an injection, and its
  predictions held `write /**` and `list /**`. The grammar bounds the form,
  not the sense: the tested models of step 7.4 decide the quality.
