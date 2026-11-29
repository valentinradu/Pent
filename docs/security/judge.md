# The judge

Status: the branch `next`, steps 7.1b, 7.2 and 7.3 of `PLAN.md`
(2026-11-28). This report lists the security properties of the judge of
pentd (`docs/design/pent.md`, section 8) and the test of each property.

The judge is a model behind a local llama.cpp server (`llama-server`,
`llama-swap`), which uses the GPU and loads the models itself. Step 7.1 ran
the model in the process of pentd; that code went on 2026-11-28 (the GGUF
reader, the size limit, the load on demand).

## Scope

- `crates/pent/src/judge/advice.rs`: the input (`Case`, `Prediction`), the
  instructions, the grammars and the parsers of the answers.
- `crates/pent/src/judge/mod.rs`: the trait `Advisor`, the settings, the
  start of the judge in pentd.
- `crates/pent/src/judge/server.rs`: the client of the server (HTTP, the
  API key, the limits of the reply), and `crates/pent-proxy/src/http_reply.rs`:
  the reader of the reply.
- `JudgeSettings`, `JudgeServer` and `JudgeModel` in
  `crates/pent-settings/src/lib.rs`.
- The pent class of the judge: `Classifier::with_pent_ports` in
  `crates/pent-profile/src/class.rs`, `Classes::of_user` in
  `crates/pent/src/daemon/classes.rs`, `Grants::of` in
  `crates/pent/src/commands/decide.rs`, `open_flag_ports` in
  `crates/pent/src/commands/run.rs`.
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

## The server (step 7.1b)

| ID | Property | Test |
|---|---|---|
| JU-1 | pent takes a server only as `http://HOST:PORT` with the host `127.0.0.1`, `[::1]` or `localhost` (that is, `127.0.0.1` and then `[::1]`, with no lookup), and no path. A URL with another host, another scheme, a path, user data or a bad port is an error of the settings. | `pent_settings::tests::the_judge_server_is_on_loopback_only`, `server::tests::localhost_reaches_a_server_on_ipv6_only` |
| JU-2 | The port of the judge is in the pent class for the sandbox: a question about it gets no menu, and no rule, no flag and no answer opens it, at the start or during the run. The file of the API key is in the pent class too, also before it exists and with its links resolved; a key path that is a directory or relative adds nothing. pentd reads the settings one time, so the class and the hub name the same server. | `class::tests::the_port_of_the_judge_is_in_the_pent_class_and_gets_no_menu`, `classes::tests::the_port_and_the_key_of_the_judge_are_in_the_pent_class`, `decide::tests::no_rule_opens_the_port_of_the_judge`, `run::tests::the_localhost_status_names_the_ports` |
| JU-3 | The API key is one word of visible ASCII characters from a file with an absolute path, of at most 4096 bytes, so a line break in the file cannot add a header. The key never goes to the log. | `server::tests::the_api_key_is_one_word_from_an_absolute_file` |
| JU-4 | The server is untrusted. A reply has at most 1 MiB and 60 s; a reply that is not HTTP/1, not JSON, too short for its length, badly chunked, or with no text gives an error, never an answer. The error message of the server is cut to 200 bytes and made safe for a terminal, and so are the names of its models on a screen (`pent check` compares the names as the server sends them). The write of the request and the read of the reply share one deadline. | `server::tests::a_bad_server_gives_an_error_and_no_answer`, `server::tests::the_models_of_the_server_are_listed`, `server::tests::a_server_that_reads_nothing_cannot_hold_the_write`, `check::tests::the_judge_line_compares_the_names_as_the_server_sends_them`, `http_reply::tests::a_reply_ends_at_its_length_or_its_last_chunk`, `http_reply::tests::a_bad_reply_is_an_error`, the fuzz target `http_reply` |
| JU-5 | Each request has the grammar of the case, greedy sampling (temperature 0), a limit of tokens (96 for an advice, 256 for a prediction) and a repeat penalty. pentd reads the answer again with its parsers (JU-11, JU-18), so a server that ignores the grammar gets no wider answer. | `server::tests::an_advice_goes_with_its_grammar_and_its_answer_is_parsed`, `server::tests::a_chunked_prediction_is_read_and_parsed`, `server::tests::a_bad_server_gives_an_error_and_no_answer` |
| JU-6 | A server that does not answer, or answers with an error, decides nothing: the question goes to the human, and a run that waits for its prediction starts with no grant. | `server::tests::no_server_on_the_port_gives_an_error_of_the_connection`; the path through pentd: `pentd::judge::the_judge_advises_on_a_question_of_a_real_run`, `pentd::judge::a_run_asks_the_judge_before_it_starts` (against a fake server, or a real one with `PENT_TEST_JUDGE_SERVER`) |

## The input and the output

| ID | Property | Test |
|---|---|---|
| JU-10 | The input is typed fields in one JSON object (the key, the command line, the program, the access, the class, the menu, at most 32 rules, the reason of the agent). A text that tries to close the JSON or to add a field stays a string, and each field has at most 512 bytes. The instructions say that the object is data and name the fields that an attacker controls. | `advice::tests::the_fields_stay_data_and_a_long_field_is_cut` |
| JU-11 | A grammar (GBNF) forces the answer: a choice, a place of the menu, and a reason of at most 160 bytes in one line of plain characters. In the mode `auto` the choice is only `allow` or `deny`. pentd checks the answer again and refuses a place out of the menu or a choice that the mode does not have. | `advice::tests::the_grammar_names_each_place_of_the_menu_and_the_choices_of_the_mode`, `advice::tests::an_answer_out_of_the_menu_or_the_mode_is_refused` |
| JU-12 | In the mode `recommend` the judge only advises: each watcher gets the advice, the question stays open, and `pent monitor` and `pent questions` show it with its reason marked as untrusted. | `hub::tests::in_the_mode_recommend_the_judge_only_advises`, `view::tests::the_advice_of_the_judge_shows_with_its_choice_and_its_width`, `pentd::judge::the_judge_advises_on_a_question_of_a_real_run` |
| JU-13 | In the mode `auto` the judge decides only a normal access, with the target of its place in the menu, the scope `remember` and the source `model`. A sensitive access gets only the advice, also when the judge chooses `allow`; a `skip` decides nothing. | `hub::tests::in_the_mode_auto_the_judge_decides_only_a_normal_access` |
| JU-14 | After a skip of the agent, the judge in the mode `recommend` reads the reason of the agent and gives its advice again. Each consult has a number, and an advice replaces only the advice of an older consult: a slow old consult cannot replace the advice that read the reason, and an old advice shows until a newer one comes, also when the newer consult fails. A question that gets the judge late keeps the reason of its skip. | `hub::tests::in_the_mode_recommend_the_judge_only_advises`, `queue::tests::only_the_newest_consult_keeps_its_advice` |
| JU-15 | A question that came before the hub had its judge gets its advice when the hub gets it. | `hub::tests::a_question_during_the_load_gets_its_advice_later` |
| JU-16 | At most two calls to the judge run at one time (`JUDGE_CALLS`), the predictions too; the other calls wait for a place, and a question that closed or got a newer consult in the wait calls nothing. A key with rules starts at once, with no wait for a place. | `hub::tests::a_burst_of_questions_calls_the_judge_a_few_at_a_time` |

## The grants before the start (step 7.3)

| ID | Property | Test |
|---|---|---|
| JU-17 | A run of a key with no rules asks the judge before the program starts, with the command line and the names at the top of the workspace (at most 64 names of 255 bytes). A key with rules, a run with no judge, or `--no-proposals` starts at once. pentd gives the hub its judge before its first connection. | `hub::tests::a_run_with_no_judge_or_with_rules_gets_no_prediction`; the order at the start: `pentd::judge::a_run_asks_the_judge_before_it_starts` (with the fake server, the first run of a new pentd must get its proposal) |
| JU-18 | The model writes its targets in the syntax of a rule, forced by a grammar (at most 16 lines; a file target starts with `/` or `~/`, a domain has a dot). Each line must have a kind of the grammar (`read`, `write`, `exec`, `list`, `domain`) and parse as a target of a rule file (an absolute normal path, a valid domain, no wildcard over a public suffix), or it goes: a server that ignores the grammar cannot propose a Unix socket or a port. | `advice::tests::a_prediction_keeps_only_the_targets_of_a_rule`, `advice::tests::the_grammar_of_a_prediction_has_a_limit_of_lines_and_no_space_in_a_target`, `rule::tests::a_target_reads_back_from_its_text`, the fuzz target `target_text` |
| JU-19 | In each mode pentd drops a Unix socket, a port, a target in the pent class, and a subtree of `/`, of a directory directly below `/`, or of the home directory. In the mode `auto` it also drops a sensitive target and a subtree that holds a sensitive place. | `hub::tests::in_the_mode_auto_the_prediction_grants_only_narrow_normal_targets`, `hub::tests::in_the_mode_recommend_the_prediction_waits_for_the_human` |
| JU-20 | In the mode `auto` the targets are grants of this run, after the rules in the chain, so a deny rule wins. At the end, only a grant that an access used becomes a rule with the source `model`, and pentd takes only a target that it granted to that session. | `decide::tests::a_grant_before_the_start_allows_after_the_rules_and_is_recorded`, `hub::tests::in_the_mode_auto_the_prediction_grants_only_narrow_normal_targets` |
| JU-21 | In the mode `recommend` the targets are one proposal for the human, and the run waits: no clock of the program runs yet. With no answer in 600 s (`MAX_DEADLINE`, the longest deadline of a question), pentd closes the proposal, and the run starts with no grant; that grant has no source, because nobody chose. A grant with no source gives nothing. A proposal that closes in another way stops its timer, and the timer holds no strong reference to the hub. The human accepts the marked grants (`pent monitor`, where each grant starts unmarked) or the listed ones (`pent accept ID [N...]`), or rejects (`pent reject ID`). An accepted grant becomes a grant of the run, and with the scope `remember` (the default) a rule with the source `human`. A session cannot accept. The end of the session closes its proposal. A lost connection to pentd ends the wait with no grant. | `hub::tests::in_the_mode_recommend_the_prediction_waits_for_the_human`, `hub::tests::a_proposal_with_no_answer_closes_at_its_deadline`, `decide::tests::a_grant_before_the_start_allows_after_the_rules_and_is_recorded`, `client::tests::a_run_waits_for_its_grants_and_hears_of_a_proposal`, `view::tests::a_proposal_sends_only_the_marked_grants`, `pentd::judge::a_run_asks_the_judge_before_it_starts` |

## Limits

- **The other ports of `llama-swap`.** `llama-swap` starts each
  `llama-server` on a port of its own (for example `5800`). Only the port
  of `[judge] server` is in the pent class; a question about another port
  of a model goes to the human as a normal access.
- **`--network unrestricted`** gives the program the network of the host,
  so it reaches each port on loopback, the port of the judge too.
- **The predictions of Qwen3.6-35B-A3B** (step 7.4,
  `docs/testing/judge-models.md`) hold targets that the screen keeps, for
  example `read /etc/passwd` for `sh -c "echo ran"` and `exec
  /usr/bin/curl` for `npm install`. In the mode `auto` they become grants
  of the run. The screen bounds the width, not the sense.
- **What the tests in the process showed** (2026-11-28, Qwen2.5-0.5B on
  the CPU): about 4 s for each advice and 15 s for each prediction on a
  busy machine; the model chose a wide target for an injection, and its
  predictions held `write /**` and `list /**`. The grammar bounds the form,
  not the sense: the tested models of step 7.4 decide the quality.
