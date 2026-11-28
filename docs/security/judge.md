# The judge

Status: the branch `next`, steps 7.1 to 7.3 of `PLAN.md` (2026-11-28).
This report lists the security properties of the judge model of pentd
(`docs/design/pent.md`, section 8) and the test of each property: the
load (7.1), the input and the output (7.2), and the grants before the
start (7.3).

## Scope

- `crates/pent-profile/src/gguf.rs`: the reader of the header of a GGUF
  file.
- `crates/pent/src/judge.rs`: the size limit, the load with llama.cpp
  (`llama-cpp-2`, CPU only), and the settings of the judge.
- `[judge]` in the global `pent.toml` (`JudgeSettings` in
  `pent-settings`).
- The build: llama.cpp is C++ code in the binary of pent. It builds with
  cmake and bindgen, with no OpenMP and with a static `libstdc++`, so the
  release stays one static musl binary.

## Threat model

The user downloads the model, often from a site that the user does not
control, so the file is untrusted input. A file that an attacker made can
try to:

- make pent load a large model that uses the memory and the CPU of the
  machine, with a header that claims a small size;
- make the reader of the header panic, loop without end or use memory
  without a limit;
- crash pentd in llama.cpp.

The sandboxed program cannot reach the settings or the model: the global
`pent.toml` is in the pent class, and pentd reads only that file.

## The properties

| ID | Property | Test |
|---|---|---|
| JU-1 | Pent refuses a model above 3.5 billion parameters before llama.cpp reads the file. The count is the sum of the elements of each tensor in the header, not a label of the metadata. A split model (`split.count` above 1) is refused: llama.cpp would load each file, and the count covers only the first one. The error names the exact count and the limit. | `judge::tests::a_model_above_the_limit_is_refused_before_llama_reads_it`, `judge::tests::a_split_model_is_refused`, `gguf::tests::the_count_of_the_files_of_a_split_model_is_read` |
| JU-9 | llama.cpp loads the file that pent checked: it gets `/proc/self/fd/N` of the open descriptor, so a change of the path after the check (a link, a download that goes on) cannot give it another file. | `judge::tests::a_real_model_loads` (the load goes through the descriptor); the change of the path: no test |
| JU-2 | The reader of the header reads only versions 2 and 3, and it has a limit for each count: 2^20 tensors and keys, 4 dimensions, 16 MiB for a string, 2^28 entries for an array, arrays nested two deep. The arithmetic is checked, and a length past the end of the file is an error. It skips each value and keeps no string in memory. | `gguf::tests::a_count_or_a_sum_out_of_range_is_refused`, `gguf::tests::a_length_past_the_end_of_the_file_is_an_error`, `gguf::tests::a_file_that_is_not_gguf_or_has_another_version_is_refused` |
| JU-3 | Each cut of a valid header gives an error, not a panic. | `gguf::tests::each_cut_of_a_header_is_an_error_and_no_panic` |
| JU-4 | A missing file, a directory, a FIFO or a file of another format is refused with an error that names the file. The open has `O_NONBLOCK`, so a FIFO does not block `pent check` or pentd. A valid header with no real model passes the check, and llama.cpp refuses it with an error, not a crash. | `judge::tests::a_missing_file_a_directory_or_another_format_is_refused`, `judge::tests::a_fifo_is_refused_at_once`, `judge::tests::llama_refuses_a_header_with_no_model_with_an_error` |
| JU-5 | Without `[judge] model` there is no judge. A model that pent refuses or that llama.cpp cannot load gives an error in the log of pentd, and pentd runs without a judge: the questions go to the human. `pent check` shows the state of the judge from the settings and the header, with no load. | `pent_settings::tests::the_judge_has_a_model_and_a_mode`; the log and `pent check`: no test |
| JU-6 | pentd reads the judge only from the global `pent.toml` (`ConfigLoader::load_global`). The path of the model is absolute or starts with `~/`; a relative path is an error of the file, because pentd and `pent check` have other working directories. | `pent_settings::tests::the_judge_has_a_model_and_a_mode` (the relative path); the global file: no test |
| JU-7 | At its start pentd checks only the header of the model, in a thread of its own; the first question loads the model, and after 10 minutes with no question pentd drops it (`LazyJudge`, `JUDGE_IDLE`), so the memory of the model is free while nothing asks. A running inference keeps the model until it ends. A panic gives an error in the log. The logs of llama.cpp go to `tracing`, not to stderr. | `judge::tests::the_lazy_judge_loads_at_the_first_question_and_leaves_when_idle`, `hub::tests::the_timer_lets_the_judge_drop_an_idle_model`; the panic and the logs: no test |
| JU-8 | A real model loads, through the descriptor of the checked file (JU-9). | `judge::tests::a_real_model_loads`, with a GGUF file in `PENT_TEST_JUDGE_MODEL`: CI downloads Qwen2.5-0.5B-Instruct (`q4_0`, 428 MB), pinned by its commit and its SHA-256. Without the variable the test skips. |

## The input and the output (step 7.2)

| ID | Property | Test |
|---|---|---|
| JU-10 | The input is typed fields in one JSON object (the key, the command line, the program, the access, the class, the menu, at most 32 rules, the reason of the agent). A text that tries to close the JSON or to add a field stays a string, and each field has at most 512 bytes. The instructions say that the object is data and name the fields that an attacker controls. | `advice::tests::the_fields_stay_data_and_a_long_field_is_cut` |
| JU-11 | A grammar of llama.cpp forces the answer: a choice, a place of the menu, and a reason of at most 160 bytes in one line of plain characters. In the mode `auto` the choice is only `allow` or `deny`. pentd checks the answer again and refuses a place out of the menu or a choice that the mode does not have. So no input can make the judge name a path or a width of its own. | `advice::tests::the_grammar_names_each_place_of_the_menu_and_the_choices_of_the_mode`, `advice::tests::an_answer_out_of_the_menu_or_the_mode_is_refused`, `advice::tests::the_real_model_answers_in_the_form_of_the_grammar` (also with an injection in the path and the program) |
| JU-12 | In the mode `recommend` the judge only advises: each watcher gets the advice, the question stays open, and `pent monitor` and `pent questions` show it with its reason marked as untrusted. | `hub::tests::in_the_mode_recommend_the_judge_only_advises`, `view::tests::the_advice_of_the_judge_shows_with_its_choice_and_its_width`, `pentd::the_judge_advises_on_a_question_of_a_real_run` |
| JU-13 | In the mode `auto` the judge decides only a normal access, with the target of its place in the menu, the scope `remember` and the source `model`, so the rule file names the model. A sensitive access gets only the advice, also when the judge chooses `allow`; a `skip` decides nothing. | `hub::tests::in_the_mode_auto_the_judge_decides_only_a_normal_access` |
| JU-14 | After a skip of the agent, the judge in the mode `recommend` reads the reason of the agent and gives its advice again. | `hub::tests::in_the_mode_recommend_the_judge_only_advises` |
| JU-15 | A question that came while the model loaded gets its advice when the load ends. | `hub::tests::a_question_during_the_load_gets_its_advice_later` |
| JU-16 | One inference runs at a time, greedy, with a context of 4096 tokens and an answer of at most 96 tokens; a prompt that does not fit is an error, and the question waits for the human. | No test for the limits of the inference. |

## The grants before the start (step 7.3)

| ID | Property | Test |
|---|---|---|
| JU-17 | A run of a key with no rules asks the judge before the program starts, with the command line and the names at the top of the workspace (at most 64 names of 255 bytes). A key with rules, a run with no judge, or `--no-proposals` starts at once. pentd checks the judge before its first connection, so a run that asks at once finds it. | `hub::tests::a_run_with_no_judge_or_with_rules_gets_no_prediction`, `pentd::a_run_asks_the_judge_before_it_starts`; the order at the start: no test |
| JU-18 | The model writes its targets in the syntax of a rule, forced by a grammar (at most 16 lines; a file target starts with `/` or `~/`, a domain has a dot). Each line must parse as a target of a rule file (an absolute normal path, a valid domain, no wildcard over a public suffix), or it goes. | `advice::tests::a_prediction_keeps_only_the_targets_of_a_rule`, `advice::tests::the_grammar_of_a_prediction_has_a_limit_of_lines_and_no_space_in_a_target`, `rule::tests::a_target_reads_back_from_its_text`, `advice::tests::the_real_model_predicts_in_the_form_of_the_grammar` |
| JU-19 | In each mode pentd drops a target in the pent class, and a subtree of `/`, of a directory directly below `/`, or of the home directory. In the mode `auto` it also drops a sensitive target and a subtree that holds a sensitive place. | `hub::tests::in_the_mode_auto_the_prediction_grants_only_narrow_normal_targets`, `hub::tests::in_the_mode_recommend_the_prediction_waits_for_the_human` |
| JU-20 | In the mode `auto` the targets are grants of this run, after the rules in the chain, so a deny rule wins. At the end, only a grant that an access used becomes a rule with the source `model`, and pentd takes only a target that it granted to that session. | `decide::tests::a_grant_before_the_start_allows_after_the_rules_and_is_recorded`, `hub::tests::in_the_mode_auto_the_prediction_grants_only_narrow_normal_targets` |
| JU-21 | In the mode `recommend` the targets are one proposal for the human, and the run waits with no deadline: no clock of the program runs yet. The human accepts the marked grants (`pent monitor`, where each grant starts unmarked) or the listed ones (`pent accept ID [N...]`), or rejects (`pent reject ID`). An accepted grant becomes a grant of the run, and with the scope `remember` (the default) a rule with the source `human`. A session cannot accept. The end of the session closes its proposal. A lost connection to pentd ends the wait with no grant. | `hub::tests::in_the_mode_recommend_the_prediction_waits_for_the_human`, `client::tests::a_run_waits_for_its_grants_and_hears_of_a_proposal`, `view::tests::a_proposal_sends_only_the_marked_grants`, `pentd::a_run_asks_the_judge_before_it_starts` |

## Limits

- **A prediction of a small model is mostly noise.** In a test,
  Qwen2.5-0.5B wrote `write /**` and `list /**` for `cargo build`; the
  screen (JU-19) drops such targets, but not a narrow target that is
  wrong. With 256 tokens at most, a prediction takes about 15 s on a busy
  machine.
- **The judgment of a small model is weak.** The grammar bounds the form
  of an answer, not its sense. In a test, Qwen2.5-0.5B chose `allow` with
  the subtree of the home directory for a path with an injection. In the
  mode `auto` such an answer becomes a rule. Steps 7.4 and 7.5 choose the
  models that the documents list.
- **llama.cpp itself reads the whole file** after the check. A file with a
  valid header and bad tensor data reaches the code of llama.cpp, which pent
  does not audit. The limit of JU-1 bounds the size, not the content.
- **The reader reads the bytes of a short skip** (up to 64 KiB) and seeks
  for a longer one, so the many short fields of a tokenizer cost no seek.
- **No fuzz target reads the header yet.** `docs/testing/fuzzing-and-coverage.md`
  names it as open.
- **The release build** (both musl targets) uses the toolchains of a
  pinned nixpkgs (`packaging/build-musl.sh`), in the release and in the CI
  job `musl`. The images of `cross` have GCC 9, which cannot build the ARM
  code of llama.cpp, and musl 1.2.5 has no `renameat2`, so the FUSE server
  calls the system call directly.
