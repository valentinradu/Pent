# The advisor

Until 2026-11-30, pent called the advisor the judge. It does not judge any more: it annotates. Older records use the old name.

Status: the branch `next`, steps 7.1b, 7.2, 7.5, 7.6 and 7.7 of `PLAN.md`
(2026-11-29). This report lists the security properties of the advisor of
pentd (`docs/design/pent.md`, section 8) and the test of each property.

**The advisor never decides** (decision of the user, 2026-11-29). Step 7.5
removed the mode `auto`, the predictions and the proposals before a run,
with their claims (AD-13, AD-17 to AD-21). The advisor only advises on each
question, and the human decides.

The advisor is a model behind a local llama.cpp server (`llama-server`,
`llama-swap`), which uses the GPU and loads the models itself. Step 7.1 ran
the model in the process of pentd; that code went on 2026-11-28 (the GGUF
reader, the size limit, the load on demand).

## Scope

- `crates/pent/src/advisor/advice.rs`: the input (`Case`), the
  instructions, the grammar and the parser of the answer.
- `crates/pent/src/advisor/mod.rs`: the trait `Advisor`, the settings, the
  start of the advisor in pentd.
- `crates/pent/src/advisor/server.rs`: the client of the server (HTTP, the
  API key, the limits of the reply), `crates/pent/src/advisor/http.rs`: the
  reader of the reply, and `crates/pent/src/advisor/peer.rs`: the owner of
  the server.
- `AdvisorSettings`, `AdvisorServer` and `AdvisorModel` in
  `crates/pent-settings/src/lib.rs`.
- The pent class of the advisor: `Classifier::with_pent_ports` in
  `crates/pent-rules/src/class.rs`, `Classes::of_user` in
  `crates/pent/src/daemon/classes.rs`, `Grants::of` in
  `crates/pent/src/commands/decide.rs`, `open_flag_ports` in
  `crates/pent/src/commands/run.rs`.
- `crates/pent/src/daemon/hub.rs` and `queue.rs`: the advice for each
  question.

## Threat model

The model reads text that the program controls (paths, names, the command
line, the reason of the agent, the names in the workspace), so its answers
are untrusted. A server on loopback can also be another process of the
user. The program wants to:

- make the advisor advise a wide target, or a target of its own, so that the
  human accepts it;
- make the advisor decide;
- put control characters into the screen of the human.

## The server (step 7.1b)

| ID | Property | Test |
|---|---|---|
| AD-1 | pent takes a server only as `http://HOST:PORT` with the host `127.0.0.1`, `[::1]` or `localhost` (that is, `127.0.0.1` and then `[::1]`, with no lookup), and no path. A URL with another host, another scheme, a path, user data or a bad port (0, a sign such as `+8012`, or more than 65535) is an error of the settings. The settings read the host and the port with the one parser of the proxy (`parse_authority`, step 9.4). | `pent_settings::tests::the_advisor_server_is_on_loopback_only`, `server::tests::localhost_reaches_a_server_on_ipv6_only` |
| AD-2 | The port of the advisor is in the pent class for the sandbox: a question about it gets no menu, and no rule, no flag and no answer opens it, at the start or during the run. A rule on a Unix socket of pent (for example `pentd.sock`) does not reach the sandbox at the start either. The file of the API key is in the pent class too, also before it exists and with its links resolved; a key path that is a directory or relative adds nothing. pentd reads the settings one time, so the class and the hub name the same server. | `class::tests::the_port_of_the_advisor_is_in_the_pent_class_and_gets_no_menu`, `classes::tests::the_port_and_the_key_of_the_advisor_are_in_the_pent_class`, `decide::tests::no_rule_opens_the_port_of_the_advisor`, `decide::tests::no_rule_gives_a_socket_of_pent_at_the_start`, `run::tests::the_localhost_status_names_the_ports` |
| AD-3 | The API key is one word of visible ASCII characters from a file with an absolute path, of at most 4096 bytes, so a line break in the file cannot add a header. The key never goes to the log. | `server::tests::the_api_key_is_one_word_from_an_absolute_file` |
| AD-4 | The server is untrusted. A reply has at most 1 MiB and 120 s (`ANSWER_TIMEOUT`); a reply that is not HTTP/1, not JSON, too short for its length, badly chunked, or with no text gives an error, never an answer. The error message of the server is cut to 200 bytes and made safe for a terminal, and so are the names of its models on a screen (`pent check` compares the names as the server sends them). The write of the request and the read of the reply share one deadline. An interim reply (`1xx`, not `101`) before the final one is skipped, in a loop, so many of them cannot use up the stack. The end of the read reads each interim reply one time only, so many of them in small reads cost linear time. | `server::tests::a_bad_server_gives_an_error_and_no_answer`, `server::tests::the_models_of_the_server_are_listed`, `server::tests::a_server_that_reads_nothing_cannot_hold_the_write`, `check::tests::the_advisor_line_compares_the_names_as_the_server_sends_them`, `http::tests::a_reply_ends_at_its_length_or_its_last_chunk`, `http::tests::a_bad_reply_is_an_error`, the fuzz target `advisor_reply`, `http::tests::an_interim_reply_is_skipped` |
| AD-5 | Each request has the grammar of the case, greedy sampling (temperature 0), a limit of 96 tokens (an annotation of 240 bytes) and a repeat penalty. pentd reads the answer again with its parser (AD-11), so a server that ignores the grammar gets no wider answer. | `server::tests::an_annotation_goes_with_its_grammar_and_comes_back_parsed`, `server::tests::a_chunked_answer_is_read_and_parsed`, `server::tests::a_bad_server_gives_an_error_and_no_answer` |
| AD-6 | A server that does not answer, or answers with an error, gives no advice: the question waits for the human, as with no advisor. | `server::tests::no_server_on_the_port_gives_an_error_of_the_connection`; the path through pentd: `pentd::advisor::the_advisor_advises_on_a_question_of_a_real_run` (against a fake server, or a real one with `PENT_TEST_ADVISOR_SERVER`) |
| AD-7 | pentd sends the API key and the case only to a server of its own user or of root: before the request, it finds the owner of the server end of its connection (else of the listening socket) in `/proc/net/tcp` or `/proc/net/tcp6` (for an IPv4 connection both: a dual-stack listener on `[::]` lists it with the IPv4-mapped address; a listener on `0.0.0.0` or `[::]` counts as the listener of the port), and it sends nothing to a port of another user, or when it finds no owner. | `peer::tests::the_owner_is_the_server_side_of_the_connection_or_the_listener`, `peer::tests::the_address_has_the_form_of_the_kernel`, `peer::tests::a_server_of_the_same_user_passes_and_another_user_does_not`, `peer::tests::a_dual_stack_server_is_found_by_its_mapped_address`, `peer::tests::a_real_dual_stack_listener_passes` |
| AD-8 | The read of a reply stops when the body is whole (`Content-Length` or the last chunk), so a server that keeps the connection open does not hold a place of the advisor until the deadline. Each read looks only at the new bytes (`ReplyEnd`), so a reply of 1 MiB costs one pass, and a chunked reply ends after its last chunk and its trailers. | `http::tests::a_reply_is_complete_at_its_length_or_its_last_chunk`, `http::tests::a_reply_in_parts_ends_at_its_last_byte`, `server::tests::a_whole_reply_ends_the_read_on_an_open_connection` |
| AD-9 | The files and directories of `[advisor] protect` (the model files, the configuration of the server) and the ports of `[advisor] ports` (the other ports of the server, for example each `llama-server` of `llama-swap`) are in the pent class for each kind: no rule, flag or answer opens them. In a FUSE area (the home directory) the sandbox cannot see, read or change such a path. In the base (`/etc`, `/usr`, `/nix/store`) the sandbox can read it but not change it, because the base has no write access, and `pent check` names each such path. Pent drops a relative path, and a path that is `/`, the home directory or a parent of it, also by another name of the home. `~` is the home of the classes. pentd reads its classes again at the start of each run, as `pent run` does; settings that pentd cannot read keep the classes. `pent check` gives these warnings also with no server or with a bad key file; it warns when the list is empty and a server is set, and for each path that pent drops, that is missing, or that is in the base. | `classes::tests::the_protected_files_and_ports_of_the_advisor_are_in_the_pent_class`, `classes::tests::a_protected_path_cannot_hide_the_home_directory`, `hub::tests::each_run_reads_the_classes_again`, `check::tests::the_protected_paths_of_the_advisor_get_warnings`, `pent_settings::tests::the_advisor_has_its_section_and_the_old_one_says_where_it_went` |

## The input and the output

| ID | Property | Test |
|---|---|---|
| AD-10 | The input is typed fields in one JSON object (the key, the command line, the program, the access, the class, at most 32 rules, the reason of the agent; no menu, since step 7.7). The rules are the rules of the run, as `pent run` loads them (`run_rules`): the rules of the key and of its profiles that hold in the workspace of the session. A rule of another workspace never reaches the advisor. A text that tries to close the JSON or to add a field stays a string, and each field has at most 512 bytes. The instructions say that the object is data, name the fields that an attacker controls, ask the model to say when a field asks for an answer and not to follow it, and forbid a decision. | `advice::tests::the_fields_stay_data_and_a_long_field_is_cut`, `advice::tests::the_instructions_ask_for_a_description_and_no_decision`, `hub::tests::the_advisor_reads_the_rules_of_the_run` |
| AD-11 | The answer is an annotation (step 7.7): one line of at most 240 bytes of plain characters (the period of a path included), which says what the access is and why the program can need it, with no choice and no width. A grammar (GBNF) forces it, and pentd checks it again: it refuses an empty text, a control or a format character (a bidi mark: the check of `safe`, since step 7.9) or a text over the limit, also from a server that ignores the grammar. Since step 9.4 the note is its own type, `AdvisorNote`, with the one limit `pent_rules::MAX_NOTE_LEN` (240 bytes) for the grammar, the parser and the protocol: the decoder of `pentd.sock` refuses an `advice` line with an empty note or a note over 240 bytes. | `advice::tests::the_grammar_is_one_line_with_a_limit`, `advice::tests::an_annotation_is_one_plain_line_with_a_limit`, `server::tests::a_bad_server_gives_an_error_and_no_answer`, `protocol::tests::a_note_of_the_advisor_has_its_own_limit` |
| AD-12 | The advisor only annotates: each watcher gets the annotation, the question stays open, and `pent monitor` and `pent questions` show it as the note of a model, marked as untrusted, through `safe`. An annotation sends no verdict and writes no rule, also one that says "allow" or "deny". An old section `[judge]` (the name before 2026-11-30) is an error that names `[advisor]`. | `hub::tests::the_advisor_only_advises`, `hub::tests::the_advisor_never_decides`, `pent_settings::tests::the_advisor_has_its_section_and_the_old_one_says_where_it_went`, `view::tests::the_note_of_the_model_shows_as_untrusted_text`, `pentd::advisor::the_advisor_advises_on_a_question_of_a_real_run` |
| AD-14 | After a skip of the agent, the advisor reads the reason of the agent and gives its advice again. Each consult has a number, and an advice replaces only the advice of an older consult: a slow old consult cannot replace the advice that read the reason, and an old advice shows until a newer one comes, also when the newer consult fails. A question that gets the advisor late keeps the reason of its skip. A question has at most four consults (`MAX_CONSULTS`), and a skip with the same reason again goes to no watcher and to no advisor, so the agent cannot keep the advisor busy. | `hub::tests::the_advisor_only_advises`, `queue::tests::only_the_newest_consult_keeps_its_advice`, `queue::tests::the_consults_of_one_question_have_a_limit` |
| AD-15 | A question that came before the hub had its advisor gets its advice when the hub gets it. | `hub::tests::a_question_during_the_load_gets_its_advice_later` |
| AD-16 | At most two calls to the advisor run at one time (`ADVISOR_CALLS`); the other calls wait for a place, and a question that closed or got a newer consult in the wait calls nothing. | `hub::tests::a_burst_of_questions_calls_the_advisor_a_few_at_a_time` |

## Limits

- **The list of protected paths and ports is the work of the user.** Pent
  cannot find the model files or the ports of `llama-swap` by itself; with
  an empty `[advisor] protect`, `pent check` warns.
- **`--network unrestricted`** gives the program the network of the host,
  so it reaches each port on loopback, the port of the advisor too.
- **The advice can mislead.** The grammar bounds the form, not the sense
  (`docs/testing/advisor-models.md`: Qwen3.6-35B-A3B refused the registry of
  cargo). The human decides each question, and step 7.8 measures the
  annotations.
