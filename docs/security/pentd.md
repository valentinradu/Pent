# pentd

Status: the branch `next`, steps 2.1 to 2.5 of `PLAN.md` (2026-11-23), and steps 8.2 (2026-12-01) and 8.4 (2026-12-06), and step 9.1 (2026-12-06).
This report lists the security properties of the daemon, its socket, its
lock, its queue, its notification hook, the clients of the CLI, the event
stream and `pent monitor`, the test of each property, and the properties
that later steps must add.

pentd has the queue of questions, and it writes the rules. `pent run`
holds pentd for the whole run, starts it when no pentd runs, and asks it a
question for each access that no rule, flag or answer decides. A failure of pentd does not stop a run.

## Scope

- `crates/pent/src/daemon/`: the server (`server.rs`), the shared state
  and the roles (`hub.rs`), the queue (`queue.rs`), the notification hook
  (`notify.rs`), the refusals of each session (`denials.rs`), the session of
  `pent run` (`client.rs`), the request of a command of the CLI (`call.rs`)
  and the line reader (`mod.rs`).
- `crates/pent/src/monitor/`: `pent monitor` (the model, the view, the
  loop, and the groups of the questions in `group.rs`, step 8.2).
- `crates/pent/src/commands/answer.rs` (`pent allow`, `pent deny`,
  `pent questions`, `pent denials`) and `crates/pent/src/commands/rules.rs`
  (`pent rules list`, `show`, `forget`).
- `[notify]` in `crates/pent-settings/src/lib.rs` (`NotifySettings`).
- `crates/pent-settings/src/runtime.rs`: the runtime directory.
- `packaging/systemd/pentd.socket` and `pentd.service`.

## Threat model

pentd will decide what each sandboxed program can do. Thus:

- Only the user may talk to pentd. Another user of the machine must not
  reach the socket, and pentd must refuse a peer with another user ID.
- The sandboxed program must not reach the socket. It could send an answer
  for its own question.
- Two pentd processes must never serve at the same time, and a pentd must
  not remove a file that is not its own socket.
- A client with a bug, or a process of the user, must not make pentd use
  memory without a limit or stop.
- The notification hook runs a command outside the sandbox. Only the user
  may choose it.
- An answer must not be wider than its question, must not resolve a
  sensitive question that it did not name, and must not come from `pent run`
  itself.
- A session must not put a refusal in the list of another session, and it
  must not read the questions or the refusals of other runs.
- The clients of the CLI and `pent monitor` print paths, names and command
  lines that the program chose. That text must not reach the terminal as a
  control sequence.
- A flood of events must not close the connection of a monitor, make pentd
  grow without a limit, or hide a refusal. A lost event must not be
  silent.

## How to run the tests

```bash
cargo test -p pent --test pentd
cargo test -p pent daemon::
cargo test -p pent commands::
cargo test -p pent monitor::
cargo test -p pent-settings runtime
```

Each test that starts `pent` sets `XDG_RUNTIME_DIR` to its own short
directory in `/tmp` (`common::runtime_dir`, also in `TestEnv` and `Xdg`),
because the path of a Unix socket has at most 107 bytes. Thus no test holds
or starts the pentd of the user. `PENTD_LINGER_MS=200` makes pentd stop
soon after the last hold.

## The properties

| ID | Property | Test |
|---|---|---|
| PD-1 | The sandbox (`resolv.conf`) and pentd use the same runtime directory, `RuntimeDir`. It is `$XDG_RUNTIME_DIR/pent` only when the variable, with its links resolved, is below a directory that the sandbox covers (`/tmp`, `/var/tmp`, `/run`, `/var/run`) and has no `..` component. Else it is `/tmp/pent-<uid>`. A `XDG_RUNTIME_DIR` in another place would be visible in the sandbox, and `SO_PEERCRED` does not stop the program, which has the same user ID. A test in `pent-sandbox` keeps the list of hidden roots equal to `PRIVATE_DIRS`. Pent creates the directory with the mode `0700` and refuses a link, a directory of another user and a directory that gives access to another user. | `runtime::tests::the_directory_follows_xdg_runtime_dir_or_has_a_fixed_fallback`, `a_runtime_dir_that_the_sandbox_does_not_hide_is_not_used`, `ensure_makes_a_private_directory_and_refuses_an_open_one`, `linux::tests::test_hidden_roots_are_the_private_dirs` |
| PD-2 | The socket has the mode `0600` and the lock `0600`, in the directory with the mode `0700`. | `a_foreground_pentd_has_a_private_socket_and_stops_on_a_signal` |
| PD-3 | pentd closes the connection of a peer with another user ID (`SO_PEERCRED`). | `server::tests::only_the_same_user_may_talk_to_pentd` (the decision only: a test cannot make a peer of another user without privilege) |
| PD-4 | One pentd for each user: pentd takes `flock` on `pentd.lock` before it touches the socket. A second `pent daemon` fails with the PID of the first. A spawned pentd and the pentd of systemd wait up to 5 s for the lock, because the holder can stop in that time. A spawned pentd that does not get the lock stops with success. | `two_starts_at_the_same_time_give_one_pentd`, `two_spawned_starts_give_one_server_and_the_second_stops_in_silence`, `an_activated_pentd_waits_for_the_lock_of_a_pentd_that_stops` |
| PD-5 | Only the holder of the lock removes a socket at the path, and only after a connection to it fails, so it removes only a stale socket. systemd can listen at the path before its pentd holds the lock: then `pent daemon` fails with a message, and a spawned pentd stops in silence. A file that is not a socket stops pentd, and pentd does not change it. | `a_stale_socket_of_a_killed_pentd_is_replaced`, `pentd_does_not_take_a_socket_where_another_process_listens`, `a_file_at_the_socket_path_stops_pentd_and_stays`, `server::tests::bind_refuses_a_file_that_is_not_a_socket` |
| PD-6 | Each live connection keeps pentd alive, from the accept on, so pentd never stops between the accept and the first message. A spawned pentd stops after the linger time when the last connection ends and no question is open, and also when nobody connects. A crash of a holder ends its connection. The tests fail when pentd does not count the connections. A connection that opens and closes between two looks of the loop still starts the linger time again: `Activity` counts the opened connections, because the channel can merge the two changes. | `a_spawned_pentd_stops_after_the_last_hold`, `a_crash_of_a_holder_ends_its_hold`, `a_new_connection_keeps_pentd_alive_before_its_first_message`, `server::tests::a_merged_connection_starts_the_idle_time_again` |
| PD-7 | `pent daemon` in the foreground and the systemd unit hold themselves. pentd keeps a socket from systemd (`LISTEN_FDS`) and does not remove it. When pentd stops, it removes the path only when the socket there is still its own (the same device and inode), so it never removes a socket that another process put there. pentd sets `FD_CLOEXEC` on the socket from systemd, so no child of pentd (the notification hook) gets the listening socket. pentd does not change its environment: the runtime has more than one thread, and a change of the environment then is not safe. A child sees `LISTEN_PID` with the PID of pentd, so it ignores the variables. | `a_foreground_pentd_has_a_private_socket_and_stops_on_a_signal`, `a_socket_from_systemd_is_served_and_kept`, `pentd_does_not_remove_a_socket_that_another_process_put_at_its_path` |
| PD-8 | The reader of pentd stops at 64 KiB without a newline, and pentd closes a connection with a line that is too long or not valid. | `a_long_line_or_a_bad_line_closes_the_connection`, `daemon::tests::the_reader_stops_a_line_with_no_newline_at_the_limit` |
| PD-9 | `pent run` starts pentd when no pentd runs, and it holds the same pentd for the whole run. The session connects in the background, so the program starts at once; a question before the connection waits inside its deadline. The started pentd has no terminal and its own process group, so a Ctrl-C of the run does not stop it. When that pentd stops before a connection works, the client stops at once, so the run does not wait 3 s for a pentd that cannot start. | `pent_run_starts_pentd_and_holds_it_for_the_run`, `pent_run_does_not_wait_for_a_pentd_that_cannot_start` |
| PD-10 | The sandboxed program cannot see the socket of pentd or its directory, also when a flag or a profile names a parent of the runtime directory (for example `/run/user/<uid>`) and the sandbox binds it back: the child covers the runtime directory of pent with an empty tmpfs, always. The supervisor of Unix sockets never takes a path inside the runtime directory from a profile, so no profile can give the program `pentd.sock` through a connection on the host. | `the_program_cannot_see_the_socket_of_pentd`, `a_flag_that_names_a_parent_does_not_bring_back_the_socket_of_pentd`, `linux_unixconn::tests::the_policy_never_takes_a_socket_in_the_files_of_pent`, and for `/run/user/<uid>` `security_linux_sandbox::test_runtime_dir_masked` |
| PD-11 | After a failed `accept(2)`, for example at the limit of file descriptors, pentd pauses 100 ms, so the loop does not spin. | `pentd_does_not_spin_at_the_limit_of_file_descriptors` |
| PD-12 | `pent run` makes the runtime directory before the sandbox starts, and the sandbox then computes its masks, so the mask of PD-10 covers the directory also when no pentd runs yet. A pentd that starts after the sandbox puts its socket under the mask. A runtime directory that appears after the start cannot happen. A directory that `RuntimeDir::ensure` refuses gets no mask, but pentd refuses it too, so no socket appears there. The error names `chmod 700` for a directory of the user with a wider mode. | `runtime::tests::ensure_makes_a_private_directory_and_refuses_an_open_one`. Until step 9.1 the end-to-end test `a_runtime_directory_that_appears_after_the_start_stays_hidden` ran under `pent watch`, which held no pentd. |

## The queue

| ID | Property | Test |
|---|---|---|
| QU-1 | pentd gives each question its code, and the session and the key of the connection that asked. The values in the `Ask` do not count. The same access of the same session is one question. The queue keeps the order of the asks. | `queue::tests::pentd_gives_the_number_the_session_and_the_key`, `an_answer_reaches_the_session_the_watcher_and_the_rule_file` |
| QU-2 | The first `Hold` gives the role of a connection. A session (`Hold::Run`) may ask and send events, and it may not answer (also its own question) or watch (the questions of other runs). Another connection may answer and watch, and may not ask. A hold is only the first message: a later hold gets `not_permitted`, so a watcher never becomes a session. CC-1 has the messages of step 2.4. | `pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role` |
| QU-3 | pentd checks each answer: the question is open, the `MenuIndex` is in its menu, the source is the human, and the target has the kind of the access and covers it, so a faulty menu cannot turn a read question into a wide write rule. pentd itself asks the server of the advisor and takes its answers, so no client on the socket may answer as the model. A refused answer leaves the question open. | `queue::tests::an_answer_is_checked`, `a_target_must_have_the_kind_of_the_access_and_cover_it`, `pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role` |
| QU-4 | An answer resolves each open question of the same key that its target covers with the same kind: with the scope `remember` in each session, with the scope `run` only in the session of the question. The verdict carries the target, so each session applies the same width. | `queue::tests::a_wide_answer_resolves_each_question_inside_its_width`, `the_scope_decides_which_sessions_share_the_answer`, `a_deny_does_not_resolve_a_question_with_another_kind`, `one_wide_answer_resolves_each_question_inside_its_width` |
| QU-5 | A sensitive question takes only its exact target. pentd computes that target from the access, not from the menu of the session, so a faulty menu with a wider entry does not help. A wider answer to another question never resolves a sensitive question either. | `queue::tests::a_wide_answer_does_not_resolve_a_sensitive_question`, `a_sensitive_question_takes_only_its_exact_target_whatever_its_menu` |
| QU-6 | pentd is the only writer of the rules. An answer with the scope `remember` becomes a rule in the file of the key, in the place of an old rule for the same target. The scope `run` writes nothing. One answer at a time goes from the queue to the file, outside the threads of the runtime, so the file gets the answers in the order of the queue. pentd writes the rule before it resolves any question. When the write fails, the answer holds only for the run of the question, as `run` does: the questions of other runs stay open, and the client that answered gets `rule_not_kept` before the verdicts, also when it watches. A question that comes during the write is resolved too. | `an_answer_reaches_the_session_the_watcher_and_the_rule_file`, `pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role`, `a_rule_that_pentd_cannot_write_gives_a_verdict_for_this_run_and_an_error`, `queue::tests::a_failed_write_resolves_only_the_session_of_the_question`, `a_question_that_comes_during_the_write_is_resolved_too` |
| QU-7 | Each question has a deadline in `pent run`: 120 s for a file, a Unix socket and a port, 20 s for the proxy, 4 s for DNS. At the deadline the access gets the error of a refusal, and not before. The question stays open in pentd. | `client::tests::each_deadline_gives_a_refusal_at_its_time_and_not_before` |
| QU-8 | A late answer with the scope `remember` becomes a rule. An open question of an ended session keeps pentd alive for at most 5 minutes, so the answer has time to come. Then pentd drops it and tells each watcher with `gone`, so `pent monitor` does not keep it on the screen. | `queue::tests::a_question_of_an_ended_session_stays_for_a_late_answer_then_goes`, `a_late_answer_becomes_a_rule_and_the_open_question_keeps_pentd_alive`, `hub::tests::each_watcher_learns_that_an_old_orphan_is_gone` |
| QU-9 | When pentd fails or refuses a question, each waiting access gets the error of a refusal at once, and so does each later question. | `client::tests::a_failure_of_pentd_refuses_at_once`, `a_rejected_ask_is_a_refusal` |
| QU-10 | Two asks of one access in one session get one number and one verdict. Only the first caller of a request reads `/proc`, so the ask that comes first to pentd can have no context. When an open question has no context and a later ask of the same access has one, the question takes that context, and each watcher gets the question again with the same number. The monitor puts it in the place of the old one. A later context never replaces a context. The line must fit, so pentd removes the context again when the question is too long with it (QU-11). | `client::tests::a_verdict_answers_each_ask_of_the_same_question`, `queue::tests::an_open_question_with_no_context_takes_the_context_of_a_later_ask`, `hub::tests::an_open_question_takes_a_later_context_and_the_watchers_get_it` |
| QU-11 | The order of the numbers stays true. pentd sends one number or one refusal for each ask, in order. A question that is too long for one line (pentd adds the number and the key) gets `too_long`, and pentd does not queue it. An ask that the client cannot encode fails alone, and the connection stays. | `a_question_too_long_for_one_line_is_refused_and_the_numbers_stay_true`, `client::tests::an_ask_that_cannot_be_one_line_fails_alone`, `a_refusal_with_a_number_does_not_take_the_place_of_a_number` |
| QU-12 | Each connection has an outbox of 256 batches. pentd closes a client that does not read, so it does not grow without a limit and never drops a message in silence. A reply with a list (`questions`, `denials`, the first questions of `watch`) and the verdicts of one answer for one connection are one batch, so a long list or a wide answer does not fill the outbox. pentd encodes each message one time. A watcher that closes its side gets the end of the connection. | `pentd_closes_a_watcher_that_does_not_read`, `a_watcher_that_closes_its_side_gets_the_end_of_the_connection`, `a_list_longer_than_the_outbox_reaches_the_client_whole`, `a_wide_answer_for_more_questions_than_the_outbox_reaches_each_one` |
| QU-13 | The client forgets the replies of the questions whose deadline passed, so a long run with many unanswered questions does not grow. | `client::tests::the_replies_of_expired_questions_go` |
| QU-14 | One run has at most 1024 open questions; a new one gets `too_many`, and the access gets the error of a refusal. An index finds the same access again without a scan of the queue. | `queue::tests::one_session_has_at_most_the_limit_of_open_questions` |
| QU-15 | A connection is one watcher: a second `Watch` changes nothing, and a watcher that answers gets each verdict one time. | `a_watcher_that_answers_gets_one_verdict_and_a_second_watch_changes_nothing` |
| QU-16 | pentd computes the class and the menu of each question itself, with the classes of the user (the home directory and the directories of pent, also when the XDG variables move them). It ignores the class and the menu of the `Ask`, so a faulty session cannot make a sensitive access look normal or offer a wide target for it. pentd classifies each path also with its links resolved, and it knows the home directory and the directories of pent in both forms; the strictest class and the shortest menu win, so another name of the same file (`/home` as a link to `/var/home`, `/var/run` for `/run`) does not escape a class. An access in the pent class gets `no_answer`, and so does each access when pentd does not know the home directory. A run with another home directory (`pent run --env HOME=...`, the home of its FUSE area) sends it in its hold, and pentd classifies each question of that run with both homes; the strictest class wins, so the field can only make a class stricter. A run with the real home sends no `home`, so its hold has the form that a pentd of before the field takes too. pentd builds the classes of such a session one time, at the hold. `pent run` builds its own classes with both homes too. | `pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session`, `hub::tests::a_session_classifies_with_its_own_home_too`, `hub::tests::a_session_gets_its_classes_at_the_hold`, `run::tests::the_hold_names_only_another_home`, `run::tests::the_classes_of_a_run_guard_both_homes`, `classes::tests::each_name_of_a_credential_is_sensitive`, `each_name_of_a_file_of_pent_is_in_the_pent_class`, `a_normal_file_gets_the_shortest_menu_of_each_name_of_the_home` |
| QU-17 | The same property as PR-14 ([protocol.md](protocol.md)), which keeps the claim: the code of a session and of a question. | `random::tests::a_fresh_number_is_in_the_range_and_not_taken`, `a_taken_number_is_never_given`, `protocol::tests::a_code_has_six_characters_and_survives_a_round_trip`, `pent_deny_with_a_bad_width_fails_and_the_question_stays` |
| QU-18 | An answer with `remember here` (step 8.4) writes the rule with the workspace that the run of the question sent in its hold, never a workspace of the answerer. A run with no workspace (or one that pentd forgot) keeps no rule: the answerer gets `rule_not_kept`, and the verdicts have the scope `run`. The answer resolves only the questions of the same run, as `this run`, so a run in another workspace never gets it. A new rule replaces only a rule of the same target and the same workspace, so a rule of one workspace never removes the rule of another one or the rule of each workspace. The monitor shows the workspace before the answer, or says that the run has none. The message of the end of a run keeps its workspace, because pentd knows the workspace until the log of the run expires. | `pentd::queue::remember_here_writes_the_workspace_of_the_run`, `queue::tests::remember_here_resolves_only_the_same_run`, `view::tests::remember_here_names_the_workspace_of_the_run`, `hub::tests::the_end_of_a_session_keeps_its_workspace` |

## The notification hook

| ID | Property | Test |
|---|---|---|
| NH-1 | Only `[notify] command` of the global `pent.toml` sets the hook. Pent has no settings file in a workspace, so the program cannot choose a command that runs outside the sandbox. The command is a program and its arguments, with no shell, and the program cannot be empty. | `tests::the_notify_command_is_a_program_and_its_arguments` (in `pent-settings`) |
| NH-2 | One burst of new questions gives one run, after a window of 500 ms, with the number of open questions in `PENT_PENDING` and the environment of pentd. The same access asked again is no new question. | `one_burst_gives_one_run_with_the_number_of_open_questions` |
| NH-3 | pentd does not start the command again while it runs. A question that comes meanwhile gives one more run after it. A command that does not end blocks the next run for at most 5 minutes; pentd does not stop it. | `questions_during_a_run_give_one_more_run_after_it` |
| NH-4 | Without a command, or with a settings file that is not valid, pentd runs nothing and goes on. pentd reads the settings at each burst, so a new command applies without a restart. | `no_command_gives_no_run_and_a_new_command_applies_at_once` |
| NH-5 | The hook does not get the listening socket from systemd (`FD_CLOEXEC`, PD-7). | `the_hook_does_not_get_the_socket_from_systemd` |

## The clients of the CLI

| ID | Property | Test |
|---|---|---|
| CC-1 | Only a session sends events, and pentd puts the number of that session in each event, so a session cannot put a refusal in the list of another session. A session may not send `questions`, `denials` or `forget`: it gets `not_permitted`. | `only_a_session_sends_events_and_a_session_cannot_read_or_forget`, `denials::tests::only_a_refusal_is_kept_with_the_number_of_its_session` |
| CC-2 | pentd keeps only the refusals (a deny of a flag, a rule or an answer, a deadline, a hidden file), in memory, with limits: at most 128 for each session (a new one pushes out the oldest), the refusals of an ended session for 5 minutes, and at most 64 ended sessions. A refusal that cannot go on one line with its key is not kept. An unknown session gives `unknown_session`. | `denials::tests::a_session_keeps_its_newest_refusals`, `an_ended_session_stays_for_its_time`, `the_oldest_ended_session_goes_above_the_limit`, `an_unknown_session_gives_none_and_keeps_nothing`, `pent_denials_shows_the_refusals_of_each_session` |
| CC-3 | `pent allow ID` and `pent deny ID` send an answer of the human with the place in the menu (`--width N`, default 0, the exact target) and the scope (`--remember`, default `run`). pentd checks it as each answer (QU-3). A refused answer stops the command with the reason, and the question stays open. | `pent_questions_and_pent_allow_answer_with_a_width_and_a_rule`, `pent_deny_with_a_bad_width_fails_and_the_question_stays` |
| CC-4 | A client that waits for the verdict of its answer always gets an end: pentd sends `rule_not_kept` before the verdicts. When the question went during the write of the rule, the client gets a verdict when pentd kept the rule, and `unknown_question` when nothing holds, so `pent allow` never reports a failure for a rule that is in the file. Each read of a client of the CLI waits at most 10 s (`PENT_REPLY_WAIT_MS` sets another limit for the tests). | `a_rule_that_pentd_cannot_write_gives_a_verdict_for_this_run_and_an_error` (the order), `queue::tests::a_question_that_goes_during_the_write_gets_no_verdict`, `hub::tests::the_client_gets_an_end_when_its_question_went_or_its_rule_was_not_kept`, `a_client_stops_when_pentd_does_not_reply` |
| CC-5 | `pent rules forget` goes through pentd, the only writer of the rules, one write at a time with the answers. The CLI reads the target and the workspace of the rule number in the file and sends them, and pentd removes each rule with that target and that workspace. Thus a change of the file between `show` and `forget` cannot remove another rule. A rule of the same target in another workspace, or with no workspace, stays. `forget KEY` with no number removes each rule of the key. pentd keeps the other rules and the comments, and it creates no file for a key with no rule. When no rule is left, the rule file goes, so `pent rules list` shows no key with 0 rules; the lock file of the key stays, because a removal of a lock that another process holds would break it. See also PR-13 ([protocol.md](protocol.md)). | `pent_rules_forget_goes_through_pentd_and_keeps_the_other_rules`, `a_forget_by_target_removes_only_that_target`, `a_forget_by_number_keeps_the_rules_of_the_other_workspaces`, `rules::tests::a_forget_request_names_the_workspace_of_the_rule`, `store::tests::rules::forget_keeps_the_other_rules_and_removes_an_empty_file`, `store::tests::rules::forget_of_one_rule_keeps_the_other_workspaces` |
| CC-6 | No client of the CLI starts pentd. Without pentd, `pent allow`, `deny`, `questions`, `denials` and `rules forget` stop with an error, and no socket appears. `pent rules list` and `show` read the files and need no pentd. | `each_client_fails_when_no_pentd_runs_and_starts_none` |
| CC-7 | Each text that the program chose (a path, a name, the program) goes through `safe` before it reaches the terminal, so a control character shows as an escape. `pent questions --json` gives JSON, which escapes each control character. | `answer::tests::a_question_shows_its_menu_and_escapes_the_program`, `a_denial_names_what_refused_it`, `rules::tests::a_rule_shows_its_number_target_source_and_date` |

## The event stream

| ID | Property | Test |
|---|---|---|
| ES-1 | pentd keeps the last 256 events of each session, in a list apart from the refusals, so a flood of allowed accesses cannot push a refusal out of `pent denials`. The limits of CC-2 hold for both lists. pentd encodes each event one time and sends that line to the watchers; an event that could not go on one line in a `denial` is not kept. | `denials::tests::the_recent_events_keep_each_kind_and_the_refusals_survive_a_flood`, `the_bound_of_a_denial_line_holds_for_the_longest_key`, `an_event_too_long_for_a_denial_line_is_not_kept` |
| ES-2 | `watch` gives the sessions, the open questions and the recent events in one batch. pentd first sends the waiting events to the other watchers, so a new watcher gets each event one time. | `hub::tests::a_new_watcher_gets_the_sessions_the_questions_and_the_recent_events` |
| ES-3 | New events go to each watcher every 200 ms, in one batch. pentd sends the batch only to an outbox with more than 64 free places, so the events never close a connection and leave room for the questions and the verdicts, which pentd never drops. A watcher that gets no batch keeps a count, and its next batch starts with `events_dropped`. | `hub::tests::a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss` |
| ES-4 | Each watcher gets the start and the end of each session (`session`, with its code, key and command). The end comes after the last events of the run. | `hub::tests::a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss` |
| ES-5 | At most 4096 events wait between two flushes; pentd counts the others as dropped for each watcher. | No test. |

## pent monitor

| ID | Property | Test |
|---|---|---|
| MO-1 | `pent monitor` needs a terminal, and it never starts pentd: without pentd it stops with an error, and no socket appears. | `pent_monitor_needs_a_terminal_and_a_running_pentd` |
| MO-2 | An answer of the monitor is an answer of the human with the selected place in the menu and the selected scope (`this run` by default). pentd checks it as each answer (QU-3, QU-16). A sensitive question has only its exact target in its menu. The details show how many open questions an allow and a deny would resolve, with the rule of pentd (`queue::Resolving`), so the count matches what pentd does. A question that pentd drops (`gone`) or does not know (`unknown_question`) leaves the screen. | `model::tests::an_answer_names_the_selected_width_and_scope`, `a_sensitive_question_keeps_its_exact_target`, `the_cover_count_follows_the_width`, `a_gone_or_unknown_question_leaves_the_screen`, `hub::tests::a_watcher_that_answers_gets_rule_not_kept_before_the_verdicts`, `pent_monitor_answers_with_a_width_and_shows_the_new_rule` |
| MO-3 | Each text that a program chose (a path, a name, a command line, the program) goes through `safe` before it reaches the screen. The log of pent is off in the monitor, so no log line breaks the screen. | `view::tests::the_questions_show_by_key_with_the_menu_of_the_selected_one`, `the_events_tab_names_each_loss_and_escapes_the_program` |
| MO-4 | The monitor shows each loss of events (ES-3), and a sensitive question shows its warning in the list and in the details. | `view::tests::the_events_tab_names_each_loss_and_escapes_the_program`, `a_sensitive_question_shows_its_warning_in_the_details` |
| MO-5 | The rules tab reads the rule files, as `pent rules show`, when it opens and after each answer with `remember` or `remember here`. Each rule of a workspace shows its workspace (`rule_text`). A file that pent cannot read shows its error, and the other keys stay. The tab does not change a rule. | `model::tests::the_rules_tab_loads_the_rules_when_it_opens_and_after_a_kept_answer`, `rules::tests::a_rule_shows_its_number_target_source_and_date`, `tests::the_rules_of_each_key_load_and_a_bad_file_keeps_its_error`, `pent_monitor_answers_with_a_width_and_shows_the_new_rule` |
| MO-6 | A terminal of any size, also 1 x 1, does not make the monitor panic. | `view::tests::a_small_terminal_does_not_panic` |
| MO-7 | Fixed rules make the groups of the open questions (step 8.2); no model makes or suggests a group. The rules, in order: one tool place (`tool_root`), one directory or the directories of one parent, one base domain (`psl`), one program. A group never holds a sensitive question, and the questions of its rule have one key and one session. The target of a group stays inside the part of its rule (the root of the tool place, the directory, the base domain), so a wider entry of a menu cannot pull the questions of other tools into a group with the title of one. The monitor makes the groups again only when the questions, the scope or the home change. | `group::tests::a_tool_place_is_one_group_with_the_narrowest_common_width`, `a_tree_groups_one_directory_or_the_directories_of_one_parent`, `a_tree_of_two_directories_takes_their_parent`, `a_base_domain_is_one_group_with_the_narrowest_wildcard`, `a_group_never_holds_a_sensitive_question_or_two_kinds_or_two_keys`, `the_target_of_a_tool_place_stays_below_its_root` |
| MO-8 | A group answer (`A`, `D`) is ordinary answers of the human, so pentd checks each one (QU-3, QU-16), and the protocol has no new message. A group of a tool place, a tree or a domain sends one answer to the first question that its rule found, with the narrowest place of its menu that resolves each question of the group by the rule of pentd (`queue::Resolving`): the menu of pentd limits the width, so a group never makes a width that a single answer cannot make. A group of a program sends an exact answer for each question. The group takes each open question that its target resolves with the selected scope, also the questions of other runs with `remember`, so the screen, the details and the status show each question that the answer decides. When the target resolves the questions of an earlier group (a deeper directory), that group joins the new group. When the target resolves only a part of an earlier group, the monitor makes no group with that target. | `model::tests::a_group_answer_sends_one_answer_with_the_target_of_the_group`, `group::tests::a_wider_tree_takes_the_deeper_group_that_its_target_covers`, `a_program_group_answer_sends_an_exact_answer_for_each_question`, `view::tests::a_group_shows_its_title_and_its_questions_below_it` |
| MO-9 | An answer key (`a`, `d`, `A`, `D`) acts only on a question that the human chose (SEC-1). When the selection changes with no key of the human (the selected question goes and the next one takes its place, the first question comes when nothing was selected, or pentd sends the selected question again with other content), the next answer key sends nothing and shows "the selection changed". Enter or `i` confirms the selection and opens its details, and the same answer key again answers. A move from a selection that is not confirmed does not confirm the new selection: the key can come just after the monitor moved the selection by itself. A group answer goes only when the group of the selection (its members and its target) is the one of the last key of the human; else the key shows "the group changed", and the same key again answers. A human who moved from a confirmed question answers at once. | `model::tests::a_key_after_the_selected_question_goes_answers_no_other_question`, `a_selection_that_the_human_did_not_make_needs_a_confirmation`, `a_move_just_after_the_selection_moved_by_itself_confirms_nothing`, `a_group_answer_needs_the_group_of_the_last_key` |
| MO-10 | A group deny decides only the questions that the group shows (SEC-9). A deny of a kind refuses the wider kinds too (RU-2), so the target of a group can resolve open questions of another kind. The monitor checks this with the rule of pentd (`queue::Resolving`) and `Decision::Deny`; when the target resolves a question outside the group, each question of the group gets an exact deny. When an exact deny still resolves a question outside the group (a deny of `read P` refuses `write P`), the key sends nothing and the status says "answer each question". | `model::tests::a_group_deny_decides_only_the_questions_of_the_group` |

The end-to-end test of the monitor runs it on a pseudo-terminal and reads
the screen with the `vt100` crate (a dev-dependency): `ratatui` writes only
the cells that change, so the raw output does not hold whole phrases.

## The limits

- **The same user.** A process of the same user outside the sandbox can
  reach the socket. The design accepts this (section 9): on one user ID,
  nothing can stop such a process from changing pent.
- **systemd and a spawned pentd.** When `pentd.socket` starts while a
  spawned pentd serves, systemd takes the path of the socket. The spawned
  pentd serves its old connections until it stops, and it does not remove
  the socket of systemd (PD-7). The activated pentd waits up to 5 s for the
  lock (PD-4). A spawned pentd that holds the lock longer than that makes
  the activated pentd fail; the next connection starts the unit again.
- **A rule from a hand edit and an open question.** pentd does not check
  the rules before it queues a question: `pent run` asks only when no rule
  answers. A rule that the user adds by hand during a run does not resolve
  a question that is open already.
- **`pent run --no-sandbox`** turns off the filesystem sandbox, so no mask
  hides the runtime directory, and the program can reach `pentd.sock`. The
  user chooses this mode by hand.
- **The events tab of the monitor** shows the last events that fit on the
  screen, from at most 2000 that the monitor keeps. It has no scroll.
- **The refusals are in memory.** A stop or a restart of pentd loses
  them. `pent run` sends its events since step 3.1 (RN-12 in
  [run.md](run.md)); a run without pentd sends none.
- **A session with no refusal** does not show in `pent denials`, and the
  code of a session shows only next to its refusals and in
  `pent questions`. `pent run` does not print its code: pentd does not tell
  a session its code. Step 2.5 or step 6.1 decides the form of that reply.
- **A long run and the restarts of pentd.** The client holds pentd again
  after a lost connection, three times in a row. A connection that lasts
  30 s resets the count, so a long run keeps its hold over each restart. No
  test covers this timing.

## The properties that later steps add

Step 3.1 put the runtime directory in the pent class of `pent run`
(RN-6 in [run.md](run.md)). No later step adds a property to this report
now; [run.md](run.md) lists the properties of the questions of phase 3.
