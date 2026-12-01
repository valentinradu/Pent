# Mutation testing

A test suite that always passes proves nothing. Mutation testing measures
how much the suite really checks.

The tool `cargo-mutants` changes the production code in one small way, and
then runs the tests. One change is one **mutant**. For example the tool
removes a call, it turns `<` into `<=`, it makes a condition always true, or
it makes a function return `Ok(())` in place of the real value.

- A mutant is **caught** when at least one test fails. The behaviour has a
  real test.
- A mutant **survives** (the tool writes `MISSED`) when every test passes.
  No test looks at that behaviour.
- A mutant is **unviable** when the changed code does not compile.
- A mutant **times out** when the tests run too long. Such a mutant is not
  measured: it is neither caught nor survived.

A file with many survivors is a file whose tests are decoration.

This document records two runs:

- **The first run** (2026-10-25, the tree at `69cdc99`) took the eleven
  small files where a wrong answer is a security problem: 744 mutants.
  See "The results" below.
- **The second run** (2026-10-25, the tree at `38e1c45`) took the eight
  files that the first run did not reach: 385 mutants. See "The second
  run" below.

## devkit mutate (since step 7.9b)

Since step 7.9b, devkit (the tools of `rust-scaffolding`) runs
`cargo-mutants`, in place of the checks by hand below. The dev shell of
the flake gives `devkit`:

```bash
nix develop
devkit mutate --in-diff          # the mutants of the change from origin/main
devkit mutate crates/pent-proxy  # one crate
devkit mutate --help
```

- Each mutant runs the unit tests of its crate, through the nextest
  profile `mutants` (`.config/nextest.toml`), which stops at the first
  failing test. The filter `kind(lib) | kind(bin)` (`devkit.sh`) selects
  the tests of the library, and of the binary of pent. The suites in
  `crates/*/tests` start real sandboxes, servers and pentd, so they do not
  run for each mutant. A mutant that only such a suite catches thus counts
  as a survivor: check it by hand.
- The Cargo profile `mutants` (`Cargo.toml`) keeps the builds of the
  mutants apart from the normal tests.
- devkit keeps the outcome of each mutant in
  `~/.mutants/pent/state/native/keys.tsv`. A second run tests only the
  mutants with no valid outcome, and `devkit sweep` keeps the outcomes in
  the private S3.
- nextest runs no doctest, so a mutant that only a doctest catches counts
  as a survivor.

## The branch `next`: the checks by hand

Until step 7.9b, each step of `PLAN.md` that adds a test of a race or of a
lifetime also made one mutation by hand. The test must fail on the mutant.
No `cargo-mutants` run covered the new code.

| Step | Mutation | The test that fails |
|---|---|---|
| 1.2 | `RuleStore::lock` takes no lock. | `store::tests::rules::parallel_updates_lose_no_rule` |
| 2.1 | pentd does not count a hold. | `a_spawned_pentd_stops_after_the_last_hold`, `a_crash_of_a_holder_ends_its_hold`, `two_spawned_starts_give_one_server_and_the_second_stops_in_silence`, `pent_run_starts_pentd_and_holds_it_for_the_run` |
| 2.1 | pentd removes the socket at its path when it stops, also when the socket is not its own. | `pentd_does_not_remove_a_socket_that_another_process_put_at_its_path` |
| 2.1 | pentd removes a socket where another process listens. | `pentd_does_not_take_a_socket_where_another_process_listens` |
| 2.1 | The pentd of systemd does not wait for the lock. | `an_activated_pentd_waits_for_the_lock_of_a_pentd_that_stops` |
| 2.1 | The client waits the full 3 s for a pentd that stopped. | `pent_run_does_not_wait_for_a_pentd_that_cannot_start` |
| 2.1 | pentd does not pause after a failed `accept(2)`. | `pentd_does_not_spin_at_the_limit_of_file_descriptors` |
| 2.2 | A session may answer. | `pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role` |
| 2.2 | An answer resolves only its own question. | `one_wide_answer_resolves_each_question_inside_its_width` |
| 2.2 | An open question does not keep pentd alive. | `a_late_answer_becomes_a_rule_and_the_open_question_keeps_pentd_alive` |
| 2.2 | pentd sends a question that is too long, and the writer drops it. | `a_question_too_long_for_one_line_is_refused_and_the_numbers_stay_true` |
| 2.2 | The end of a connection does not remove its watcher. | `a_watcher_that_closes_its_side_gets_the_end_of_the_connection` |
| 2.2 | A session may watch. | `pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role` |
| 2.2 | A failed write of a rule counts as kept. | `a_rule_that_pentd_cannot_write_gives_a_verdict_for_this_run_and_an_error` |
| 2.2 | A full outbox does not close its connection. | `pentd_closes_a_watcher_that_does_not_read` |
| 2.2 | A sensitive question takes a wide entry of its menu. | `a_sensitive_question_takes_only_its_exact_target_whatever_its_menu` |
| 2.2 | The client keeps the replies of expired questions. | `the_replies_of_expired_questions_go` |
| 2.2 | An ask that the client cannot encode counts as a lost connection. | `an_ask_that_cannot_be_one_line_fails_alone` |
| 2.3 | A new question gives no signal to the hook. | the three tests of `notify::` in `tests/pentd.rs` |
| 2.3 | The questions of the window do not belong to its run. | `one_burst_gives_one_run_with_the_number_of_open_questions` |
| 2.3 | The hook has no window. | `one_burst_gives_one_run_with_the_number_of_open_questions` |
| 2.3 | The socket from systemd keeps no `FD_CLOEXEC`. | `the_hook_does_not_get_the_socket_from_systemd` |
| 2.3 | A failed write resolves with the asked scope. | `a_rule_that_pentd_cannot_write_gives_a_verdict_for_this_run_and_an_error` |
| 2.3 | pentd takes any menu entry as the target. | `a_target_must_have_the_kind_of_the_access_and_cover_it` |
| 2.3 | A watcher that answers gets each verdict two times. | `a_watcher_that_answers_gets_one_verdict_and_a_second_watch_changes_nothing` |
| 2.3 | A connection counts only after its first message. | `a_new_connection_keeps_pentd_alive_before_its_first_message` |
| 2.3 | A second `Watch` adds the connection again. | `a_watcher_that_answers_gets_one_verdict_and_a_second_watch_changes_nothing` |
| 2.3 | A run has no limit of open questions. | `one_session_has_at_most_the_limit_of_open_questions` |
| 2.3 | The sandbox does not mask the runtime directory of pent. | `a_flag_that_names_a_parent_does_not_bring_back_the_socket_of_pentd` (named `a_profile_...` until step 3.1) |
| 2.4 | pentd keeps the number of the session that the event names. | `denials::tests::only_a_refusal_is_kept_with_the_number_of_its_session`, `pent_denials_shows_the_refusals_of_each_session` |
| 2.4 | pentd keeps an allow as a refusal. | `denials::tests::only_a_refusal_is_kept_with_the_number_of_its_session`, `pent_denials_shows_the_refusals_of_each_session` |
| 2.4 | A client that is not a session may send an event. | `only_a_session_sends_events_and_a_session_cannot_read_or_forget` |
| 2.4 | A session may forget a rule. | `only_a_session_sends_events_and_a_session_cannot_read_or_forget` |
| 2.4 | A session may read the refusals. | `only_a_session_sends_events_and_a_session_cannot_read_or_forget` |
| 2.4 | pentd sends no `rule_not_kept` before the verdicts. | `a_rule_that_pentd_cannot_write_gives_a_verdict_for_this_run_and_an_error` |
| 2.4 | A forget with a target removes each rule of the key. | `pent_rules_forget_goes_through_pentd_and_keeps_the_other_rules`, `a_forget_by_target_removes_only_that_target` |
| 2.4 | A forget of a key with no rule writes a file. | `pent_rules_forget_goes_through_pentd_and_keeps_the_other_rules` |
| 2.4 | The refusals of an ended session stay for ever. | `denials::tests::an_ended_session_stays_for_its_time` |
| 2.4 | The limit of ended sessions is off. | `denials::tests::the_oldest_ended_session_goes_above_the_limit` |
| 2.4 | A full session keeps its oldest refusals. | `denials::tests::a_session_keeps_its_newest_refusals` |
| 2.4 | The answer to a question that went during the write gives no error. | `hub::tests::the_client_gets_an_end_when_its_question_went_or_its_rule_was_not_kept` |
| 2.4 | The queue gives a verdict for the answered question also when the question went. | `queue::tests::a_question_that_goes_during_the_write_gets_no_verdict` |
| 2.4 | A client ignores `PENT_REPLY_WAIT_MS` and waits 10 s. | `a_client_stops_when_pentd_does_not_reply` |
| 2.4 | The reply to `questions` goes as one outbox item for each message. | `a_list_longer_than_the_outbox_reaches_the_client_whole` |
| 2.4 | Each verdict goes to the session as its own outbox item. | `a_wide_answer_for_more_questions_than_the_outbox_reaches_each_one` |
| 2.4 | A hold after another message is accepted. | `pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role` |
| 2.4 | The sandbox does not make the runtime directory before its masks. | `a_runtime_directory_that_appears_after_the_start_stays_hidden` |
| 2.4 | A kept rule for a question that went gives `unknown_question`. | `hub::tests::the_client_gets_an_end_when_its_question_went_or_its_rule_was_not_kept` |
| 2.4 | pentd keeps the class of the `Ask`. | `pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session` |
| 2.4 | pentd keeps the menu of the `Ask`. | `pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session` |
| 2.4 | An access in the pent class gets a question. | `pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session` |
| 2.4 | A fresh code ignores the codes that are taken. | `random::tests::a_taken_number_is_never_given` |
| 2.5 | A batch of events ignores the reserve of the outbox. | `hub::tests::a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss` |
| 2.5 | A loss of events is silent. | `hub::tests::a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss` |
| 2.5 | A new watcher does not flush the other watchers first. | `hub::tests::a_new_watcher_gets_the_sessions_the_questions_and_the_recent_events` |
| 2.5 | The end of a session comes before its last events. | `hub::tests::a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss` |
| 2.5 | A refusal goes only to the recent events. | `denials::tests::the_recent_events_keep_each_kind_and_the_refusals_survive_a_flood` |
| 2.5 | The monitor answers with the first place of the menu. | `model::tests::an_answer_names_the_selected_width_and_scope`, `pent_monitor_answers_with_a_width_and_shows_the_new_rule` |
| 2.5 | The monitor does not escape the command line of a session. | `view::tests::the_questions_show_by_key_with_the_menu_of_the_selected_one` |
| 2.5 | The rules tab does not load the rules when it opens. | `model::tests::the_rules_tab_loads_the_rules_when_it_opens_and_after_a_kept_answer`, `pent_monitor_answers_with_a_width_and_shows_the_new_rule` |
| 2.5 | A deny refuses the narrower kinds, as an allow permits them. | `rule::tests::a_deny_refuses_its_kind_and_the_wider_kinds_only` |
| 2.5 | A subtree in a menu may hold a location of the guard list. | `class::tests::a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential` |
| 2.5 | pentd drops an old orphan with no message to the watchers. | `hub::tests::each_watcher_learns_that_an_old_orphan_is_gone` |
| 2.5 | A watcher that answers gets its batch after the broadcast. | `hub::tests::a_watcher_that_answers_gets_rule_not_kept_before_the_verdicts` |
| 2.5 | The monitor ignores `gone`. | `model::tests::a_gone_or_unknown_question_leaves_the_screen` |
| 2.5 | An answer with the scope `run` resolves the questions of other sessions. | `model::tests::the_cover_count_follows_the_width`, `queue::tests::the_scope_decides_which_sessions_share_the_answer` |
| 2.5 | `pent watch` gets no mask of the runtime directory. | `pent_watch_also_hides_the_socket_of_pentd_under_a_bound_parent` |
| 2.5 | The socket policy takes a path inside the runtime directory. | `linux_unixconn::tests::the_policy_never_takes_a_socket_in_the_files_of_pent` |
| 2.5 | pentd classifies only the path as the session sent it. | `classes::tests::each_name_of_a_credential_is_sensitive`, `each_name_of_a_file_of_pent_is_in_the_pent_class` |
| 2.5 | pentd knows only one form of the home directory. | `classes::tests::each_name_of_a_credential_is_sensitive`, `a_normal_file_gets_the_shortest_menu_of_each_name_of_the_home` |
| 2.5 | A merged connection keeps the old start of the idle time. | `server::tests::a_merged_connection_starts_the_idle_time_again` |
| 2.5 | `forget` keeps a rule file with no rules. | `store::tests::rules::forget_keeps_the_other_rules_and_removes_an_empty_file` |
| 3.1 | An allow rule with a deny rule inside it counts as whole. | `rule::tests::a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows`, `a_deny_inside_a_domain_or_on_a_socket_makes_a_hole` |
| 3.1 | The hole check uses the whole set, so a third rule hides the hole. | `rule::tests::a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows` |
| 3.1 | An exact rule on a directory goes into Landlock. | `decide::tests::the_grants_hold_back_what_a_static_layer_cannot_hold` |
| 3.1 | A subtree over a location of the guard list goes into Landlock. | `decide::tests::the_grants_hold_back_what_a_static_layer_cannot_hold` |
| 3.1 | The subtree check ignores the kind of the rule. | `decide::tests::the_grants_hold_back_what_a_static_layer_cannot_hold` |
| 3.1 | A wide allow allows a sensitive access. | `decide::tests::only_an_exact_rule_allows_a_sensitive_access` |
| 3.1 | The rules come before the flags. | `decide::tests::the_chain_asks_the_pent_class_then_the_flags_then_the_rules` |
| 3.1 | The chain does not keep an answer for the run. | `decide::tests::an_answer_decides_and_covers_the_rest_of_its_width` |
| 3.1 | An event names a rule as its cause also when a static layer gave the other decision. | `decide::tests::a_static_event_names_its_cause` |
| 3.1 | The client does not report the number of a question. | `decide::tests::a_deadline_names_its_question`, `client::tests::a_deadline_names_the_number_of_its_question` |
| 3.1 | `pent run` sends no event. | `pent_denials_shows_the_refusals_of_a_real_run` |
| 3.1 | The flush of a session waits for nothing. | `decide::tests::an_answer_decides_and_covers_the_rest_of_its_width`, `a_static_event_names_its_cause` |
| 3.1 | An address at the proxy becomes a domain in an event. | `decide::tests::a_static_event_names_its_cause` |
| 3.1 | An exec rule goes only into the execute list. | `decide::tests::a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| 3.1 | A write rule must hold only as a write. | `decide::tests::a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| 3.1 | A rule path with a trailing `*` goes into Landlock. | `decide::tests::a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| 3.1 | A wide answer names a sensitive access. | `decide::tests::a_sensitive_access_names_its_exact_answer` |
| 3.1 | The queue of events has no limit. | `client::tests::the_queue_of_events_has_a_limit` |
| 3.2 | The proxy does not ask the decider. | `proxy::tests::a_name_off_the_allowlist_waits_for_the_decider` |
| 3.2 | A SNI name equal to the request asks again. | `proxy::tests::a_sni_name_never_waits_for_a_question` (the test of step 3.2 under its later name) |
| 3.2 | The event of the proxy ignores the hook decision. | `decide::tests::a_deadline_names_its_question` |
| 3.2 | `pent run` gives the proxy no decider. | `a_proxy_question_waits_for_a_deny` |
| 3.3 | A "deny" of DNS goes upstream. | `dns::tests::a_name_off_the_allowlist_goes_upstream_only_after_an_allow` |
| 3.3 | The deadline of DNS gives `REFUSED`. | `dns::tests::a_name_off_the_allowlist_goes_upstream_only_after_an_allow` |
| 3.3 | A refusal of DNS gives `NXDOMAIN`. | `dns::tests::a_name_off_the_allowlist_goes_upstream_only_after_an_allow` |
| 3.3 | The session keeps no verdict. | `decide::tests::a_late_answer_applies_to_the_next_access` |
| 3.3 | The chain does not take the kept verdicts. | `decide::tests::a_late_answer_applies_to_the_next_access` |
| 3.4 | A Unix socket off the list never asks. | `a_unix_socket_question_decides_the_connection` |
| 3.4 | A denied Unix socket gets `ECONNREFUSED`. | `a_unix_socket_question_decides_the_connection` |
| 3.4 | A denied port gets `EACCES`. | `a_port_question_decides_the_connection` |
| 3.4 | The supervisor waits for the question itself, with no worker thread. | `a_question_does_not_stop_the_other_connections` |
| 3.4 | A resolver socket asks. | `linux_unixconn::tests::a_question_asks_only_for_an_existing_path_outside_pent` |
| 3.4 | `--network blocked` asks. | `network_blocked_asks_no_question_for_a_socket` |
| 3.4 | The supervisor sends no event without `--trace`. | `a_unix_socket_question_decides_the_connection` |
| 3.5 | The default mode is `blocked`. | `a_dns_question_waits_for_a_deny`, `run::tests::the_default_is_the_proxy_which_asks` |
| 3.5 (review) | A port asks when the host does not serve it. | `a_port_that_the_host_does_not_serve_asks_no_question` |
| 3.5 (review) | The path as the program wrote it does not count. | `a_known_decision_of_a_socket_asks_no_question` |
| 3.5 (review) | A TLS SNI name waits for a question. | `proxy::tests::a_sni_name_never_waits_for_a_question` |
| 3.5 (review) | An old hook decision names a later event. | `decide::tests::an_old_hook_decision_names_no_later_event` |
| 3.5 (review) | A denied domain gets the hint `--allow`. | `linux::trace_logs_filesystem_and_network_denials` |
| 4.1 | `/dev/shm` is not a private directory. | `test_dev_shm_is_private` |
| 4.1 | Landlock gives no right on `/dev/shm`. | `test_python_multiprocessing_works` |
| 4.1 | The base gives no right on `/sys/devices/system/cpu`. | `test_cpu_and_cgroup_limits_are_readable` |
| 4.1 | The base gives no limit file of the cgroup. | `test_cpu_and_cgroup_limits_are_readable` |
| 4.1 | `cgroup.procs` is a limit file. | `test_cpu_and_cgroup_limits_are_readable` |
| 4.1 | The child gets no mask over `/etc/machine-id`. | `test_machine_id_is_random_for_each_run` |
| 4.1 | The machine identifier is the same in each run. | `test_machine_id_is_random_for_each_run` |
| 4.1 | The stage of the machine identifier stays. | `test_machine_id_is_random_for_each_run` |
| 4.1 | Each directory of `PATH` is in the base. | `test_a_path_dir_outside_the_system_paths_is_not_in_the_base`, `a_path_directory_below_a_private_directory_stays_hidden` |
| 4.1 (review) | An allow of the path as the program wrote it opens the canonical target. | `an_allow_of_a_link_does_not_open_its_target` |
| 4.1 (review) | The pin does not check that its descriptor leads back to the path. | `linux_unixconn::tests::a_pin_refuses_a_link_in_the_path_and_a_file_that_is_no_socket` |
| 4.1 (review) | The supervisor connects through the path, not through the descriptor. | `linux_unixconn::tests::a_pinned_socket_keeps_its_target_after_a_swap_of_the_path` |
| 4.1 (review) | A wide deny answer does not name a sensitive access. | `decide::tests::a_wide_deny_answer_decides_a_sensitive_access` |
| 4.1 (review) | A DNS query that waits for a question takes no slot of its own limit. | `dns::tests::the_waiting_questions_have_their_own_limit` |
| 4.1 (review) | `DecidedBy::decision` gives the opposite decision. | `protocol::tests::only_a_deny_a_deadline_and_a_hidden_file_are_refusals` |
| 4.1 (review) | The mask of the machine identifier binds one file two times. | `linux::tests::the_machine_id_mask_covers_each_copy_one_time` |
| 4.1 (review) | The forbidden directories keep only the form of the caller. | `linux_unixconn::tests::a_question_asks_only_for_an_existing_path_outside_pent` |
| 4.2 | `-w` takes the next word as its directory. | `cli::tests::the_workspace_flag_takes_its_directory_only_after_an_equals_sign` |
| 4.2 | Landlock gives the working directory a right without `-w`. | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| 4.2 | The sandbox ignores the workspace of the CLI. | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| 4.2 | `-w=DIR` gives the working directory instead of DIR. | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| 4.2 | The flag layer has no rule for the workspace. | `decide::tests::the_workspace_flag_gives_each_kind_in_its_subtree` |
| 4.2 | A workspace that is a file does not stop the run. | `test_a_workspace_that_is_not_a_directory_stops_the_run` |
| 4.2 (review) | The questions take the slots of the connections. | `linux_watch::tests::the_questions_never_take_the_slots_of_the_connections` |
| 4.2 (review) | A domain question takes no slot of the shared limit. | `lib::tests::the_questions_that_wait_have_one_shared_limit` |
| 4.2 (review) | A server starts with a question limit that is not below its slots. | `lib::tests::a_server_needs_more_slots_than_the_questions` |
| 4.2 (review) | Only `.pent` of the workspace is read-only. | `test_dot_pent_of_the_cwd_stays_read_only_under_a_write_flag` |
| 4.2 (review) | The directories of pent get no mask. | `test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |
| 4.2 (review) | The mask of the directories of pent is writable. | `test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |
| 4.2 (review) | A flag gives only the path as written. | `decide::tests::a_flag_through_a_link_gives_both_forms` |
| 4.2 (review) | A flag over a guard location gives no warning. | `decide::tests::a_flag_over_a_guard_location_gives_a_warning` |
| 5.1 | The mount options give the numbers in base 10 only. | `linux_fuse::tests::option_text_has_the_numbers` |
| 5.1 | The mount options fill the last byte, which must stay NUL. | `linux_fuse::tests::option_text_is_cut_and_keeps_the_nul` |
| 5.1 | A name `..` passes the check of one component. | `linux_fuse::tests::component_refuses_names_that_leave_the_directory` |
| 5.1 | A time before 1970 keeps its nanoseconds as they are. | `linux_fuse::tests::negative_times_survive` |
| 5.1 | A create does not set the mode of the request. | `linux_fuse::tests::create_write_and_modes` |
| 5.1 | `rmdir` removes with the flags of `unlink`. | `linux_fuse::tests::rename_unlink_mkdir_and_rmdir` |
| 5.1 | `setattr` ignores the size. | `linux_fuse::tests::setattr_mode_size_and_times` |
| 5.1 | The next offset of a listing is the offset of the entry itself. | `linux_fuse::tests::readdir_lists_all_names` (the listing never ends; the time limit of the test stops it) |
| 5.1 | `access` always allows. | `linux_fuse::tests::symlink_exec_access_and_statfs` |
| 5.1 | A known inode gets a new node. | `linux_fuse::tests::a_node_follows_its_inode_after_a_host_rename` |
| 5.1 | The answer to `INIT` has no `FUSE_PARALLEL_DIROPS`. | `linux_fuse::tests::a_slow_lookup_blocks_no_other_lookup_in_its_directory` |
| 5.1 | The server waits for each request thread. | `linux_fuse::tests::a_slow_lookup_blocks_no_other_lookup_in_its_directory` |
| 5.1 | The mount has no `MS_NOSUID`. | `linux_fuse::tests::the_mount_has_nosuid_and_nodev` |
| 5.2 | The program does not enter a nested user namespace. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| 5.2 | `openat2` follows a symbolic link. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| 5.2 | A read grant is not read-only. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| 5.2 | `open_tree` has no `AT_RECURSIVE`. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| 5.2 | The hook does no `stat` of the FUSE roots. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` (the rule of the second area is on its parent; a rule on the area itself opens it and hides this mutant) |
| 5.2 | The helper stays dumpable. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| 5.2 | The server opens the area on the host, not through the source of the child. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| 5.2 | The hook changes to the working directory before the FUSE mounts. | `linux_graft::tests::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| 5.3 | No Landlock rule on the FUSE roots. | `linux_graft::tests::an_area_of_the_host_applies_the_grants_and_its_rule_covers_a_graft` (with the home below `/tmp` the rule on `/tmp` hides this mutant) |
| 5.3 | The rules of a private directory reach into an area. | `linux_graft::tests::the_home_area_applies_the_grants_and_its_rule_covers_a_graft` |
| 5.3 | An open for `execve` counts as a read. | `linux_graft::tests::the_home_area_applies_the_grants_and_its_rule_covers_a_graft` |
| 5.3 | A create needs no right. | `linux_graft::tests::the_home_area_applies_the_grants_and_its_rule_covers_a_graft` |
| 5.3 | A rename checks only its target. | `linux_graft::tests::an_area_of_the_host_applies_the_grants_and_its_rule_covers_a_graft` (the move of a read-only file) |
| 5.3 | The FUSE policy drops the rule of a missing path. | `linux_graft::tests::the_home_area_applies_the_grants_and_its_rule_covers_a_graft` |
| 5.3 | An area below a private directory is not bound back. | `linux_graft::tests::the_home_area_applies_the_grants_and_its_rule_covers_a_graft` |
| 5.4 | A lookup does not hide the files of pent. | `linux_graft::tests::each_kind_asks_and_the_files_of_pent_are_hidden` |
| 5.4 | A listing shows the names of the pent class. | `linux_graft::tests::each_kind_asks_and_the_files_of_pent_are_hidden` |
| 5.4 | A new temporary sibling gets no target. | `linux_graft::tests::each_kind_asks_and_the_files_of_pent_are_hidden` |
| 5.4 | Each entry operation, also on an old file, takes the answer of a similar name. | `linux_graft::tests::each_kind_asks_and_the_files_of_pent_are_hidden` (`rm .claude.json.bak`) |
| 5.4 | `require` does not check the pent class. | none: equivalent in normal use. The lookup hides such a path first, so no operation reaches `require` with it; the check is a second layer. |
| 5.5 | A missing name gets no negative entry. | `linux_fuse::tests::a_missing_name_is_cached_until_the_host_makes_it` |
| 5.5 | The events of the watch drop no entry. | `linux_fuse::tests::a_missing_name_is_cached_until_the_host_makes_it` |
| 5.5 | No directory gets a watch. | `linux_fuse::tests::a_missing_name_is_cached_until_the_host_makes_it` |
| 5.6 | No graft at the start. | `linux_graft::tests::the_grants_and_an_answer_become_grafts` |
| 5.6 | A read graft has no `MOUNT_ATTR_NOEXEC`. | `linux_graft::tests::the_grants_and_an_answer_become_grafts` |
| 5.6 | The grafts at the start do not ask `may_graft`. (`may_graft` was removed in 5.11) | `linux_graft::tests::the_grants_and_an_answer_become_grafts` |
| 5.6 | An execute-only grant becomes a graft. | `linux_graft::tests::the_grants_and_an_answer_become_grafts` |
| 5.6 | An allow grafts no answer. | `linux_graft::tests::the_grants_and_an_answer_become_grafts` |
| 5.6 | The graft of an answer does not ask `may_graft`. (`may_graft` was removed in 5.11) | `linux_graft::tests::the_grants_and_an_answer_become_grafts` |
| 5.6 | The hook does not wait for the grafts at the start. (`may_graft` was removed in 5.11) | `linux_graft::tests::the_grants_and_an_answer_become_grafts` (the decider waits 300 ms in `may_graft`; without it the grafts were too fast for the test) |
| 5.6 | `may_graft` takes an exact width. (`may_graft` was removed in 5.11) | `decide::tests::a_graft_needs_a_clean_subtree` |
| 5.6 | `may_graft` checks only the flags for a deny inside. (`may_graft` was removed in 5.11) | `decide::tests::a_graft_needs_a_clean_subtree` |
| 5.8 | The pool has one worker at most. | `linux_fuse::tests::a_slow_lookup_blocks_no_other_lookup_in_its_directory` |
| 5.8 | The quick check of the pent class takes a sensitive path. | `classes::tests::the_quick_check_of_the_pent_class_takes_the_real_names` |
| 5.10 | An open keeps no page cache. | `linux_fuse::tests::a_kept_file_cache_drops_at_a_change_of_the_host` |
| 5.10 | A change of a file drops no cache. | `linux_fuse::tests::a_kept_file_cache_drops_at_a_change_of_the_host` |
| 5.10 | The watch has no events of a change. | `linux_fuse::tests::a_kept_file_cache_drops_at_a_change_of_the_host` |
| 5.11 | The helper attaches no hole. | `linux_graft::tests::a_graft_keeps_its_holes_with_fuse` |
| 5.11 | Pent sends no hole. | `linux_graft::tests::a_graft_keeps_its_holes_with_fuse` |
| 5.11 | The server asks `known` first, so a known rule gives no target and no graft. | `linux_graft::tests::a_graft_keeps_its_holes_with_fuse` (the fake decider knows the rule; with a decider that knew nothing, this mutant survived) |
| 5.11 | A missing place directly in the width gets the width as its hole. | `classes::tests::a_graft_gets_a_hole_for_each_sensitive_place` |
| 5.11 | A directory of pent inside the width gives a graft. | `classes::tests::a_graft_gets_a_hole_for_each_sensitive_place` |
| 5.12 | A watched entry gets the short validity time. | `linux_fuse::tests::a_watched_entry_lives_long_and_drops_at_a_change` |
| 5.12 | A change of the mode drops no attributes. | `linux_fuse::tests::a_watched_entry_lives_long_and_drops_at_a_change` |
| 5.13 | A move or a new name in a watched directory drops no entry. | `linux_graft::tests::a_graft_goes_away_when_the_host_moves_or_replaces_its_directory` |
| 5.13 | A width that cannot be one graft lists no children. | `linux_graft::tests::a_width_that_cannot_be_one_graft_grafts_its_safe_children`, `linux_graft::tests::the_child_plans_skip_links_and_stop_at_the_limit` |
| 5.13 | The grafts at the start keep only the whole width. | `linux_graft::tests::a_width_that_cannot_be_one_graft_grafts_its_safe_children` |
| 5.13 | The grafts of an answer keep only the whole width. | `linux_graft::tests::a_width_that_cannot_be_one_graft_grafts_its_safe_children` |
| 5.13 | The child grafts have no limit. | `linux_graft::tests::the_child_plans_skip_links_and_stop_at_the_limit` |
| 5.13 | A link or a file becomes a child graft. | `linux_graft::tests::the_child_plans_skip_links_and_stop_at_the_limit` |
| 5.13 | Each child gets a plan, with no limit. | `linux_graft::tests::the_child_plans_skip_links_and_stop_at_the_limit` |
| 5.13 | A write graft keeps its deep holes. | `linux_graft::tests::a_write_graft_keeps_each_hole_directly_in_the_width` (the program renamed the parent of the hole) |
| 5.13 | A lookup watches its directory after the open. | `linux_fuse::tests::a_name_made_just_after_the_first_lookup_becomes_visible` |
| 5.13 | An overflow of the watch drops nothing. | `linux_fuse::tests::an_overflow_of_the_watch_drops_each_cache` |
| 5.13 | An overflow lists no watched directory. | `linux_fuse::tests::an_overflow_of_the_watch_drops_each_cache` |
| 5.13 | An overflow drops no cache of a file. | `linux_fuse::tests::an_overflow_of_the_watch_drops_each_cache` |
| 5.13 | A node with a new path keeps its decided opens. | `linux_graft::tests::a_file_that_the_host_moves_is_checked_again_at_its_new_path` (the program read the file at a path with no grant) |
| 5.13 | The check of a hole looks only at the kinds of a write or an exec. | `decide::tests::a_graft_needs_a_clean_subtree` |
| 5.13 | The attributes in a watched directory live one hour. | `linux_fuse::tests::a_write_through_a_shared_mmap_becomes_visible` (with `cat` the mutant survived: after a read the `fstat` of `cat` asks for the attributes anyway; the test reads with a plain `read`) |
| 5.13 | The server does not ask for `FUSE_AUTO_INVAL_DATA`. | `linux_fuse::tests::a_write_through_a_shared_mmap_becomes_visible` |
| 6.1 | The queue does not check the session of a question. | `hub::tests::the_agent_of_a_session_denies_only_its_own_questions` |
| 6.1 | The deny of the agent keeps the source `human`. | `hub::tests::the_agent_of_a_session_denies_only_its_own_questions` |
| 6.1 | The deny of the agent takes the widest place of the menu. | `hub::tests::the_deny_of_the_agent_names_the_exact_target` (a question of a port has one place, so the first test did not see it) |
| 6.1 | `pent run` does not relay a deny. | `pentd::the_agent_can_deny_and_skip_but_never_allow` |
| 6.1 | `pent run` does not relay a skip. | `pentd::the_agent_can_deny_and_skip_but_never_allow` |
| 6.1 | `pent run` gives no exec access to its own binary. | `pentd::the_agent_can_deny_and_skip_but_never_allow` |
| 6.1 | The normal end of the run does not drop the socket of the agent. | `pentd::the_agent_can_deny_and_skip_but_never_allow` |
| 6.1 | An idle connection to `agent.sock` has no time limit. | `agent::tests::an_idle_connection_frees_its_place_and_the_drop_removes_the_socket` |
| 6.1 | `pent questions --json` writes a skip with no tag. | `pentd::the_agent_can_deny_and_skip_but_never_allow` |
| 7.1 | The supervisor takes a socket of any device as private. | `containment_supervisor::a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not` |
| 7.1 | The checks of step 7.1 (the GGUF header, the size limit, the load on demand) went with their code on 2026-11-28: the advisor moves to a llama.cpp server (step 7.1b). | — |
| 7.2 | The advisor in the mode `auto` decides a sensitive access: the mode `auto` went in step 7.5. | — |
| 7.2 | The advisor decides. | `hub::tests::the_advisor_only_advises`, `hub::tests::the_advisor_never_decides` (step 7.5) |
| 7.2 | The answer of the advisor keeps the source `human`: the advisor decides nothing since step 7.5. | — |
| 7.2 | A skip does not ask the advisor again. | `hub::tests::the_advisor_only_advises` |
| 7.3 | The checks of step 7.3 (the screen, `Used`, the proposals, the wait of a run) went with their code on 2026-11-29: the advisor never decides (step 7.5). | — |
| 7.1b | A server on a host that is not loopback is taken. | `pent_settings::tests::the_advisor_server_is_on_loopback_only` |
| 7.1b | The classifier does not put the port of the advisor in the pent class. | `class::tests::the_port_of_the_advisor_is_in_the_pent_class_and_gets_no_menu`, `decide::tests::no_rule_opens_the_port_of_the_advisor` |
| 7.1b | `Classes::of_user` drops the port or the key file of the advisor. | `classes::tests::the_port_and_the_key_of_the_advisor_are_in_the_pent_class` |
| 7.1b | A rule on the port of the advisor goes into the static ports. | `decide::tests::no_rule_opens_the_port_of_the_advisor` |
| 7.1b | `--localhost` opens the port of the advisor. | `run::tests::the_localhost_status_names_the_ports` |
| 7.1b | The API key takes any byte. | `server::tests::the_api_key_is_one_word_from_an_absolute_file` |
| 7.1b | The reply has no limit of bytes. | `server::tests::a_bad_server_gives_an_error_and_no_answer` |
| 7.1b | The read has no limit of time. | `server::tests::a_bad_server_gives_an_error_and_no_answer` |
| 7.2 | The advisor does not see the questions of the load. | `hub::tests::a_question_during_the_load_gets_its_advice_later` |
| 7.1 | The supervisor never finds a private socket (the old limit). | `containment_supervisor::a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not`, `security_linux_sandbox::test_python_multiprocessing_works` |
| 5.4 | A traversal rule above an area gives a listing in it. | `linux_graft::tests::each_kind_asks_and_the_files_of_pent_are_hidden` |
| 5.4 | The decision sends no event. | `linux_graft::tests::each_kind_asks_and_the_files_of_pent_are_hidden` |

One mutant of step 4.1 survives, and it is equivalent: a bind of the
machine identifier with no read-only remount. Landlock gives `/etc` no
write right, and the file has the mode `0444`, so the write of the child
fails on both forms. The read-only remount is a second layer.

Finding 6 of the review of step 4.2 (a panic of a worker when the runtime
stops during a question) did not happen in a test. With tokio 1.49 the
stop of the runtime ends the task of the session, the channel of the
question closes, and `block_on` returns a deny. The code keeps `block_on`,
and `a_question_of_the_supervisor_ends_with_a_deny_when_the_runtime_stops`
guards the behaviour: it passes on both forms. The first form of
`the_questions_that_wait_have_one_shared_limit` did not stop on its
mutant: it waited for a slot with no time limit. The wait now has a limit
of 5 s.

The first form of `a_pinned_socket_keeps_its_target_after_a_swap_of_the_path`
did not stop on its mutant: the connection went to the other socket, which
never writes, and the read waited for ever. The test now checks the other
socket first, and the read has a time limit of 5 s.

The check of the notification after a question (`notif_id_valid` in the
workers of `ask_unix` and `ask_port`) has no test: it needs a task that
ends while its question waits, and the effect shows only on the side of the
service. No mutation ran for it.

The first form of `pent_run_starts_pentd_and_holds_it_for_the_run` passed on
the mutant: the client started a new pentd each time that it lost one. The
test now compares the PID in the lock file during the run. The first form of
`pentd_does_not_take_a_socket_where_another_process_listens` did not stop on
its mutant: the mutant pentd served, and the test waited for its end. The
test now has a time limit and fails with a message. The first form of
`a_watcher_that_closes_its_side_gets_the_end_of_the_connection` passed on its
mutant after 5 s, because the drain limit of the writer ended the
connection. The test now asks for the end within 2 s. The first form of the
hook (step 2.3) used `Notify`, which keeps one signal: the questions of the
collection window left a signal, and one burst gave two runs.
`one_burst_gives_one_run_with_the_number_of_open_questions` found it; the
hook now counts the questions with a `watch` channel. The first form of
`a_runtime_directory_that_appears_after_the_start_stays_hidden` passed on
its mutant: the background session of `pent run` made the directory before
the sandbox computed its masks. The test then ran a program whose file name
was not a valid key, so `pent run` held no pentd. Since step 3.1 such a name
stops the run, so the test runs `pent watch`, which holds no pentd. A mutation by hand also
leaves a restored file with an older time than the last build, so the next
`cargo test` can run the mutant: touch each restored file. A check of the pent
directories in `subtree_allowed` survived its mutant: the guard list holds
those directories already, so the check went. In step 3.1, the removal of the call
`decider.flush()` in `run.rs` survived
`pent_denials_shows_the_refusals_of_a_real_run`: the final drain of the run
gives the task of the session time to send the events. The mutant of the
flush itself (it waits for nothing) dies in the unit tests, which drop the
session right after the flush.

## How to repeat the run

These are the commands of the two runs of 2026-10-25, before devkit. They
stay as the record of those runs; a new run uses `devkit mutate` (above).

`cargo-mutants` needed no setting in the repository then. It runs the tests of
the crate that holds the mutant, so a run on one crate does not start the
end-to-end suites of `crates/pent`.

```bash
cargo install cargo-mutants

# One crate, one group of files. Use -j 3 on a machine that has other
# work, and a timeout of about five times the time of the test suite.
cargo mutants -p pent-profile \
  -f crates/pent-profile/src/summary.rs \
  -f crates/pent-profile/src/psl.rs \
  -f crates/pent-profile/src/name.rs \
  -f crates/pent-profile/src/doc.rs \
  -f crates/pent-profile/src/guard.rs \
  -j 3 --timeout 180 --minimum-test-timeout 90 -o /tmp/mut/profile

cargo mutants -p pent-proxy \
  -f crates/pent-proxy/src/filter.rs \
  -f crates/pent-proxy/src/netaddr.rs \
  -f crates/pent-proxy/src/inspect.rs \
  -f crates/pent-proxy/src/dns.rs \
  -j 3 --timeout 180 --minimum-test-timeout 90 -o /tmp/mut/proxy

cargo mutants -p pent-settings \
  -f crates/pent-settings/src/trust.rs \
  -f crates/pent-settings/src/store.rs \
  -j 3 --timeout 180 --minimum-test-timeout 90 -o /tmp/mut/settings
```

The second run added `--cargo-test-arg=--lib`, so that a mutant runs only
the unit tests of the crate. Without it, a mutant of `pent-proxy` also
runs `tests/security_network.rs`, which starts real servers. The unit
tests of each of the three crates take less than three seconds, so a
timeout of 60 seconds is more than five times the baseline:

```bash
cargo mutants -p pent-proxy \
  -f crates/pent-proxy/src/proxy.rs \
  -f crates/pent-proxy/src/server.rs \
  -f crates/pent-proxy/src/lib.rs \
  -j 3 --timeout 90 --minimum-test-timeout 45 \
  --cargo-test-arg=--lib -o /tmp/mut/proxy2

cargo mutants -p pent-profile \
  -f crates/pent-profile/src/render.rs \
  -f crates/pent-profile/src/review.rs \
  -f crates/pent-profile/src/event.rs \
  -j 3 --timeout 60 --minimum-test-timeout 30 \
  --cargo-test-arg=--lib -o /tmp/mut/profile2

cargo mutants -p pent-settings \
  -f crates/pent-settings/src/lib.rs \
  -f crates/pent-settings/src/loader.rs \
  -j 3 --timeout 60 --minimum-test-timeout 30 \
  --cargo-test-arg=--lib -o /tmp/mut/settings2
```

Before a run, show that the scoped command still kills an obvious mutant:

```bash
cargo mutants -p pent-proxy -f crates/pent-proxy/src/proxy.rs \
  -F 'proxy\.rs:553:9' -j 1 --timeout 60 --cargo-test-arg=--lib
```

Each run writes `mutants.out/` in the output directory. The files
`missed.txt`, `caught.txt`, `unviable.txt` and `timeout.txt` hold one line
for each mutant.

To look at one mutant again, give its line and column to `-F`:

```bash
cargo mutants -p pent-proxy -f crates/pent-proxy/src/inspect.rs \
  -F 'inspect\.rs:58:9' -j 1 --timeout 180
```

To see the change that a mutant makes, without running it:

```bash
cargo mutants --list --diff -f crates/pent-proxy/src/inspect.rs
```

## The results of the first run

The run covered the eleven files where a wrong answer is a security
problem. The columns **before** and **after** give the number of survivors
before and after the new tests of this change. No mutant timed out, so
every mutant is measured.

| File | Mutants | Unviable | Survivors before | Survivors after | Caught after | Rate before | Rate after |
|---|---:|---:|---:|---:|---:|---:|---:|
| `pent-settings/src/trust.rs` | 43 | 10 | 13 | 6 | 27 | 39 % | 18 % |
| `pent-profile/src/name.rs` | 18 | 3 | 5 | 0 | 15 | 33 % | 0 % |
| `pent-proxy/src/inspect.rs` | 70 | 1 | 16 | 3 | 66 | 23 % | 4 % |
| `pent-proxy/src/dns.rs` | 150 | 6 | 29 | 10 | 134 | 20 % | 7 % |
| `pent-settings/src/store.rs` | 87 | 16 | 11 | 1 | 70 | 15 % | 1 % |
| `pent-profile/src/summary.rs` | 235 | 11 | 21 | 4 | 220 | 9 % | 2 % |
| `pent-proxy/src/netaddr.rs` | 33 | 3 | 2 | 0 | 30 | 7 % | 0 % |
| `pent-profile/src/psl.rs` | 22 | 0 | 1 | 1 | 21 | 5 % | 5 % |
| `pent-proxy/src/filter.rs` | 58 | 5 | 2 | 0 | 53 | 4 % | 0 % |
| `pent-profile/src/guard.rs` | 18 | 3 | 0 | 0 | 15 | 0 % | 0 % |
| `pent-profile/src/doc.rs` | 10 | 0 | 0 | 0 | 10 | 0 % | 0 % |
| **Total** | **744** | **58** | **100** | **25** | **661** | **14.6 %** | **3.6 %** |

The rate counts only the mutants that compile (744 minus 58, so 686). The
rows go from the worst rate to the best. The column **Mutants** gives the
count of the first run; `dns.rs` has a few more now, because this change
moved the parser of `resolv.conf` into its own function.

`pent-settings/src/trust.rs` had the worst rate: 13 of its 33 viable
mutants survived. `pent-profile/src/guard.rs` and `pent-profile/src/doc.rs`
had no survivor at all.

The new tests are 34. They killed 75 mutants. Of the 25 that stay, 14
cannot change any behaviour, 10 are not worth a test, and 1 is an open
gap. The lists below give each one.

## The first run: the five survivors that matter most
## The second change: the survivors that the first run dismissed

The first run dismissed ten survivors with the words "not worth a test".
That phrase meant "awkward to reach". A place that is awkward to reach
needs a seam, not a dismissal. A later change gave each place a seam and
wrote the test. The second change wrote 21 tests. The sections below hold
the result.

The second change ran the tool again on the five files that it changed.
The column **before** gives the number of the table above, and the column
**now** gives the measured number after the second change.

| File | Mutants | Unviable | Survivors before | Survivors now |
|---|---:|---:|---:|---:|
| `pent-settings/src/trust.rs` | 49 | 11 | 6 | 1 |
| `pent-settings/src/store.rs` | 87 | 16 | 1 | 0 |
| `pent-proxy/src/inspect.rs` | 73 | 2 | 3 | 3 |
| `pent-proxy/src/dns.rs` | 153 | 8 | 10 | 6 |
| `pent-profile/src/summary.rs` | 232 | 11 | 4 | 2 |
| **Total** | **594** | **48** | **24** | **12** |

Each of the twelve survivors is in the list "Equivalent" below. Thus no
mutant of these five files stays that can change a behaviour.

The second run also found seven survivors that the list of the first run
did not hold: five in `dns.rs` (the limit of the length of a name, the
guard of the length of a reply, the response code, the QR bit, and the
count of the answer section) and two in `summary.rs` (`covers_path`). The
columns **before** of `dns.rs` and of `summary.rs` are thus too low. New
tests kill six of the seven. The seventh joins two bit fields that do not
overlap in `read_name`, and it cannot change a behaviour.

The run of `summary.rs` came before the test of `covers_path`. It reported
four survivors: the two of `covers_path`, which that test now kills, and
the two of the list "Equivalent". The column **now** gives two.

The seams of the second change:

| File | Seam |
|---|---|
| `trust.rs` | `create_new_private_from` takes the source of the names. `create_new_private` keeps the behaviour of today and gives it the names of `temp_names`. |
| `trust.rs` | `nonce_from` takes the value of the clock. `nonce` reads the clock and calls it. |
| `dns.rs` | `DnsServerConfig::read_resolvers` takes the path of the resolver file. `read_system_resolvers` gives it `/etc/resolv.conf`. |
| `inspect.rs` | `InspectPorts` holds the two ports of the inspection, with 443 and 80 as the default. `Inspect::for_port_in` takes the value, and `Inspect::for_port` reads the value of the process. |
| `pent-settings` | The helper program `pent-dirs-probe` prints the pent directories. A test runs it in a child process with the environment that the test wants. |

## The five survivors that matter most

1. **`Inspect::for_port` could return `None` for every port, and no test
   failed** (`inspect.rs:58:9`, with the two mutants that delete the arm
   for port 443 and the arm for port 80). This function decides whether the
   proxy reads the TLS SNI and the HTTP `Host` header. With `None` the
   proxy relays every connection with no host check, so domain fronting
   works on a shared address. The tests of `check_requested_host` were
   complete, but nothing proved that the proxy calls it.

2. **`canonical_key` could return an empty path**
   (`trust.rs:247:5`). This function gives the key of an entry in the trust
   store. With one key for every file, the approval of one profile applies
   to another profile with the same content, and a profile that the user
   never saw looks `Changed` in place of `Untrusted`.

3. **The name of the temporary file could be a constant**
   (`trust.rs:350:5`, and `trust.rs:353:54` with `&`, which makes the seed
   always zero). Pent writes the trust store and each profile through a
   temporary file in the same directory. A name that another process can
   guess lets that process put a symbolic link there before pent opens it.
   The `O_EXCL` and `O_NOFOLLOW` flags still stop the write, but the
   session then fails in place of working.

4. **A compression pointer in a DNS message could point forward**
   (`dns.rs:331:34`), and **a pointer to an offset above 255 could lose its
   high byte** (`dns.rs:326:60`). The old test used a pointer to itself,
   which the hop limit also rejects, so the direction check had no test.
   The parser reads the name that the allowlist check uses.

5. **An upstream answer with any response code could become the answer**
   (`dns.rs:921:32`). The server asks each upstream in turn and keeps only
   a `NOERROR` or a `NXDOMAIN` reply. With the guard always true, one
   `SERVFAIL` from the first upstream ends the resolution, and the sandbox
   loses name resolution for a name that the allowlist permits.

Two more are worth a line: `Inspect::is_complete` had no test for the HTTP
head (five survivors), so the proxy could inspect a head that is not
complete; and `build_error_response` and `finish_response` could drop the
`QR` bit of every response, which makes each answer of pent look like a
query to the client.

## The first run: the survivors that stay

### Equivalent: the change cannot alter any behaviour

| Mutant | Why |
|---|---|
| `psl.rs:262:26` `||` to `&&` in `wildcard_allowed` | The guard reads `domain.is_empty() \|\| !domain.contains('.') \|\| is_public_suffix(domain)`. A name with no dot is always its own public suffix, so the second test implies the third. The mutant gives `(a && b) \|\| c`, which has the same value for every input. |
| `summary.rs:934:31` `>` to `<` in `rw_reason` | The line `written > 0 \|\| deleted > 0` is reached only when the line above (`deleted > 0 && written == 0`) was false. With `written == 0` the first line already returned, so `deleted` is zero here and the second test is always false. |
| `summary.rs:1008:57` `&&` to `\|\|` in `blocked_items` | The test is `access == Execute && !binaries.is_empty()`. Only an `Exec` event makes an `Execute` key, and it always adds the name of the binary. Thus the two tests have the same value. |
| `dns.rs:326:66`, `dns.rs:499:27`, `dns.rs:499:36`, `dns.rs:500:27`, `dns.rs:861:31`, `dns.rs:864:30`, `inspect.rs:163:17`, `inspect.rs:164:17` (`\|` to `^`) | Each one joins bit fields that do not overlap (`0x80` with `0x0F`, a high byte with a low byte). For disjoint bits, `\|` and `^` give the same result. The second run finds the same mutants at `dns.rs:346:66`, `dns.rs:519:27`, `dns.rs:519:36`, `dns.rs:520:27`, `dns.rs:883:31`, `dns.rs:886:30`, `inspect.rs:227:17` and `inspect.rs:228:17`. |
| `inspect.rs:162:39` `<<` to `>>` in `Cursor::u24` | The high byte of the 24-bit handshake length is always zero: a TLS record body is at most 16,384 bytes plus the permitted expansion, so the length never reaches 65,536. |
| `trust.rs:353` `^` to `\|` in `nonce` | The seed is `nanos ^ secs.rotate_left(32)`. The rotation puts the seconds in the bits 32 to 63, and the nanoseconds are below 2^30. The two parts have no common bit, thus `^` and `\|` give the same value. This holds while the clock is below 2^32 seconds, that is before the year 2106. The test of the nonce passes with this mutant, as it must. |

### The two filters that do not hide each other

The first run called `summary.rs:720:57` (`includes`) and
`summary.rs:822:78` (`wider_exists`) a pair of filters that remove the same
rules. They are not a pair. The second change took each one away and looked
at the result.

- `wider_exists` stays. It drops a read below a read-write rule or below an
  execute rule **before** the grouping. A read that stays counts for the
  grouping of the directory above it. The test
  `a_read_below_a_read_write_rule_does_not_widen_a_read_rule` shows the
  difference: with the filter the profile gets `r ~/.tool/x`, `r ~/.tool/y`
  and `r ~/.tool/z`; without it the profile gets `r ~/.tool`, which is the
  whole directory.
- The read part of `includes` is gone. After `wider_exists` no read rule
  has a read-write rule or an execute rule above it, thus the condition
  `narrow == Read && wide != Read` was always false. `hidden` now looks
  only for the same access above a rule, and it still removes a read-write
  rule below a read-write rule. The suite of `pent-profile` passes, and a
  `hidden` that always answers false makes five tests fail.

### The survivors that the second run added to the list

| Mutant | The test that kills it |
|---|---|
| `dns.rs:322:29` `>` to `>=` in `read_name` | `dns.rs`: `a_name_of_255_wire_bytes_is_accepted_and_256_is_not`. The longest name in wire format is 255 bytes, and the byte of the root label counts. |
| `dns.rs:409:22` (two mutants) the guard of the length of a reply, `dns.rs:415:35` the QR bit, `dns.rs:447:18` the count of the answer section | `dns.rs`: `the_upstream_reply_gives_the_code_and_only_the_answer_addresses`. The test gives the parser a reply with one answer and one record in the authority section, a message with no QR bit, a message with only a header, and a message that is shorter than a header. |
| `summary.rs:776:5` `covers_path` with `false`, and `summary.rs:777:9` `\|\|` to `&&` | `summary.rs`: `a_normal_rule_that_covers_a_blocked_path_goes_away`. The mutant `\|\|` to `&&` has the same value as `false`: with `rule == guarded` the rest of the path is empty, and an empty rest does not start with `/`. |

### The survivors that a test now kills

| Mutant | The test that kills it |
|---|---|
| `store.rs:561:23` (the `NotFound` guard of `remove_dir_all`) | `store.rs`: `remove_reports_the_error_when_it_cannot_delete_the_watch_directory`. The test gives the parent of the watch directory the mode `0500`. The deletion then fails with a permission error, not with "not found". The test ends with a line when the user can write such a directory (root). |
| `trust.rs:331:20` (two mutants), `trust.rs:331:29`, `trust.rs:332:21`, `trust.rs:332:41` (the retry guard of `create_new_private`) | `trust.rs`: `the_next_name_wins_when_the_first_name_exists` and `the_next_name_wins_when_the_first_name_is_a_symbolic_link`. Each test gives the names to `create_new_private_from`, makes the first name exist, and looks at the name that pent takes. `no_free_name_gives_an_error` and `an_error_that_is_not_a_name_conflict_stops_the_retry` hold the two ends of the guard. |
| `trust.rs:353` `^` to `&` in `nonce` | `trust.rs`: `ten_thousand_nonces_hold_no_duplicate_and_the_low_bits_vary`. The test gives ten thousand values of the clock to `nonce_from`. With the mutant the seed is always zero, and the ten thousand nonces are one value. |
| `dns.rs`: `read_system_resolvers` and `read_resolvers` with `None` | `dns.rs`: `the_resolver_file_gives_the_resolvers_or_nothing` (a file that is absent, a directory, an empty file, a file with no nameserver line, a file with an address that does not parse, and a good file) and `the_system_resolvers_come_from_the_file_of_the_system`. |
| `store.rs:100:9`: `PentDirs::from_env`, and `trust.rs:145:9`: `TrustStore::default_path` | `pent-settings/tests/dirs_without_home.rs`: `the_locations_follow_the_home_directory` and `an_absolute_xdg_variable_wins_over_the_home_directory`. Each test runs the helper program in a child process, thus no test changes the environment of the test process. |
| `inspect.rs:58:9`: `Inspect::for_port` with `None`, for the whole path | `inspect.rs`: `the_proxy_does_not_relay_a_fronted_host`. The test puts the port of the inspection on the port of its own server, thus it needs no port below 1024. |

### The mutants that the second change removed

`dns.rs:705:31` (two mutants) and `dns.rs:705:40` were the guard
`e.kind() == UnexpectedEof` in `serve_tcp`. The two branches ended the
connection in the same way and differed only in a log line. The guard is
gone: a read error on the length prefix and an idle connection now take one
branch. The test `a_broken_length_prefix_does_not_stop_the_tcp_server`
holds the behaviour that matters. The server of the test serves one
connection at a time, thus the test sees that the server gives the place of
the broken connection back. A branch that waits in place of returning makes
the test fail.

### One more note

`filter.rs:256:46` is now killed by a new test, but the `Exact` arm that
it changes is dead in production: `DomainFilter::matches` answers an exact
name from the hash set, and it calls `matches_normalized` only for a
wildcard pattern. Only the test helper `DomainPattern::matches` reaches
the arm.

## The first run: the gaps

The three gaps of the first run are closed. One point stays open. It is
not a mutant that survives.

| Point | What is missing |
|---|---|
| The ports of the inspection are not yet a setting of the session | `InspectPorts` is a value with the usual ports as the default, and only a test gives other ports. `ProxyConfig` does not carry the ports yet, because `server.rs` and `proxy.rs` belong to another change. The step that stays: put the field in `ProxyConfig`, give the value to `TcpProxy`, and take the value of the process away. |

### How a test reaches a machine with no home directory

The C library answers with the home directory of the user database when
`HOME` is not set. A test thus needs two things: an environment with no
`HOME` and no XDG variable, and a user that the database does not know.
The tests make the second one with a user namespace:

```bash
unshare --user --map-user=61234 -- <program>
```

A test must not change the environment of the test process, because that
races the other tests. Each test runs a child process instead: the helper
program `pent-dirs-probe` of `pent-settings`, or the `pent` binary.

## The second run: the rest of `pent-proxy`, of `pent-profile` and of `pent-settings`

The second run took the eight files that the first run did not reach:
385 mutants. The order put `crates/pent-proxy/src/proxy.rs` first,
because it holds the SOCKS5 and the HTTP CONNECT state machines. Each
line number below points to the source of the tree at `38e1c45`; the
new tests changed no production code, so the numbers still hold.

| File | Mutants | Unviable | Survivors before | Survivors after | Caught after | Rate before | Rate after |
|---|---:|---:|---:|---:|---:|---:|---:|
| `pent-proxy/src/server.rs` | 53 | 15 | 19 | 0 | 38 | 50 % | 0 % |
| `pent-settings/src/loader.rs` | 15 | 0 | 6 | 3 | 12 | 40 % | 20 % |
| `pent-proxy/src/lib.rs` | 67 | 15 | 8 | 3 | 49 | 15 % | 6 % |
| `pent-profile/src/event.rs` | 10 | 3 | 1 | 0 | 7 | 14 % | 0 % |
| `pent-profile/src/render.rs` | 121 | 3 | 15 | 0 | 118 | 13 % | 0 % |
| `pent-settings/src/lib.rs` | 27 | 1 | 3 | 0 | 26 | 12 % | 0 % |
| `pent-proxy/src/proxy.rs` | 68 | 14 | 3 | 0 | 54 | 6 % | 0 % |
| `pent-profile/src/review.rs` | 24 | 1 | 0 | 0 | 23 | 0 % | 0 % |
| **Total** | **385** | **52** | **55** | **6** | **327** | **16.5 %** | **1.8 %** |

The rate counts only the mutants that compile (385 minus 52, so 333).
Five mutants of `proxy.rs` timed out in the first measurement; the
column **Survivors before** does not count them, because a timeout
measures nothing. The section "The five mutants that stopped the test
binary" below tells what happened to them.

The row of `pent-proxy/src/lib.rs` needs an explanation. The first
measurement reported 4 survivors. Four more (`369:42` and the three
mutants of `598:9`) counted as caught only because a test with a fixed
port failed at the same moment. The column **Survivors before** gives
the honest number, 8. See "A test that gave a false result" below.

The new tests are 26, and 3 more carry `#[ignore]` because they need a
seam. The tests killed 49 of the 55 survivors and the 5 mutants that
timed out. Of the 6 that stay, 5 need a seam and 1 is equivalent.

### The survivors that alarmed us most

1. **`ProxyConfig` could lose a setting on the way to the two servers**
   (`server.rs:162:13`, `164:13`, `165:13`, `173:13`, `174:13`,
   `175:13`, `176:13`: seven mutants that delete one field of a struct
   expression). `ProxyConfig::dns_config` and `ProxyConfig::tcp_config`
   copy the settings of the user into `DnsServerConfig` and into
   `TcpProxyConfig`. Each one ends with `..Default::default()`, so a
   lost field gives the default in silence: the bind address, the TTL,
   the connect timeout, the idle timeout and the handshake timeout.
   Nothing tested the mapping. This is the shape of the worst survivor
   of the first run: each part works alone, and nothing proves that the
   caller joins them. The new test gives each setting a value that
   differs from the default and reads the two configurations back.

2. **`ProxyHandle::is_running` could answer `true` for ever**
   (`server.rs:240:9`, and `240:33` which turns the `&&` into `||`).
   The caller asks this question to find out whether the proxy still
   serves the sandbox. The two tests of the function only asked a
   handle that runs. The new tests set the stop signal, and give the
   handle a task that ended.

3. **`ProxyHandle::shutdown` could do nothing**
   (`server.rs:253:9`). The handle drops the stop sender at the end of
   the function, so the server tasks stop anyway, but later. Each test
   waited 50 ms before it looked at the port, so the mutant passed. The
   new test takes the port straight after the shutdown, with no wait:
   the contract is that the shutdown waits for the tasks.

4. **A name that does not resolve could get the outcome `Denied`**
   (`proxy.rs:488:21`, which deletes the arm for `DnsResolution`). The
   watch summary shows a denial as a rule that the user must accept. A
   name that the policy permits, and that only fails to resolve, must
   not appear as a denial. The new test asks for a name under
   `.invalid` and reads the watch event.

5. **The limit of the HTTP CONNECT head could be a value that the head
   reaches** (`proxy.rs:1132:22`, `>` to `==` and to `>=`). The proxy
   reads the head of a CONNECT request into memory. The guard must stop
   a head that is longer than 8,192 bytes. The new test sends a head of
   exactly 8,192 bytes, which must not get the 400 reply, and then one
   byte more, which must.

6. **The eviction of the IP cache could pick any address**
   (`lib.rs:247:9`, `IpEntry::last_inserted` with `None`). The cache
   maps an IP address back to the domain that resolved it, and the TCP
   proxy uses that map. With one key for every address the eviction
   takes a random address, so a fresh mapping can go and a stale one
   can stay. The old test only counted the entries after the eviction.

7. **A public function of `SharedState` had no caller and no test**
   (`lib.rs:598:9`, three mutants of `lookup_resolved_all`). The
   function gives each domain that resolved to an address. Nothing in
   the workspace calls it. It is part of the public API, so it now has
   a test; but the next change should ask whether pent needs it at all.
   The first measurement showed these three as caught, which was not
   true: see the next section.

### A test that gave a false result

`lib.rs:369:42` (`>` to `>=` in `ResolutionCache::lookup`) and the
three mutants of `lib.rs:598:9` counted as caught in the first
measurement. The logs show why: a test of `server.rs` failed with
`AddrInUse`. Twenty tests of `server.rs` bound fixed ports (25353-25374
and 29300-29321), and a run starts three test binaries at the same
time, so the ports collided. The mutants did not fail the tests; the
ports did. A false catch is worse than a survivor, because it hides the
gap.

CLAUDE.md says that a test must not rely on a specific open port. This
change gives each of those tests the port 0 and reads the real address
from the handle. Two tests bind the port again after a shutdown, to
show that the proxy let it go; they now retry for two seconds, because
another test binary can hold a free port for a moment.

### The five mutants that stopped the test binary

Five mutants of `proxy.rs` made the test binary hang, so the first
measurement reported a timeout and measured nothing:

| Mutant | What it does |
|---|---|
| `proxy.rs:866:14` (`==` to `!=` in `pump`) | The pump stops at the first block of data. At the end of the data it reads again and again, and the loop never waits, so on a runtime with one thread it starves every other task, the timers too. |
| `proxy.rs:931:5` (`send_success` with `Ok(())`) | The proxy sends no success reply, and the client of the test waits for ever. |
| `proxy.rs:1220:5` (`build_socks5_response` with three empty or short vectors) | The success reply is too short, so `read_exact` in the test waits for ever. |

Six tests hung. This change makes them end:

- Each read of the test now has a time limit of five seconds
  (`read_exact_in_time`, `read_in_time`, `read_to_end_in_time`).
- The six relay tests run on a runtime with two threads, so a task that
  loops without end cannot stop the timer of the test.
- A new test drives `pump` with two in-memory pipes: it must copy the
  data and stop at the end of the data.

The second measurement reports all five as caught.

### The survivors that stay

#### Equivalent: no input can tell the two forms apart

The one equivalent survivor was the EPERM arm in `loader.rs`. The arm above
it already caught EPERM on Linux, so a later commit removed the arm. The
numbers above are still the numbers of the measurement.

#### Needs a seam: the test exists, but the code must open a door

| Mutant | The test | The change that it needs |
|---|---|---|
| `lib.rs:301:51`, `lib.rs:369:42`, `lib.rs:387:42`: `d.expires_at > now` with `>=` | `test_resolution_cache_drops_an_entry_that_expires_at_the_time_of_the_check` in `crates/pent-proxy/src/lib.rs` | The three forms differ only for an entry whose expiry is exactly the time of the check. `ResolutionCache` calls `Instant::now()` itself, so a test cannot make the two values equal. Give the cache the time as a parameter: `insert_at(&self, resolved, now)`, `lookup_at(&self, addr, now)` and `lookup_all_at(&self, addr, now)`, with `insert`, `lookup` and `lookup_all` passing `Instant::now()`. |
| `loader.rs:24:9`: `ConfigLoader::load` with `Ok(Default::default())`, and `loader.rs:47:9`: `ConfigLoader::global_config_path` with `None` | `test_load_reads_the_global_config_of_the_given_directories` and `test_global_config_path_names_pent_toml_in_the_config_directory` in `crates/pent-settings/src/loader.rs` | Both functions find the file through `PentDirs::from_env`, which reads the environment of the process. A test that changes an environment variable changes the whole process and races the other tests. Give the two functions the directories as a parameter (`load(workspace, dirs: Option<&PentDirs>)` and `global_config_path(dirs: Option<&PentDirs>)`), make `PentDirs::from_vars` public, and let the CLI make the one call to `PentDirs::from_env`. The first run left the same shape open in `store.rs:100:9` and `trust.rs:145:9`; the same seam closes all five. |

## The files that no run has reached

| File | Mutants | Why |
|---|---:|---|
| `crates/pent-sandbox/src/*.rs` (`lib.rs`, `config.rs`, `env.rs`, `linux*.rs`) | not counted | The tests of these files start real sandboxes: they unshare namespaces, they mount an overlay and they run a seccomp supervisor. One mutant can leave a mount or a process behind, and the run is slow. This is the largest hole: `linux_overlayfs.rs` and `linux_watch.rs` hold most of the containment. |
| `crates/pent/src/**` | not counted | The CLI. Its tests are end-to-end: each one starts a child process under the sandbox. |
| `crates/pent-profile/src/fixture.rs` | not counted | Test data only. A mutant of it changes no behaviour of the product. |
| `crates/pent-profile/src/lib.rs` | not counted | The module list and the re-exports. |

To continue, run `cargo mutants --list -p <crate>` with no `-f` to get the
count of each file. For `pent-sandbox`, first find a way to run one
mutant without a real sandbox, or give the run its own container.
