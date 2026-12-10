# Mutation testing

A test suite that always passes proves nothing. Mutation testing measures
how much the suite really checks. `cargo-mutants` changes the production
code in one small way (one **mutant**), for example it removes a call,
turns `<` into `<=`, or makes a function return `Ok(())`. Then it runs the
tests.

- A mutant is **caught** when at least one test fails.
- A mutant **survives** (`MISSED`) when each test passes: no test looks at
  that behaviour.
- A mutant is **unviable** when the changed code does not compile.
- A mutant **times out** when the tests run too long. It measures nothing.

## devkit mutate

devkit (the tools of `rust-scaffolding`) runs `cargo-mutants`. The dev
shell of the flake gives `devkit`:

```bash
nix develop
devkit mutate --in-diff          # the mutants of the change from origin/main
devkit mutate crates/pent-proxy  # one crate
devkit mutate --help
```

- Each mutant runs the unit tests of its crate, through the nextest profile
  `mutants` (`.config/nextest.toml`), which stops at the first failing
  test. The filter `kind(lib) | kind(bin)` (`devkit.sh`) selects the tests
  of the library, and of the binary of pent. The suites in `crates/*/tests`
  start real sandboxes, servers and pentd, so they do not run for each
  mutant. A mutant that only such a suite catches counts as a survivor:
  check it by hand.
- nextest runs no doctest, so a mutant that only a doctest catches counts
  as a survivor.
- The Cargo profile `mutants` (`Cargo.toml`) keeps the builds of the
  mutants apart from the normal tests.
- devkit keeps the outcome of each mutant in
  `~/.mutants/pent/state/native/keys.tsv`. A second run tests only the
  mutants with no valid outcome. `devkit sweep` keeps the outcomes in the
  private S3.

## The record of the runs

| Date | The run | Mutants | Unviable | Survivors before → after | New tests |
|---|---|---:|---:|---|---:|
| 2026-10-25 | First run (tree `69cdc99`): the eleven small files where a wrong answer is a security problem | 744 | 58 | 100 → 25 (14.6 % → 3.6 %) | 34 |
| 2026-10-25 | Seams for the survivors of the first run: five files again | 594 | 48 | 24 → 12, all equivalent | 21 |
| 2026-10-25 | Second run (tree `38e1c45`): the eight files that the first run did not reach | 385 | 52 | 55 → 6 (16.5 % → 1.8 %); 5 time-outs, all caught later | 26 |
| 2026-11-22 to 2026-12-01 | One mutation by hand for each new test of a race or of a lifetime | — | — | see the table below | — |

No full run covers the code after 2026-10-25. The rate counts only the
mutants that compile.

## The checks by hand (2026-11-22 to 2026-12-01)

Before devkit, each new test of a race or of a lifetime got one mutation by
hand. The test must fail on the mutant. The rows of removed code are gone.

### pentd, the clients and the store

| Mutations | The test that fails |
|---|---|
| `RuleStore::lock` takes no lock. | `store::tests::rules::parallel_updates_lose_no_rule` |
| pentd does not count a hold. | `a_spawned_pentd_stops_after_the_last_hold`, `a_crash_of_a_holder_ends_its_hold`, `two_spawned_starts_give_one_server_and_the_second_stops_in_silence`, `pent_run_starts_pentd_and_holds_it_for_the_run` |
| pentd removes the socket at its path when it stops, also when the socket is not its own. | `pentd_does_not_remove_a_socket_that_another_process_put_at_its_path` |
| pentd removes a socket where another process listens. | `pentd_does_not_take_a_socket_where_another_process_listens` |
| The pentd of systemd does not wait for the lock. | `an_activated_pentd_waits_for_the_lock_of_a_pentd_that_stops` |
| The client waits the full 3 s for a pentd that stopped. | `pent_run_does_not_wait_for_a_pentd_that_cannot_start` |
| pentd does not pause after a failed `accept(2)`. | `pentd_does_not_spin_at_the_limit_of_file_descriptors` |
| A session may answer. A session may watch. A hold after another message is accepted. | `pentd_refuses_a_bad_answer_and_a_message_of_the_wrong_role` |
| An answer resolves only its own question. | `one_wide_answer_resolves_each_question_inside_its_width` |
| An open question does not keep pentd alive. | `a_late_answer_becomes_a_rule_and_the_open_question_keeps_pentd_alive` |
| pentd sends a question that is too long, and the writer drops it. | `a_question_too_long_for_one_line_is_refused_and_the_numbers_stay_true` |
| The end of a connection does not remove its watcher. | `a_watcher_that_closes_its_side_gets_the_end_of_the_connection` |
| A failed write of a rule counts as kept. A failed write resolves with the asked scope. pentd sends no `rule_not_kept` before the verdicts. | `a_rule_that_pentd_cannot_write_gives_a_verdict_for_this_run_and_an_error` |
| A full outbox does not close its connection. | `pentd_closes_a_watcher_that_does_not_read` |
| A sensitive question takes a wide entry of its menu. | `a_sensitive_question_takes_only_its_exact_target_whatever_its_menu` |
| The client keeps the replies of expired questions. | `the_replies_of_expired_questions_go` |
| An ask that the client cannot encode counts as a lost connection. | `an_ask_that_cannot_be_one_line_fails_alone` |
| A new question gives no signal to the hook. | the three tests of `notify::` in `tests/pentd/notify.rs` |
| The questions of the window do not belong to its run. The hook has no window. | `one_burst_gives_one_run_with_the_number_of_open_questions` |
| The socket from systemd keeps no `FD_CLOEXEC`. | `the_hook_does_not_get_the_socket_from_systemd` |
| pentd takes any menu entry as the target. | `a_target_must_have_the_kind_of_the_access_and_cover_it` |
| A watcher that answers gets each verdict two times. A second `Watch` adds the connection again. | `a_watcher_that_answers_gets_one_verdict_and_a_second_watch_changes_nothing` |
| A connection counts only after its first message. | `a_new_connection_keeps_pentd_alive_before_its_first_message` |
| A run has no limit of open questions. | `one_session_has_at_most_the_limit_of_open_questions` |
| The sandbox does not mask the runtime directory of pent. | `a_flag_that_names_a_parent_does_not_bring_back_the_socket_of_pentd` |
| pentd keeps the number of the session that the event names. pentd keeps an allow as a refusal. | `denials::tests::only_a_refusal_is_kept_with_the_number_of_its_session`, `pent_denials_shows_the_refusals_of_each_session` |
| A client that is not a session may send an event. A session may forget a rule. A session may read the refusals. | `only_a_session_sends_events_and_a_session_cannot_read_or_forget` |
| A forget with a target removes each rule of the key. | `pent_rules_forget_goes_through_pentd_and_keeps_the_other_rules`, `a_forget_by_target_removes_only_that_target` |
| A forget of a key with no rule writes a file. | `pent_rules_forget_goes_through_pentd_and_keeps_the_other_rules` |
| The refusals of an ended session stay for ever. | `denials::tests::an_ended_session_stays_for_its_time` |
| The limit of ended sessions is off. | `denials::tests::the_oldest_ended_session_goes_above_the_limit` |
| A full session keeps its oldest refusals. | `denials::tests::a_session_keeps_its_newest_refusals` |
| The answer to a question that went during the write gives no error. A kept rule for a question that went gives `unknown_question`. | `hub::tests::answers::the_client_gets_an_end_when_its_question_went_or_its_rule_was_not_kept` |
| The queue gives a verdict for the answered question also when the question went. | `queue::tests::writes::a_question_that_goes_during_the_write_gets_no_verdict` |
| A client ignores `PENT_REPLY_WAIT_MS` and waits 10 s. | `a_client_stops_when_pentd_does_not_reply` |
| The reply to `questions` goes as one outbox item for each message. | `a_list_longer_than_the_outbox_reaches_the_client_whole` |
| Each verdict goes to the session as its own outbox item. | `a_wide_answer_for_more_questions_than_the_outbox_reaches_each_one` |
| pentd keeps the class of the `Ask`. pentd keeps the menu of the `Ask`. An access in the pent class gets a question. | `pentd_computes_the_class_and_the_menu_and_ignores_those_of_the_session` |
| A fresh code ignores the codes that are taken. | `random::tests::a_taken_number_is_never_given` |
| A batch of events ignores the reserve of the outbox. A loss of events is silent. The end of a session comes before its last events. | `hub::tests::watchers::a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss` |
| A new watcher does not flush the other watchers first. | `hub::tests::watchers::a_new_watcher_gets_the_sessions_the_questions_and_the_recent_events` |
| A refusal goes only to the recent events. | `denials::tests::the_recent_events_keep_each_kind_and_the_refusals_survive_a_flood` |
| The monitor answers with the first place of the menu. | `model::tests::answers::an_answer_names_the_selected_width_and_scope`, `pent_monitor_answers_with_a_width_and_shows_the_new_rule` |
| The monitor does not escape the command line of a session. | `view::tests::the_questions_show_by_key_with_the_menu_of_the_selected_one` |
| The rules tab does not load the rules when it opens. | `model::tests::tabs::the_rules_tab_loads_the_rules_when_it_opens_and_after_a_kept_answer`, `pent_monitor_answers_with_a_width_and_shows_the_new_rule` |
| A deny refuses the narrower kinds, as an allow permits them. | `rule::tests::a_deny_refuses_its_kind_and_the_wider_kinds_only` |
| A subtree in a menu may hold a location of the guard list. | `class::tests::a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential` |
| pentd drops an old orphan with no message to the watchers. | `hub::tests::watchers::each_watcher_learns_that_an_old_orphan_is_gone` |
| A watcher that answers gets its batch after the broadcast. | `hub::tests::answers::a_watcher_that_answers_gets_rule_not_kept_before_the_verdicts` |
| The monitor ignores `gone`. | `model::tests::questions::a_gone_or_unknown_question_leaves_the_screen` |
| An answer with the scope `run` resolves the questions of other sessions. | `model::tests::questions::the_cover_count_follows_the_width`, `queue::tests::answers::the_scope_decides_which_sessions_share_the_answer` |
| The socket policy takes a path inside the runtime directory. | `linux_unixconn::tests::the_policy_never_takes_a_socket_in_the_files_of_pent` |
| pentd classifies only the path as the session sent it. | `classes::tests::each_name_of_a_credential_is_sensitive`, `each_name_of_a_file_of_pent_is_in_the_pent_class` |
| pentd knows only one form of the home directory. | `classes::tests::each_name_of_a_credential_is_sensitive`, `a_normal_file_gets_the_shortest_menu_of_each_name_of_the_home` |
| A merged connection keeps the old start of the idle time. | `server::tests::a_merged_connection_starts_the_idle_time_again` |
| `forget` keeps a rule file with no rules. | `store::tests::rules::forget_keeps_the_other_rules_and_removes_an_empty_file` |

### The chain of deciders, the proxy, DNS and the supervisor

| Mutations | The test that fails |
|---|---|
| An allow rule with a deny rule inside it counts as whole. | `rule::tests::a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows`, `a_deny_inside_a_domain_or_on_a_socket_makes_a_hole` |
| The hole check uses the whole set, so a third rule hides the hole. | `rule::tests::a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows` |
| An exact rule on a directory goes into Landlock. A subtree over a location of the guard list goes into Landlock. The subtree check ignores the kind of the rule. | `decide::tests::grants::the_grants_hold_back_what_a_static_layer_cannot_hold` |
| A wide allow allows a sensitive access. | `decide::tests::chain::only_an_exact_rule_allows_a_sensitive_access` |
| The rules come before the flags. | `decide::tests::chain::the_chain_asks_the_pent_class_then_the_flags_then_the_rules` |
| The chain does not keep an answer for the run. | `decide::tests::questions::an_answer_decides_and_covers_the_rest_of_its_width` |
| An event names a rule as its cause also when a static layer gave the other decision. An address at the proxy becomes a domain in an event. | `decide::tests::events::a_static_event_names_its_cause` |
| The client does not report the number of a question. | `decide::tests::questions::a_deadline_names_its_question`, `client::tests::a_deadline_names_the_number_of_its_question` |
| `pent run` sends no event. | `pent_denials_shows_the_refusals_of_a_real_run` |
| The flush of a session waits for nothing. | `decide::tests::questions::an_answer_decides_and_covers_the_rest_of_its_width`, `decide::tests::events::a_static_event_names_its_cause` |
| An exec rule goes only into the execute list. A write rule must hold only as a write. A rule path with a trailing `*` goes into Landlock. | `decide::tests::grants::a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| A wide answer names a sensitive access. | `decide::tests::chain::a_sensitive_access_names_its_exact_answer` |
| The queue of events has no limit. | `client::tests::the_queue_of_events_has_a_limit` |
| The proxy does not ask the decider. | `proxy::tests::policy::a_name_off_the_allowlist_waits_for_the_decider` |
| A SNI name equal to the request asks again. A TLS SNI name waits for a question. | `proxy::tests::policy::a_sni_name_never_waits_for_a_question` |
| The event of the proxy ignores the hook decision. | `decide::tests::questions::a_deadline_names_its_question` |
| `pent run` gives the proxy no decider. | `a_proxy_question_waits_for_a_deny` |
| A "deny" of DNS goes upstream. The deadline of DNS gives `REFUSED`. A refusal of DNS gives `NXDOMAIN`. | `dns::tests::policy::a_name_off_the_allowlist_goes_upstream_only_after_an_allow` |
| The session keeps no verdict. The chain does not take the kept verdicts. | `decide::tests::questions::a_late_answer_applies_to_the_next_access` |
| A Unix socket off the list never asks. A denied Unix socket gets `ECONNREFUSED`. | `a_unix_socket_question_decides_the_connection` |
| A denied port gets `EACCES`. | `a_port_question_decides_the_connection` |
| The supervisor waits for the question itself, with no worker thread. | `a_question_does_not_stop_the_other_connections` |
| A resolver socket asks. | `linux_unixconn::tests::a_question_asks_only_for_an_existing_path_outside_pent` |
| `--network blocked` asks. | `network_blocked_asks_no_question_for_a_socket` |
| The default mode is `blocked`. | `a_dns_question_waits_for_a_deny`, `run::tests::the_default_is_the_proxy_which_asks` |
| A port asks when the host does not serve it. | `a_port_that_the_host_does_not_serve_asks_no_question` |
| The path as the program wrote it does not count. | `a_known_decision_of_a_socket_asks_no_question` |
| An old hook decision names a later event. | `decide::tests::events::an_old_hook_decision_names_no_later_event` |

### The base of the sandbox and the workspace

| Mutations | The test that fails |
|---|---|
| `/dev/shm` is not a private directory. | `test_dev_shm_is_private` |
| Landlock gives no right on `/dev/shm`. | `test_python_multiprocessing_works` |
| The base gives no right on `/sys/devices/system/cpu`. The base gives no limit file of the cgroup. `cgroup.procs` is a limit file. | `test_cpu_and_cgroup_limits_are_readable` |
| The child gets no mask over `/etc/machine-id`. The machine identifier is the same in each run. The stage of the machine identifier stays. | `test_machine_id_is_random_for_each_run` |
| Each directory of `PATH` is in the base. | `test_a_path_dir_outside_the_system_paths_is_not_in_the_base`, `a_path_directory_below_a_private_directory_stays_hidden` |
| An allow of the path as the program wrote it opens the canonical target. | `an_allow_of_a_link_does_not_open_its_target` |
| The pin does not check that its descriptor leads back to the path. | `linux_unixconn::tests::a_pin_refuses_a_link_in_the_path_and_a_file_that_is_no_socket` |
| The supervisor connects through the path, not through the descriptor. | `linux_unixconn::tests::a_pinned_socket_keeps_its_target_after_a_swap_of_the_path` |
| A wide deny answer does not name a sensitive access. | `decide::tests::chain::a_wide_deny_answer_decides_a_sensitive_access` |
| A DNS query that waits for a question takes no slot of its own limit. | `dns::tests::policy::the_waiting_questions_have_their_own_limit` |
| `DecidedBy::decision` gives the opposite decision. | `protocol::tests::only_a_deny_a_deadline_and_a_hidden_file_are_refusals` |
| The mask of the machine identifier binds one file two times. | `linux::tests::masks::the_machine_id_mask_covers_each_copy_one_time` |
| The forbidden directories keep only the form of the caller. | `linux_unixconn::tests::a_question_asks_only_for_an_existing_path_outside_pent` |
| `-w` takes the next word as its directory. | `cli::tests::the_workspace_flag_takes_its_directory_only_after_an_equals_sign` |
| Landlock gives the working directory a right without `-w`. The sandbox ignores the workspace of the CLI. `-w=DIR` gives the working directory instead of DIR. | `test_the_workspace_is_in_the_base_only_with_the_flag` |
| The flag layer has no rule for the workspace. | `decide::tests::flags::the_workspace_flag_gives_each_kind_in_its_subtree` |
| A workspace that is a file does not stop the run. | `test_a_workspace_that_is_not_a_directory_stops_the_run` |
| The questions take the slots of the connections. | `linux_watch::tests::workers::the_questions_never_take_the_slots_of_the_connections` |
| A domain question takes no slot of the shared limit. | `state::tests::the_questions_that_wait_have_one_shared_limit` |
| A server starts with a question limit that is not below its slots. | `state::tests::a_server_needs_more_slots_than_the_questions` |
| Only `.pent` of the workspace is read-only. | `test_dot_pent_of_the_cwd_stays_read_only_under_a_write_flag` |
| The directories of pent get no mask. The mask of the directories of pent is writable. | `test_a_flag_over_a_parent_does_not_open_the_files_of_pent` |
| A flag gives only the path as written. | `decide::tests::flags::a_flag_through_a_link_gives_both_forms` |
| A flag over a guard location gives no warning. | `decide::tests::flags::a_flag_over_a_guard_location_gives_a_warning` |

### FUSE and the grafts

| Mutations | The test that fails |
|---|---|
| The mount options give the numbers in base 10 only. | `linux_fuse::tests::units::option_text_has_the_numbers` |
| The mount options fill the last byte, which must stay NUL. | `linux_fuse::tests::units::option_text_is_cut_and_keeps_the_nul` |
| A name `..` passes the check of one component. | `linux_fuse::tests::units::component_refuses_names_that_leave_the_directory` |
| A time before 1970 keeps its nanoseconds as they are. | `linux_fuse::tests::units::negative_times_survive` |
| A create does not set the mode of the request. | `linux_fuse::tests::operations::create_write_and_modes` |
| `rmdir` removes with the flags of `unlink`. | `linux_fuse::tests::operations::rename_unlink_mkdir_and_rmdir` |
| `setattr` ignores the size. | `linux_fuse::tests::operations::setattr_mode_size_and_times` |
| The next offset of a listing is the offset of the entry itself. | `linux_fuse::tests::operations::readdir_lists_all_names` (the listing never ends; the time limit of the test stops it) |
| `access` always allows. | `linux_fuse::tests::operations::symlink_exec_access_and_statfs` |
| A known inode gets a new node. | `linux_fuse::tests::operations::a_node_follows_its_inode_after_a_host_rename` |
| The answer to `INIT` has no `FUSE_PARALLEL_DIROPS`. The server waits for each request thread. The pool has one worker at most. | `linux_fuse::tests::operations::a_slow_lookup_blocks_no_other_lookup_in_its_directory` |
| The mount has no `MS_NOSUID`. | `linux_fuse::tests::operations::the_mount_has_nosuid_and_nodev` |
| The program does not enter a nested user namespace. `openat2` follows a symbolic link. A read grant is not read-only. `open_tree` has no `AT_RECURSIVE`. The helper stays dumpable. The server opens the area on the host, not through the source of the child. The hook changes to the working directory before the FUSE mounts. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` |
| The hook does no `stat` of the FUSE roots. | `linux_graft::tests::by_hand::a_graft_during_a_run_holds_and_the_program_cannot_remove_it` (the rule of the second area is on its parent; a rule on the area itself opens it and hides this mutant) |
| No Landlock rule on the FUSE roots. | `linux_graft::tests::areas::an_area_of_the_host_applies_the_grants_and_its_rule_covers_a_graft` (with the home below `/tmp` the rule on `/tmp` hides this mutant) |
| The rules of a private directory reach into an area. An open for `execve` counts as a read. A create needs no right. The FUSE policy drops the rule of a missing path. An area below a private directory is not bound back. | `linux_graft::tests::areas::the_home_area_applies_the_grants_and_its_rule_covers_a_graft` |
| A rename checks only its target. | `linux_graft::tests::areas::an_area_of_the_host_applies_the_grants_and_its_rule_covers_a_graft` (the move of a read-only file) |
| A lookup does not hide the files of pent. A listing shows the names of the pent class. A new temporary sibling gets no target. A traversal rule above an area gives a listing in it. The decision sends no event. | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden` |
| Each entry operation, also on an old file, takes the answer of a similar name. | `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden` (`rm .claude.json.bak`) |
| `require` does not check the pent class. | none: equivalent in normal use. The lookup hides such a path first, so no operation reaches `require` with it; the check is a second layer. |
| A missing name gets no negative entry. The events of the watch drop no entry. No directory gets a watch. | `linux_fuse::tests::caches::a_missing_name_is_cached_until_the_host_makes_it` |
| No graft at the start. A read graft has no `MOUNT_ATTR_NOEXEC`. An execute-only grant becomes a graft. An allow grafts no answer. | `linux_graft::tests::plans::the_grants_and_an_answer_become_grafts` |
| The quick check of the pent class takes a sensitive path. | `classes::tests::the_quick_check_of_the_pent_class_takes_the_real_names` |
| An open keeps no page cache. A change of a file drops no cache. The watch has no events of a change. | `linux_fuse::tests::caches::a_kept_file_cache_drops_at_a_change_of_the_host` |
| The helper attaches no hole. Pent sends no hole. | `linux_graft::tests::plans::a_graft_keeps_its_holes_with_fuse` |
| The server asks `known` first, so a known rule gives no target and no graft. | `linux_graft::tests::plans::a_graft_keeps_its_holes_with_fuse` (the fake decider knows the rule; with a decider that knew nothing, this mutant survived) |
| A missing place directly in the width gets the width as its hole. A directory of pent inside the width gives a graft. | `classes::tests::a_graft_gets_a_hole_for_each_sensitive_place` |
| A watched entry gets the short validity time. A change of the mode drops no attributes. | `linux_fuse::tests::caches::a_watched_entry_lives_long_and_drops_at_a_change` |
| A move or a new name in a watched directory drops no entry. | `linux_graft::tests::by_hand::a_graft_goes_away_when_the_host_moves_or_replaces_its_directory` |
| A width that cannot be one graft lists no children. | `linux_graft::tests::plans::a_width_that_cannot_be_one_graft_grafts_its_safe_children`, `linux_graft::tests::units::the_child_plans_skip_links_and_stop_at_the_limit` |
| The grafts at the start keep only the whole width. The grafts of an answer keep only the whole width. | `linux_graft::tests::plans::a_width_that_cannot_be_one_graft_grafts_its_safe_children` |
| The child grafts have no limit. A link or a file becomes a child graft. Each child gets a plan, with no limit. | `linux_graft::tests::units::the_child_plans_skip_links_and_stop_at_the_limit` |
| A write graft keeps its deep holes. | `linux_graft::tests::plans::a_write_graft_keeps_each_hole_directly_in_the_width` (the program renamed the parent of the hole) |
| A lookup watches its directory after the open. | `linux_fuse::tests::caches::a_name_made_just_after_the_first_lookup_becomes_visible` |
| An overflow of the watch drops nothing. An overflow lists no watched directory. An overflow drops no cache of a file. | `linux_fuse::tests::caches::an_overflow_of_the_watch_drops_each_cache` |
| A node with a new path keeps its decided opens. | `linux_graft::tests::areas::a_file_that_the_host_moves_is_checked_again_at_its_new_path` (the program read the file at a path with no grant) |
| The check of a hole looks only at the kinds of a write or an exec. | `decide::tests::sandbox::a_graft_needs_a_clean_subtree` |
| The attributes in a watched directory live one hour. | `linux_fuse::tests::caches::a_write_through_a_shared_mmap_becomes_visible` (with `cat` the mutant survived: after a read the `fstat` of `cat` asks for the attributes anyway; the test reads with a plain `read`) |
| The server does not ask for `FUSE_AUTO_INVAL_DATA`. | `linux_fuse::tests::caches::a_write_through_a_shared_mmap_becomes_visible` |

### The agent

| Mutations | The test that fails |
|---|---|
| The queue does not check the session of a question. The deny of the agent keeps the source `human`. | `hub::tests::agent::the_agent_of_a_session_denies_only_its_own_questions` |
| The deny of the agent takes the widest place of the menu. | `hub::tests::agent::the_deny_of_the_agent_names_the_exact_target` (a question of a port has one place, so the first test did not see it) |
| `pent run` does not relay a deny. `pent run` does not relay a skip. `pent run` gives no exec access to its own binary. The normal end of the run does not drop the socket of the agent. `pent questions --json` writes a skip with no tag. | `pentd::agent::the_agent_can_deny_and_skip_but_never_allow` |
| An idle connection to `agent.sock` has no time limit. | `agent::tests::an_idle_connection_frees_its_place_and_the_drop_removes_the_socket` |

### The advisor and the private sockets

| Mutations | The test that fails |
|---|---|
| The supervisor takes a socket of any device as private. | `containment_supervisor::refused::a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not` |
| The advisor decides. | `hub::tests::advisor::the_advisor_only_advises`, `hub::tests::advisor::the_advisor_never_decides` |
| A skip does not ask the advisor again. | `hub::tests::advisor::the_advisor_only_advises` |
| A server on a host that is not loopback is taken. | `pent_settings::tests::the_advisor_server_is_on_loopback_only` |
| The classifier does not put the port of the advisor in the pent class. | `class::tests::the_port_of_the_advisor_is_in_the_pent_class_and_gets_no_menu`, `decide::tests::grants::no_rule_opens_the_port_of_the_advisor` |
| `Classes::of_user` drops the port or the key file of the advisor. | `classes::tests::the_port_and_the_key_of_the_advisor_are_in_the_pent_class` |
| A rule on the port of the advisor goes into the static ports. | `decide::tests::grants::no_rule_opens_the_port_of_the_advisor` |
| `--localhost` opens the port of the advisor. | `run::tests::the_localhost_status_names_the_ports` |
| The API key takes any byte. | `server::tests::the_api_key_is_one_word_from_an_absolute_file` |
| The reply has no limit of bytes. The read has no limit of time. | `server::tests::a_bad_server_gives_an_error_and_no_answer` |
| The advisor does not see the questions of the load. | `hub::tests::advisor::a_question_during_the_load_gets_its_advice_later` |
| The supervisor never finds a private socket (the old limit). | `containment_supervisor::refused::a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not`, `security_linux_sandbox::private_dirs::test_python_multiprocessing_works` |

### Notes on the checks by hand

- One mutant survives and is equivalent: a bind of the machine identifier
  with no read-only remount. Landlock gives `/etc` no write right, and the
  file has the mode `0444`, so the write fails on both forms.
- The check of the notification after a question (`notif_id_valid` in
  `ask_unix` of `linux_watch/connect.rs` and `ask_port` of
  `linux_watch/host_loopback.rs`) has no test. It needs a
  task that ends while its question waits.
- The removal of the call `decider.flush()` in `run.rs` survives
  `pent_denials_shows_the_refusals_of_a_real_run`: the final drain of the
  run gives the session time to send the events. The mutant of the flush
  itself dies in the unit tests.
- Several tests did not stop on their mutant in their first form: they
  waited with no limit, or the drain limit of the writer ended the
  connection first. Each test has a time limit now.
- A mutation by hand leaves a restored file with an older time than the
  last build, so the next `cargo test` can run the mutant. Touch each
  restored file.

## The runs of 2026-10-25

These runs used `cargo mutants` by hand (`-j 3`, a timeout of about five
times the test suite, `--cargo-test-arg=--lib` in the second run). The
crate `pent-rules` had the name `pent-profile`. The line numbers are of the
trees of the runs. The old flow (2026-12-06) removed `trust.rs` (the atomic
write and its nonce moved to `private_file.rs`), `summary.rs`, `name.rs`,
`doc.rs`, `render.rs` and `review.rs`.

### The first run

| File | Mutants | Unviable | Survivors before | Survivors after | Rate before | Rate after |
|---|---:|---:|---:|---:|---:|---:|
| `pent-settings/src/trust.rs` | 43 | 10 | 13 | 6 | 39 % | 18 % |
| `pent-profile/src/name.rs` | 18 | 3 | 5 | 0 | 33 % | 0 % |
| `pent-proxy/src/inspect.rs` | 70 | 1 | 16 | 3 | 23 % | 4 % |
| `pent-proxy/src/dns.rs` | 150 | 6 | 29 | 10 | 20 % | 7 % |
| `pent-settings/src/store.rs` | 87 | 16 | 11 | 1 | 15 % | 1 % |
| `pent-profile/src/summary.rs` | 235 | 11 | 21 | 4 | 9 % | 2 % |
| `pent-proxy/src/netaddr.rs` | 33 | 3 | 2 | 0 | 7 % | 0 % |
| `pent-profile/src/psl.rs` | 22 | 0 | 1 | 1 | 5 % | 5 % |
| `pent-proxy/src/filter.rs` | 58 | 5 | 2 | 0 | 4 % | 0 % |
| `pent-profile/src/guard.rs` | 18 | 3 | 0 | 0 | 0 % | 0 % |
| `pent-profile/src/doc.rs` | 10 | 0 | 0 | 0 | 0 % | 0 % |
| **Total** | **744** | **58** | **100** | **25** | **14.6 %** | **3.6 %** |

The seams run measured the five changed files again: `trust.rs` 6 → 1,
`store.rs` 1 → 0, `inspect.rs` 3 → 3, `dns.rs` 10 → 6, `summary.rs` 4 → 2.
It found seven more survivors (five in `dns.rs`, two in `summary.rs`); new
tests kill six, and the seventh is equivalent.

### The second run

| File | Mutants | Unviable | Survivors before | Survivors after | Rate before | Rate after |
|---|---:|---:|---:|---:|---:|---:|
| `pent-proxy/src/server.rs` | 53 | 15 | 19 | 0 | 50 % | 0 % |
| `pent-settings/src/loader.rs` | 15 | 0 | 6 | 3 | 40 % | 20 % |
| `pent-proxy/src/lib.rs` | 67 | 15 | 8 | 3 | 15 % | 6 % |
| `pent-profile/src/event.rs` | 10 | 3 | 1 | 0 | 14 % | 0 % |
| `pent-profile/src/render.rs` | 121 | 3 | 15 | 0 | 13 % | 0 % |
| `pent-settings/src/lib.rs` | 27 | 1 | 3 | 0 | 12 % | 0 % |
| `pent-proxy/src/proxy.rs` | 68 | 14 | 3 | 0 | 6 % | 0 % |
| `pent-profile/src/review.rs` | 24 | 1 | 0 | 0 | 0 % | 0 % |
| **Total** | **385** | **52** | **55** | **6** | **16.5 %** | **1.8 %** |

### The survivors that mattered most

A test kills each one now.

- `Inspect::for_port` could return `None` for each port (`inspect.rs:58:9`).
  The proxy then relays each connection with no host check, so domain
  fronting works. Test: `the_proxy_does_not_relay_a_fronted_host`.
- The name of the temporary file of a private write could be a constant
  (`nonce_from`). A process that guesses the name can put a link there; `O_EXCL`
  and `O_NOFOLLOW` stop the write, but the session fails. Tests:
  `the_next_name_wins_when_the_first_name_exists`,
  `ten_thousand_nonces_hold_no_duplicate_and_the_low_bits_vary`.
- A DNS compression pointer could point forward, or lose the high byte of
  an offset above 255. Tests: `read_name_rejects_a_pointer_that_points_forward`,
  `read_name_follows_a_pointer_above_offset_255`.
- An upstream answer with any response code could end the resolution
  (`dns.rs:921:32`). Test:
  `an_upstream_error_code_makes_the_server_try_the_next_one`.
- `ProxyConfig` could lose a setting on the way to the DNS server and the
  TCP proxy (seven fields; each one fell back to its default in silence).
  Test: `each_setting_reaches_the_configuration`.
- `ProxyHandle::is_running` could answer `true` for ever, and
  `ProxyHandle::shutdown` could do nothing.
- A name that does not resolve could get the outcome `Denied`
  (`proxy.rs:488:21`).
- The limit of the HTTP CONNECT head could be a value that the head
  reaches (`proxy.rs:1132:22`).
- The eviction of the IP cache could pick any address (`lib.rs:247:9`).

### Equivalent survivors

| Mutant | Why |
|---|---|
| `psl.rs:262:26` `\|\|` to `&&` in `wildcard_allowed` | A name with no dot is always its own public suffix, so `(a && b) \|\| c` has the same value as `a \|\| b \|\| c`. |
| `dns.rs:326:66`, `dns.rs:499:27`, `dns.rs:499:36`, `dns.rs:500:27`, `dns.rs:861:31`, `dns.rs:864:30`, `inspect.rs:163:17`, `inspect.rs:164:17` (`\|` to `^`); the second run found them at `dns.rs:346:66`, `519:27`, `519:36`, `520:27`, `883:31`, `886:30`, `inspect.rs:227:17`, `228:17` | Each one joins bit fields that do not overlap. For disjoint bits, `\|` and `^` give the same result. |
| `inspect.rs:162:39` `<<` to `>>` in `Cursor::u24` | The high byte of the 24-bit handshake length is always zero: a TLS record body is at most 16,384 bytes plus the permitted expansion. |
| `nonce_from` (`private_file.rs`, `nonce` in `trust.rs` at the run) `^` to `\|` | The seed is `nanos ^ secs.rotate_left(32)`. The two parts have no common bit while the clock is below 2^32 seconds (before the year 2106). |

### The seams

| File | Seam |
|---|---|
| `private_file.rs` | `create_new_private_from` takes the source of the names; `create_new_private` gives it `temp_names`. `nonce_from` takes the value of the clock. |
| `dns/config.rs` | `DnsServerConfig::read_resolvers` takes the path of the resolver file; `read_system_resolvers` gives it `/etc/resolv.conf`. |
| `inspect.rs` | `InspectPorts` holds the two ports of the inspection (443 and 80 by default). `Inspect::for_port_in` takes the value; `Inspect::for_port` reads the value of the process. |
| `cache.rs` (`pent-proxy`) | `ResolutionCache` takes the time: `insert_at`, `lookup_at`, `lookup_all_at`. Thus `test_resolution_cache_drops_an_entry_that_expires_at_the_time_of_the_check` reaches an expiry equal to the time of the check. |
| `loader.rs` | `ConfigLoader::load` and `global_config_path` take the directories (`Option<&PentDirs>`), and `PentDirs::from_vars` is public. |
| `pent-settings` | The helper program `pent-dirs-probe` prints the pent directories. A test of `tests/dirs_without_home.rs` runs it in a child process with the environment that it wants. |

The second run left five survivors that needed the seams of `lib.rs` and
`loader.rs`. The seams exist now, and their tests run with no `#[ignore]`.
No run measured these mutants again.

### Lessons of the runs

- **A false catch is worse than a survivor.** Four mutants of `lib.rs`
  counted as caught only because tests with fixed ports failed with
  `AddrInUse` at the same time. Each test binds port 0 now.
- **A mutant can hang the test binary.** Five mutants of `proxy.rs` (in
  `pump`, `send_success`, `build_socks5_response`) made reads wait for
  ever. Each read of a test has a time limit of 5 s now, and the relay
  tests run on a runtime with two threads.
- **A test on a machine with no home directory** needs an environment with
  no `HOME` and no XDG variable, and a user that the database does not
  know (`unshare --user --map-user=61234 -- <program>`). The test must not
  change its own environment: it runs `pent-dirs-probe` or `pent` in a
  child process.

## The open points

- **The ports of the inspection are not a setting of the session.**
  `InspectPorts` is a value of the process, and only a test changes it.
  The fix: put the field in `ProxyConfig`, and give the value to
  `TcpProxy`.
- **No full run covers the code after 2026-10-25.** This is most of
  `pent-rules`, the store of the rules, all of `pent` and all of
  `pent-sandbox`. The tests of `pent-sandbox` unshare namespaces, mount
  FUSE and tmpfs, and run a seccomp supervisor: one mutant can leave a
  mount or a process behind. `linux.rs`, `linux_fuse/`, `linux_graft/`
  and `linux_watch/` hold most of the containment. Start with
  `devkit mutate` on one crate.
