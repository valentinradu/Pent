# The rules in `pent run`

This report lists the security properties of the rules in `pent run`: the
key, the chain of deciders, the grants that the rules give to the static
layers, the questions, and the events of a run, with the test of each
property.

## Scope

- `crates/pent/src/commands/run.rs` and `run/`: the key and the start of
  a run (`start.rs`), the network (`network.rs`), the paths of the static
  layers (`paths.rs`), and the events of a run.
- `crates/pent/src/commands/decide.rs` and `decide/`: the chain of
  deciders (`Decider`), the rules of the flags (`FlagLists`, `flags.rs`),
  the grants (`Grants`, `grants.rs`), the events (`events.rs`) and the
  deciders of the proxy and of the sandbox (`proxy.rs`, `sandbox.rs`).
- `crates/pent-rules/src/rule/set.rs`, `RuleSet::is_whole`: the allow
  rules that hold on their whole width.
- `crates/pent-rules/src/class/guard_spots.rs`,
  `Classifier::subtree_holds_guard`.
- `crates/pent/src/daemon/client.rs`: the events, the flush and the wait
  of a question.
- `crates/pent-proxy/src/decider.rs` (`DomainDecider`, `DomainVerdict`),
  `state.rs` (`SharedState::decide_domain`), `proxy/check.rs` and `dns.rs`:
  the questions of the proxy and of DNS.
- `crates/pent-sandbox/src/linux_procfacts.rs` (`Caller`) and
  `crates/pent-rules/src/place.rs` (`describe_place`): the context of a
  question.
- `crates/pent-sandbox/src/config.rs` (`AccessDecider`),
  `linux_watch/connect.rs` (`ask_unix`), `linux_watch/host_loopback.rs`
  (`ask_port`), `linux_watch/workers.rs` (`defer_job`) and
  `linux_unixconn/policy.rs` (`UnixPolicy::askable`): the questions of the
  supervisor.
- The FUSE server asks for the files ([fuse.md](fuse.md)).

## The flow

`pent run` reads the rules of its key and of its profiles. At the start
the rules go into the static layers: Landlock, the grafts, the list of the
proxy, the list of the sockets and the list of the ports. An access that
no static layer gives goes to the chain of deciders: a request of the
proxy, a DNS query, a connection to a Unix socket or to a port of the
host, and a file access in a FUSE area. The chain can ask pentd a
question.

## Threat model

The program is hostile. It cannot write the rules: the sandbox hides the
state directory of pent (`~/.local/state/pent`), and pentd is the only
writer. But a rule can be wider than its author meant, by a hand edit or by
a wide answer, and the static layers cannot make a hole in a grant. Thus:

- A grant must never give more than the rules give. When a static layer
  cannot hold a rule exactly, the rule waits for a question.
- A sensitive path (a credential, a file that runs code later) and the
  files of pent must never come from a wider rule.
- An event must name the true cause of a decision, because the human reads
  `pent denials` to choose the next rules.

## How to run the tests

```bash
cargo test -p pent --bin pent decide
cargo test -p pent-rules rule
cargo test -p pent --test pentd pent_denials_shows_the_refusals_of_a_real_run
```

## The properties

| ID | Property | Test |
|---|---|---|
| RN-1 | The key is `--key NAME`, else the file name of the command. A name that is not a valid key stops the run, and the message names `--key NAME`. A key of a shell or an interpreter gives a warning: each program that runs through it shares its rules. | `run::tests::a_key_comes_from_the_flag_or_the_command` |
| RN-2 | `pent run` reads only the rules of its key and of the profiles of the key (RF-14 in [rules.md](rules.md)). With no rule file, the program gets only the base. A rule file that is not valid, or a link at its path, stops the run before the program starts, with an error that names the file. | `e2e_linux::run_rules::run_without_rules_has_only_the_base`, `store::tests::rules::a_bad_file_is_an_error_that_names_the_file_and_the_field`, `store::tests::rules::a_symbolic_link_at_the_path_is_not_followed`, `run_cli::test_run_with_a_bad_rule_file_names_the_file` |
| RN-3 | An allow rule goes into a static layer only when no deny rule covers a point inside its width, and no other layer narrows it (LY-4 in [policy.md](policy.md)). The check takes each deny rule with the allow rule alone, so a third rule cannot hide a hole. It covers each kind that the sandbox gives: Landlock lets a write grant run a file, so a write rule must also hold as an exec rule. An exec rule also goes into the read list, because the execute list gives no read and an exec rule includes the read. | `rule::tests::whole::a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows`, `a_deny_inside_a_domain_or_on_a_socket_makes_a_hole`, `decide::tests::grants::the_grants_hold_back_what_a_static_layer_cannot_hold`, `differential_profile_kernel::limits::a_deny_rule_inside_an_allow_rule_wins`, `decide::tests::grants::a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| RN-4 | An exact file rule on a directory stays out of Landlock, because Landlock gives the whole tree below a directory. So does a path that is not UTF-8 or that ends with `*`: the sandbox takes a path as text and reads a trailing `*` as a pattern, so it would give another path. | `the_grants_hold_back_what_a_static_layer_cannot_hold`, `differential_profile_kernel::limits::an_exact_rule_on_a_directory_gives_no_child`, `a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| RN-5 | These rules stay out of Landlock: a file rule in the pent class, and a subtree rule with a sensitive base or over a location of the guard list (a credential, a file that runs code later, a directory of pent). The check uses the kind of the rule: a read rule may cover `~/bin` (the guard stops only a write), and a write rule may not. Without the home directory, no subtree rule goes into Landlock. Pent warns about each such rule, except in a FUSE area: there the chain applies it (KC-8 in [fuse.md](fuse.md)), and a credential still needs an exact rule. | `the_grants_hold_back_what_a_static_layer_cannot_hold`, `differential_profile_kernel::limits::a_rule_on_the_whole_home_directory_gives_no_sensitive_file`, `differential_profile_kernel::table::the_rules_and_the_kernel_agree` (the rows of `~`), `a_flag_that_names_a_parent_does_not_bring_back_the_socket_of_pentd` |
| RN-6 | The chain asks in this order: the pent class (`ENOENT` for a file, a refusal for another access), the layers of the policy (the flags, the global layer and the project layers, LY-1 in [policy.md](policy.md)), the answers of this run, and last a question to pentd. The pent class includes the runtime directory of pentd. | `decide::tests::chain::the_chain_asks_the_pent_class_then_the_flags_then_the_rules`, `classes::tests::each_name_of_a_file_of_pent_is_in_the_pent_class` (the runtime directory, also through a link) |
| RN-7 | Only an exact rule or an exact answer allows a sensitive access. A wider allow does not count, and the access asks. A deny of any width refuses it at once, with no question. | `decide::tests::chain::only_an_exact_rule_allows_a_sensitive_access`, `a_wide_deny_answer_decides_a_sensitive_access` |
| RN-8 | Without pentd, an access that needs a question gets a refusal of the base at once. | `decide::tests::chain::without_pentd_an_open_access_is_a_refusal_of_the_base` |
| RN-9 | An answer applies at once for the rest of the run, also to another access inside its width, with no new question. A deadline does not: the next access asks again. | `decide::tests::questions::an_answer_decides_and_covers_the_rest_of_its_width`, `a_deadline_names_its_question` |
| RN-10 | An event names its cause: the flag, the rule or the answer with the same decision, else the base. A rule that allows an access that a static layer refused is not the cause. An event of a deadline names the code of its question. For a sensitive access, the cause is an exact allow answer, never a wider one; a deny answer of any width counts. | `decide::tests::events::a_static_event_names_its_cause`, `decide::tests::questions::a_deadline_names_its_question`, `decide::tests::chain::a_sensitive_access_names_its_exact_answer`, `decide::tests::chain::many_answers_keep_each_question_once_and_name_the_cause` (one pass over the answers, no quadratic step), `decide::tests::chain::a_wide_deny_answer_decides_a_sensitive_access`, `client::tests::a_deadline_names_the_number_of_its_question` |
| RN-11 | An event that cannot name a request gives no event: an IP address at the proxy, an abstract Unix socket. Thus an event never carries a target that a rule file refuses (PR-4). | `decide::tests::events::a_static_event_names_its_cause` |
| RN-12 | A real run sends its events to pentd, and they leave before `pent run` exits. `pent denials` shows each refusal with its cause. | `pent_denials_shows_the_refusals_of_a_real_run` |
| RN-13 | At most 4096 events wait in the queue of a session; a later event goes nowhere. So a slow pentd cannot make `pent run` use memory without a limit. No decision depends on an event. | `client::tests::the_queue_of_events_has_a_limit` |
| RN-15 | A CONNECT or SOCKS request for a name off the proxy list waits for the chain, with no deadline. The wait for the question ends when the client closes the connection, also after data that the proxy did not read yet (the body of a request). Only the wait for the question races with the close: a client that half-closes its socket (`shutdown(SHUT_WR)`) still gets a listed name or a known decision. `peer::closed` watches the close mark of the kernel (`EPOLLRDHUP`) on a second descriptor of the socket, so a later read of the proxy still sees the data. The question stays open. An allow lets the connection through; a deny refuses it. A name of the list connects with no question. The proxy has no observe mode. Above the limit of waiting questions that the proxy and DNS share (RN-18), a request gets the refusal at once (`DomainVerdict::Busy`). | `state::tests::the_questions_that_wait_have_one_shared_limit`, `proxy::tests::policy::a_name_off_the_allowlist_waits_for_the_decider`, `proxy::tests::wait::a_client_that_closes_ends_its_wait`, `peer::tests::a_close_of_the_client_ends_the_wait`, `a_close_after_data_ends_the_wait`, `data_of_the_client_keeps_the_wait`, `the_allowlist_does_not_ask`, `pentd::network_questions::a_proxy_question_waits_for_a_deny`, `a_proxy_question_waits_for_an_allow` |
| RN-16 | A TLS SNI or HTTP `Host` name never waits for a question: the tunnel is open, and the client waits for the server. The name of the request, or a name that the DNS server resolved to the address of the request, has its decision. Another name (domain fronting) needs the list or a decision that the chain knows (a rule, a flag, an answer of this run); else the proxy refuses it. | `proxy::tests::policy::a_sni_name_never_waits_for_a_question`, `test_check_requested_host_sni` |
| RN-17 | The proxy sends one event for each connection. The event takes the cause of the hook decision for the same name and decision: the answer, or the limit of a test (`PENT_QUESTION_LIMIT_MS`). A hook decision waits at most 10 s for its event (`HOOKED_LIFE`), and at most 1024 wait. An older one names no later event; that event takes the cause of the chain. | `decide::tests::questions::a_deadline_names_its_question`, `decide::tests::events::an_old_hook_decision_names_no_later_event`, `an_answer_decides_and_covers_the_rest_of_its_width`, `a_proxy_question_waits_for_a_deny`. |
| RN-18 | A DNS query for a name off the proxy list waits for the chain: pent sends no reply until the answer, and the resolver of the program sends the query again or stops on its own timeout. UDP gives no sign that the resolver stopped, so a UDP query waits at most 12 s (`udp_wait`, past the 10 s of glibc and Go), then gets `SERVFAIL`; the question stays open, and RN-19 gives its answer to the next try. A copy of a waiting UDP query (the same bytes from the same client) gets no task: the reply to the first query, with the same ID, answers it. A TCP query stops to wait for a question when the client closes the connection, also with a second query that pent did not read yet (RN-15); a half-closed client still gets the answer of a listed name. Nothing goes upstream before an allow. A deny gives `REFUSED`. A refusal is never `NXDOMAIN`, so pent never says that a real name does not exist. DNS and the proxy share two limits. The first is 64 waiting names (`SharedState::question_limit`): all the waits for one name share one slot, so the tries of a resolver with new IDs (Go) and the parallel connections of a client (npm, pip) to one name take one slot, and each of them waits. The second is 128 waiting accesses of all names together (`MAX_WAITS`), below the slots of each server. The UDP loop never waits for a slot: when each slot is taken, a query gets `SERVFAIL` at once. Above a limit, an access gets `DomainVerdict::Busy` at once and asks nothing (`SERVFAIL` for DNS, a refusal for the proxy). So the waiting accesses never hold all slots of a server, and a name with a rule still gets its answer. A known verdict and the list take no slot. A server refuses to start when the limit of the waits is not below its number of slots. | `dns::tests::policy::a_name_off_the_allowlist_goes_upstream_only_after_an_allow`, `disallowed_name_gets_refused_and_is_not_forwarded_upstream`, `dns::tests::wait::a_retry_of_a_waiting_query_waits_with_it`, `a_udp_query_waits_at_most_the_udp_wait`, `a_tcp_client_that_closes_ends_its_wait`, `state::tests::the_waits_for_one_name_share_one_slot`, `dns::tests::wait::a_half_closed_tcp_client_gets_the_answer_of_a_listed_name`, `a_full_udp_server_answers_servfail_at_once`, `a_dns_question_waits_for_a_deny`, `the_waiting_questions_have_their_own_limit`, `state::tests::the_questions_that_wait_have_one_shared_limit`, `a_server_needs_more_slots_than_the_questions` |
| RN-19 | A verdict that comes after its access stopped to wait still reaches the chain: the session keeps each verdict (at most 4096), and the chain takes them before it decides. So the next try of the program gets the answer with no new question. | `decide::tests::questions::a_late_answer_applies_to_the_next_access`, `a_late_dns_answer_applies_to_the_next_try` |
| RN-20 | A `connect(2)` to a Unix socket off the list goes to the chain. A rule, a flag or an answer of this run decides at once in the supervisor, with no worker. Else a worker waits for the question, with no deadline. Every 100 ms it checks that the notification is still valid; when a signal or the end of the task ends the call, the wait stops, and the question stays open. It checks the notification again before it connects, so a task that went gets no connection. The chain sees the canonical path and the path as written. A relative path joins the working directory of the task (`/proc/<tid>/cwd`), never that of pent, and the policy refuses a path that stays relative (`UnixAddr::seen_from`). A deny of either form wins, but only the canonical form allows, so a rule for a link of the program does not open its target. The supervisor pins the socket with an `O_PATH` descriptor before the decision and connects through `/proc/self/fd/<n>` (`PinnedSocket`), so a swap of the path does not change the target. An allow gives the child a socket that the supervisor connects on the host; a deny gives `EACCES`. A sensitive socket (Docker, `ssh-agent`) takes only an exact answer of the human (RN-7, QU-5). | `a_unix_socket_question_decides_the_connection`, `a_known_decision_of_a_socket_asks_no_question`, `an_allow_of_a_link_does_not_open_its_target`, `linux_unixconn::tests::a_pinned_socket_keeps_its_target_after_a_swap_of_the_path`, `a_pin_refuses_a_link_in_the_path_and_a_file_that_is_no_socket`, `linux_unixconn::tests::a_relative_path_is_seen_from_the_task` |
| RN-21 | A TCP connection to a host port off the list asks only when the host serves the port. The supervisor reads the listening sockets of the host at most one time each second for a port of the last read, and after 100 ms for another port, so a server that a script starts just before the program shows soon. A port that a rule or an answer allows does not wait for this read. When nothing serves the port, the call stays in the namespace of the child, with no question and no read of the sockets of the child, so a server of the program needs no question. A known decision decides at once; else a worker asks as in RN-20. A deny gives `ECONNREFUSED`. | `a_port_question_decides_the_connection`, `a_port_that_the_host_does_not_serve_asks_no_question`, `linux_loopback::tests::the_host_tables_show_a_listener_of_the_host`, `linux_loopback::tests::a_new_server_of_the_host_shows_soon` (the allow that does not wait: no test), `child_cannot_reach_a_host_loopback_service` |
| RN-22 | A worker thread waits for each question, so one question does not stop the other calls of the program; a known decision needs no worker. At most 64 workers wait for a question at one time; a question above this limit gets the refusal at once. The connections to the host have their own 64 workers, so the questions, which wait with no deadline, never take their slots or make the supervisor wait for a connection. A question that waits when the runtime of `pent run` stops ends with a deny. | `linux_watch::tests::workers::the_questions_never_take_the_slots_of_the_connections`, `decide::tests::chain::a_question_of_the_supervisor_ends_with_a_deny_when_the_runtime_stops`, `a_question_does_not_stop_the_other_connections`, `a_slow_host_port_does_not_stop_other_connections`, `a_known_decision_of_a_socket_asks_no_question`, `decide::tests::wait::a_question_waits_until_its_caller_stops_to_wait`, `a_known_decision_needs_no_waiting_caller` |
| RN-23 | No question asks for a socket below the runtime directory of pent (the policy compares canonical forms, so a link does not help), for a missing path, or for an abstract name. In its own network namespace, the child gets no question for a resolver socket (`nscd`, `systemd-resolved`): such a socket reaches the network past the proxy, and glibc tries it on each lookup. | `linux_unixconn::tests::a_question_asks_only_for_an_existing_path_outside_pent` |
| RN-24 | `--network blocked` refuses a Unix socket, a port and a name off the lists with no question. It starts no proxy and no DNS server. | `network_blocked_asks_no_question_for_a_socket` |
| RN-26 | Without `--network`, a run is in proxy mode (also with no domain rule), so DNS, the proxy, the Unix sockets and the ports ask. `--network` takes only `blocked` and `unrestricted`; `unrestricted` gives the network of the host and asks nothing for the network. | `run::tests::the_default_is_the_proxy_which_asks`, `network_flag_wins_over_everything`, `a_proxy_question_waits_for_a_deny`, `a_dns_question_waits_for_a_deny` |
| RN-25 | The supervisor sends the event of each question, so `pent denials` shows the refusal and names the answer. | `a_unix_socket_question_decides_the_connection` |
| RN-27 | Without `-w`, the workspace is not in the base: an access to the working directory needs a rule or a flag. `-w` gives the working directory, and `-w=DIR` gives DIR instead: list, read, write and exec in the subtree, in Landlock and in the flag layer of the chain. `-w` takes DIR only after `=`, so `pent run -w cargo build` runs `cargo`. A DIR that is missing or not a directory stops the run before the command starts, and the message names it. | `test_the_workspace_is_in_the_base_only_with_the_flag`, `test_a_workspace_that_is_not_a_directory_stops_the_run`, `linux::tests::rules::a_run_with_no_workspace_gives_the_cwd_no_right`, `decide::tests::flags::the_workspace_flag_gives_each_kind_in_its_subtree`, `cli::tests::the_workspace_flag_takes_its_directory_only_after_an_equals_sign`, `run::tests::the_workspace_resolves_against_the_cwd_and_must_be_a_directory` |
| RN-28 | The flags (`-w`, `--read`, `--write`, `--execute`, `--allow`, `--unix-socket`, `--localhost`) are answers in advance for one run. They go into the flag layer and the static layers, never into a rule file. A flag path gives a rule for the path as written and for its canonical form. A flag never opens the files of pent: the pent class comes first, and an empty read-only tmpfs hides the config and the state directory of pent, also under `-w=~`. A flag over a sensitive location or a location of the guard list applies, with a warning that names the path. `.pent` of the working directory and of the workspace stays read-only, also under `--write`. `--data-dir` and `--traverse` are gone. | `decide::tests::flags::the_flags_become_rules_of_the_flag_layer`, `a_flag_through_a_link_gives_both_forms`, `a_flag_over_a_guard_location_gives_a_warning`, `test_a_flag_over_a_parent_does_not_open_the_files_of_pent`, `test_dot_pent_of_the_cwd_stays_read_only_under_a_write_flag`, `cli::tests::the_old_flags_of_run_are_gone` |
| RN-30 | A proxy event for a connection to a loopback address (also `::ffff:127.0.0.1`) or to a name below `localhost` is the request of a port on localhost (the shared checks `is_loopback`, `is_localhost_name`); another address names no rule. For a public address, the event never takes a name below `localhost` that the client did not request (an SNI, a `Host` header, a cached name): it names the address. Each name gets this check alone, so a localhost name in the SNI does not hide the name of the DNS cache. | `decide::tests::events::a_loopback_connection_is_a_port_request`, `proxy::tests::loopback::a_peeked_localhost_name_never_names_a_public_address` |
| RN-31 | The context of a question holds only facts of the program and of its parents in the sandbox, never the command line of the shell of the user or of `pent run`. The walk up the parents in `/proc` keeps the processes in the user namespace of the program. It stops at the first other process (`pent run`, a host process or a subreaper that took an orphan, the graft helper of a run with FUSE areas), at the init of a PID namespace (the fork of pent), at a parent outside the PID namespace (`PPid` 0), or after 8 processes. It compares no PID with a PID of pent, so the PID namespace of the view does not matter. With no PID namespace, the stub (LS-3 in [linux-sandbox.md](linux-sandbox.md)) is the parent of the command. It is in the user namespace of pent (without FUSE areas) or above the nested namespace of the command (with them), so the walk stops at it. A program with its own user namespace only makes its chain shorter. Pent reads `/proc` only for the first question of a waiting request, never for an access that a flag, a rule, an answer or the pent class decides. A second caller can thus ask with no context; pentd then gives the question the context of a later ask (QU-10 in [pentd.md](pentd.md)). All reads go through one descriptor of `/proc` (`openat`, `readlinkat`) and one of `/proc/PID`, so a PID that goes to a new process gives errors, not its facts. A parent counts only when its child still names it after the open. The FUSE server asks only for an open, a create, a change of a name or of the attributes, never in a page fault, so the read of `cmdline` does not wait for a lock of the request. | `linux_procfacts::tests::the_chain_stops_at_a_change_of_the_user_namespace`, `linux_graft::tests::areas::each_kind_asks_and_the_files_of_pent_are_hidden`, `decide::tests::questions::only_the_first_question_of_a_waiting_request_reads_its_facts` |
| RN-32 | Each fact of a context is untrusted text: the name, the program file, the command line and the working directory of a process, and the path or the name of an earlier access. `pent monitor` and `pent questions` show one fact on each line, each text of the program in quotes, with quotes, backslashes and control characters escaped, then through `safe`. So no word looks like a separator, a second process or a second line, and the decision of an earlier access comes before its path. The description of a known place comes from a fixed table and the checked request (`describe_place`), never from the program; a name from the path (`~/.cache/NAME`) goes through `safe` too. Each credential of the guard list has a description that names a secret (`~/.config/gh/hosts.yml` is "a credential file of gh (a secret)"), and a sensitive access adds the warning of its class. A proxy connection has no process: its context holds only the earlier connections of the run. Each program keeps its own 8 newest decisions (at most 64 programs), so a busy program does not push out the history of another. | `answer::tests::a_question_shows_its_facts_and_escapes_them`, `view::tests::the_details_show_the_facts_of_the_question_as_untrusted_text`, `decide::tests::questions::a_question_has_the_earlier_accesses_of_its_program`, `the_history_of_a_program_survives_a_flood_of_another`, `place::tests::each_credential_of_the_guard_list_names_a_secret`, `a_place_of_the_home_gets_the_description_of_its_longest_entry` |
| RN-33 | The workspace of a run is the directory of `-w`, else the root of the git repository above the working directory, else the working directory, with its links resolved. `pent run` finds it at the start, outside the sandbox, so the program cannot choose or change it. | `run::tests::the_workspace_of_a_run_is_the_flag_the_git_root_or_the_directory` |
| RN-34 | An exact rule goes into the static grants only for a path that is a file at the start. An exact rule on a missing path is held back (`HeldBack::Missing`, SEC-3): the chain answers it for that path alone, so no path below it gets a right. Outside an area it gets no warning, because Landlock skips a missing path. A subtree rule on a missing path stays in the grants (AR-4 in [fuse.md](fuse.md)). | `decide::tests::sandbox::an_exact_rule_on_a_missing_directory_gives_no_tree` |
| RN-35 | The chain tells the sandbox the class of a sibling and of a moved directory. `Decider::normal_write` is true only for a write in the normal class (SEC-2). `Decider::moves_guard` is true for a move of a directory into another name area (the directory of a `GuardTarget::FilesInDir` entry of the guard list), and for a move of a directory that holds a directory of pent (SEC-4). Without the classes of the user, no path is normal, no move gets `EXDEV`, and no class check occurs. `pent run` then warns that it knows no class and that each temporary file of a save asks as itself. | `decide::tests::sandbox::the_sandbox_sees_the_class_of_a_sibling_and_of_a_moved_directory` |
| RN-36 | A static grant and a graft use the class of their base alone; the questions and the chain use the full class (CL-11 in [rules.md](rules.md)). So only an exact rule allows a write of `~/.ssh`, not a wide rule or answer, and the question offers only the exact target. | `decide::tests::sandbox::a_rename_of_a_directory_with_a_guard_location_asks_as_sensitive`, `decide::tests::sandbox::a_graft_needs_a_clean_subtree` |

## The limits

- **A deny rule and the base.** The static layers cannot refuse a path that
  the base gives, so a deny rule for a path in `/usr` or `/etc` has no
  effect. A deny rule inside the workspace of `-w` has no effect either:
  the flag wins over the rule (see the next point).
- **A flag wins over a rule.** The user gives a flag for this run, so a flag
  wins over a deny rule, and a flag allows a sensitive path, with a warning
  (RN-28). Only the files of pent stay closed to a flag.
- **The rules of the start.** `pent run` reads the rules one time. A rule
  that pentd writes during the run (an answer with the scope "remember")
  applies to the questions of this run at once, but it goes into the
  static layers only at the next run.
- **A held-back rule.** A domain rule that pent holds back applies
  through the chain at the proxy. A held-back file rule applies through the
  chain in a FUSE area (KC-8 in [fuse.md](fuse.md)). Outside the areas it
  has no effect, and pent warns (RN-5).
- **The clock of DNS.** A query waits for the answer, but the resolver of
  the program waits only a few seconds (glibc: 5 s, two tries). A human
  who answers later sees the first call fail; the next try gets the answer.
  A UDP query waits at most 12 s (`udp_wait`), so it holds its place of
  the server no longer than that; the question stays open. A rule or
  `--allow` for the name makes this rare.
- **A question can wait forever.** No access fails at a deadline. A
  program that waits for an answer that nobody gives waits until you
  answer, until it stops to wait, or until you stop the run.
- **A SNI name is matched to the event of its request.** When the SNI name
  differs from the name of the request, the event of the connection names
  the request, and the hook decision of the SNI name can wait unused. The
  limit of 1024 drops the oldest one.
- **A listing.** In a FUSE area each listing asks, also below a traversal
  right (KC-7 in [fuse.md](fuse.md)). Outside the areas Landlock gives the
  right to list each directory below a traversal grant, so a list deny
  rule there has no effect.
- **A lost event.** When pentd is slow and the queue is full (RN-13), an
  event goes nowhere, and `pent denials` does not show that refusal.
- **A send with an address.** Only `connect(2)` asks. A `sendto(2)` or
  `sendmsg(2)` to a Unix socket off the list gets `EACCES` with no
  question, also after an "allow" for a `connect(2)` to the same path.
- **A test of a static refusal** keeps pentd away (`block_pentd` in the
  tests), so the refusal comes at once (RN-8).
- **A new server of the host.** The supervisor reads the listening
  sockets of the host again after 100 ms for a port that the last read did
  not show (RN-21). A connection to a server that started less than 100 ms
  before can stay in the namespace of the child, with no question, and get
  `ECONNREFUSED`.
- **The program of a network event.** The proxy does not know the process
  of a connection, so a network event names the key.
