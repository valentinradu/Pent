# The rules in `pent run`

Status: the branch `next`, phase 3, step 4.2 and step 8.1 of `PLAN.md` (steps 3.1 to 3.5, 2026-11-23; step 4.2, 2026-11-24; step 8.1, 2026-12-01), and step 9.1 (2026-12-06). This report
lists the security properties of the rules in `pent run`: the key, the
chain of deciders, the grants that the rules give to the static layers,
and the events of a run. It gives the test of each property, and the
properties that later steps must add.

## Scope

- `crates/pent/src/commands/run.rs`: the key, the start of a run, and the
  events of a run.
- `crates/pent/src/commands/decide.rs`: the chain of deciders (`Decider`),
  the rules of the flags (`FlagLists`) and the grants (`Grants`).
- `crates/pent-rules/src/rule.rs`, `RuleSet::whole_allows`: the allow
  rules that hold on their whole width.
- `crates/pent-rules/src/class.rs`, `Classifier::subtree_holds_guard`.
- `crates/pent/src/daemon/client.rs`: the events, the flush and the number
  of a question at its deadline.
- `crates/pent-proxy/src/lib.rs` (`DomainDecider`, `DomainVerdict`,
  `SharedState::decide_domain`), `proxy.rs` and `dns.rs`: the questions of
  the proxy (step 3.2) and of DNS (step 3.3).
- `crates/pent-sandbox/src/linux_procfacts.rs` (`Caller`) and
  `crates/pent-rules/src/place.rs` (`describe_place`): the context of a
  question (step 8.1).
- `crates/pent-sandbox/src/config.rs` (`AccessDecider`),
  `linux_watch.rs` (`ask_unix`, `ask_port`, `defer_job`) and
  `linux_unixconn.rs` (`UnixPolicy::askable`): the questions of the
  supervisor (step 3.4).

## The state of phase 3

`pent run` reads the rules of its key. The profiles and the trust store of
version 0.2.x are removed (step 9.1). The rules go into the static layers at the start
(Landlock, the list of the proxy, the list of the sockets and the list of
the ports).

Since step 3.2 the proxy asks: a CONNECT or SOCKS request for a name that
its list does not hold goes through the chain of deciders, and it can wait
for a question. Since step 3.3 a DNS query asks in the same way, and since
step 3.4 a connection to a Unix socket or to a port of the host. The files
ask from phase 5. Until then, a file access with no rule and no flag gets a
refusal of the base.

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
| RN-1 | The key is `--key NAME`, else the file name of the command. A name that is not a valid key stops the run, and the message names `--key NAME`. A key from a shell or an interpreter gives a warning, because all the programs that run through it share its rules. | `run::tests::a_key_comes_from_the_flag_or_the_command` |
| RN-2 | `pent run` reads only the rules of its key. It reads no profile and no trust store. With no rule file, the program gets only the base. A rule file that is not valid, or a link at its path, stops the run before the program starts, with an error that names the file. | `linux::run_without_rules_has_only_the_base`, `store::tests::rules::a_bad_file_is_an_error_that_names_the_file_and_the_field`, `store::tests::rules::a_symbolic_link_at_the_path_is_not_followed`, `run_cli::test_run_with_a_bad_rule_file_names_the_file` (in `profile_test.rs` until step 9.1) |
| RN-3 | An allow rule goes into a static layer only when no deny rule wins over it at a point inside its width. The check takes each deny rule with the allow rule alone, so a third rule that wins at one point does not hide a hole below it. The check covers each kind that the sandbox gives: Landlock gives a write grant the right to run a file, so a write rule must also hold as an exec rule. An exec rule goes into the read list too, because the execute list of the sandbox gives no read and an exec rule includes the read. | `rule::tests::a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows`, `a_deny_inside_a_domain_or_on_a_socket_makes_a_hole`, `decide::tests::the_grants_hold_back_what_a_static_layer_cannot_hold`, `fs_table::a_deny_rule_inside_an_allow_rule_wins`, `decide::tests::a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| RN-4 | An exact file rule on a path that is a directory does not go into Landlock, because Landlock gives the whole tree below a directory. A path that is not UTF-8, or that ends with `*`, does not go into Landlock either: the sandbox takes a path as text and reads a trailing `*` as a pattern, so it would give another path. | `the_grants_hold_back_what_a_static_layer_cannot_hold`, `fs_table::an_exact_rule_on_a_directory_gives_no_child`, `a_static_grant_holds_each_kind_that_the_sandbox_gives` |
| RN-5 | A file rule on a path of the pent class does not go into Landlock. A subtree rule whose base is sensitive, or that covers a location of the guard list (a credential, a file that runs code later, a directory of pent), does not go into Landlock either. The check looks at the kind of the rule, as the class of one access does: a read rule may cover `~/bin`, where the guard stops only a write, and a write rule may not. Without the home directory, no subtree rule goes into Landlock. Each rule that pent holds back gives a warning that names it, except a rule inside a FUSE area: there the chain of deciders applies it (step 5.4), and a credential inside it still needs an exact rule. | `the_grants_hold_back_what_a_static_layer_cannot_hold`, `fs_table::a_rule_on_the_whole_home_directory_gives_no_sensitive_file`, `fs_table::the_rules_and_the_kernel_agree` (the rows of `~`), `a_flag_that_names_a_parent_does_not_bring_back_the_socket_of_pentd` |
| RN-6 | The chain asks in this order: the pent class (`ENOENT` for a file, a refusal for another access), the flags, the rules, the answers of this run, and last a question to pentd. The pent class includes the runtime directory of pentd. | `decide::tests::the_chain_asks_the_pent_class_then_the_flags_then_the_rules`, `classes::tests::each_name_of_a_file_of_pent_is_in_the_pent_class` (the runtime directory, also through a link) |
| RN-7 | Only an exact rule or an exact answer allows a sensitive access. A wider allow that contains it does not count, and the access asks. A deny of any width refuses it at once, with no new question. | `decide::tests::only_an_exact_rule_allows_a_sensitive_access`, `a_wide_deny_answer_decides_a_sensitive_access` |
| RN-8 | Without pentd, an access that needs a question gets a refusal of the base at once. | `decide::tests::without_pentd_an_open_access_is_a_refusal_of_the_base` |
| RN-9 | An answer applies at once for the rest of the run, also to another access inside its width, with no new question. A deadline does not: the next access asks again. | `decide::tests::an_answer_decides_and_covers_the_rest_of_its_width`, `a_deadline_names_its_question` |
| RN-10 | An event names its cause: the flag, the rule or the answer with the same decision, else the base. A rule that allows an access that a static layer refused does not show as the cause. An event of a deadline names the code of its question. For a sensitive access, an event names an exact allow answer, never a wider allow answer that does not count; a deny answer of any width counts. | `decide::tests::a_static_event_names_its_cause`, `a_deadline_names_its_question`, `a_sensitive_access_names_its_exact_answer`, `many_answers_keep_each_question_once_and_name_the_cause` (one pass over the answers, no quadratic step), `a_wide_deny_answer_decides_a_sensitive_access`, `client::tests::a_deadline_names_the_number_of_its_question` |
| RN-11 | An event that cannot name a request gives no event: an IP address at the proxy, an abstract Unix socket. Thus an event never carries a target that a rule file refuses (PR-4). | `decide::tests::a_static_event_names_its_cause` |
| RN-12 | A real run sends its events to pentd, and they leave before `pent run` exits. `pent denials` shows each refusal with its cause. | `pent_denials_shows_the_refusals_of_a_real_run` |
| RN-13 | At most 4096 events wait in the queue of a session. A later event goes nowhere, so a pentd that reads slowly cannot make `pent run` use memory without a limit. No decision depends on an event. | `client::tests::the_queue_of_events_has_a_limit` |
| RN-15 | A CONNECT or SOCKS request for a name off the list of the proxy waits for the chain of deciders, at most 20 s (`PROXY_DEADLINE`). An "allow" lets the connection go through; a "deny" or the deadline refuses it. A name of the list connects with no question. The proxy has no observe mode since step 9.4. The proxy and DNS share one limit of questions that wait (RN-18); a request above it gets the refusal at once (`DomainVerdict::Busy`). | `lib::tests::the_questions_that_wait_have_one_shared_limit`, `proxy::tests::a_name_off_the_allowlist_waits_for_the_decider`, `the_allowlist_does_not_ask`, `a_proxy_question_waits_for_a_deny`, `a_proxy_question_waits_for_an_allow` |
| RN-16 | A TLS SNI or HTTP `Host` name never waits for a question: the tunnel is open already, and the client waits for the server. The name of the request, or a name that the DNS server resolved to the address of the request, has its decision. Another name (domain fronting) needs the list or a decision that the chain knows (a rule, a flag, an answer of this run); else the proxy refuses it. | `proxy::tests::a_sni_name_never_waits_for_a_question`, `test_check_requested_host_sni` |
| RN-17 | The proxy sends one event for each connection, and the event takes the cause of the hook decision for the same name and decision: the answer or the deadline of the question. A hook decision waits at most 10 s for its event (`HOOKED_LIFE`), and at most 1024 wait; an older one names no later event, which then takes the cause of the chain. | `decide::tests::a_deadline_names_its_question`, `an_old_hook_decision_names_no_later_event`, `an_answer_decides_and_covers_the_rest_of_its_width`, `a_proxy_question_waits_for_a_deny`. |
| RN-18 | A DNS query for a name off the list of the proxy waits for the chain of deciders, at most 4 s (`DNS_DEADLINE`), because glibc waits 5 s. Nothing goes upstream before an "allow". A "deny" gives `REFUSED`, and the deadline gives `SERVFAIL` ("cannot answer now"); the question stays open. A refusal is never `NXDOMAIN`, so pent never says that a name that exists does not exist. DNS and the proxy share one limit: at most 64 queries and proxy connections wait for a question at one time (`SharedState::question_limit`). An access above the limit gets `DomainVerdict::Busy` at once and asks nothing (`SERVFAIL` for DNS, a refusal for the proxy), so the waiting accesses never hold all slots of a server, and a name with a rule still gets its answer. A known verdict and the allowlist take no slot. Each server refuses to start when the limit is not below its own number of slots. | `dns::tests::a_name_off_the_allowlist_goes_upstream_only_after_an_allow`, `disallowed_name_gets_refused_and_is_not_forwarded_upstream`, `a_dns_question_waits_for_a_deny`, `the_waiting_questions_have_their_own_limit`, `lib::tests::the_questions_that_wait_have_one_shared_limit`, `a_server_needs_more_slots_than_the_questions` |
| RN-19 | A verdict that comes after the deadline of its access still reaches the chain: the session keeps each verdict (at most 4096), and the chain takes them before it decides. Thus the next try of the program gets the answer with no new question. | `decide::tests::a_late_answer_applies_to_the_next_access`, `a_late_dns_answer_applies_to_the_next_try` |
| RN-20 | A `connect(2)` to a Unix socket off the list goes to the chain. A rule, a flag or an answer of this run decides at once in the supervisor, with no worker; the chain sees the canonical path and the path as the program wrote it. A relative path is joined to the working directory of the task (`/proc/<tid>/cwd`), never to the one of pent, and the policy refuses a path that stays relative (`UnixAddr::seen_from`). A deny of either form wins, but only the canonical form can allow: the program controls the link that it wrote, so a rule for the link does not open the socket that the link reaches now. The supervisor pins the socket with an `O_PATH` descriptor before the decision and connects through `/proc/self/fd/<n>`, so a swap of the path while the question waits does not change the target (`PinnedSocket`). Else a worker waits for the question, at most 120 s (`FILE_DEADLINE`), and checks the notification again before it connects, so a task that went gets no connection on the host. After an "allow" the supervisor connects on the host and gives the socket to the child; after a "deny" or the deadline the child gets `EACCES`. A sensitive socket (Docker, `ssh-agent`) takes only an exact answer of the human (RN-7, QU-5). | `a_unix_socket_question_decides_the_connection`, `a_known_decision_of_a_socket_asks_no_question`, `an_allow_of_a_link_does_not_open_its_target`, `linux_unixconn::tests::a_pinned_socket_keeps_its_target_after_a_swap_of_the_path`, `a_pin_refuses_a_link_in_the_path_and_a_file_that_is_no_socket`, `linux_unixconn::tests::a_relative_path_is_seen_from_the_task` |
| RN-21 | A TCP connection to a port of the host off the list asks only when the host serves the port: the supervisor reads the listening sockets of the host, at most one time in each second for a port that the last read showed, and again after 100 ms for a port that it did not show, so a server that a script starts just before the program is not hidden for long. A port that an answer or a rule allows already does not wait for the tables. Nothing serves it: the call stays in the namespace of the child, with no question and no read of the sockets of the child, so a server that the program runs itself needs no question either. A known decision decides at once; else a worker asks as in RN-20. A "deny" or the deadline gives `ECONNREFUSED`. | `a_port_question_decides_the_connection`, `a_port_that_the_host_does_not_serve_asks_no_question`, `linux_loopback::tests::the_host_tables_show_a_listener_of_the_host`, `linux_loopback::tests::a_new_server_of_the_host_shows_soon` (the allow that does not wait: no test), `child_cannot_reach_a_host_loopback_service` |
| RN-22 | A worker thread waits for each question, so one question does not stop the other calls of the program. A decision that the chain knows needs no worker. At most 64 workers wait for a question at one time; a question above this limit gets the refusal at once. The connections to the host have their own 64 workers, so the questions, which wait up to 120 s, never take their slots and never make the supervisor wait for a connection itself. A question that waits when the runtime of `pent run` stops ends with a deny. | `linux_watch::tests::the_questions_never_take_the_slots_of_the_connections`, `decide::tests::a_question_of_the_supervisor_ends_with_a_deny_when_the_runtime_stops`, `a_question_does_not_stop_the_other_connections`, `a_slow_host_port_does_not_stop_other_connections`, `a_known_decision_of_a_socket_asks_no_question` |
| RN-23 | No question asks for a socket below the runtime directory of pent, for a path that does not exist, or for an abstract name. The policy compares the canonical form of the runtime directory, also when the caller names it through a link. In its own network namespace the child gets no question for a resolver socket (`nscd`, `systemd-resolved`): such a socket reaches the network past the proxy, and glibc tries it on each lookup. | `linux_unixconn::tests::a_question_asks_only_for_an_existing_path_outside_pent` |
| RN-24 | `--network blocked` refuses a Unix socket, a port and a name off the lists with no question. It starts no proxy and no DNS server. | `network_blocked_asks_no_question_for_a_socket` |
| RN-26 | Without `--network`, a run is in proxy mode, with or without a domain rule, so DNS, the proxy, the Unix sockets and the ports ask. `--network` takes only `blocked` and `unrestricted`; `unrestricted` gives the network of the host and asks nothing for the network. | `run::tests::the_default_is_the_proxy_which_asks`, `network_flag_wins_over_everything`, `a_proxy_question_waits_for_a_deny`, `a_dns_question_waits_for_a_deny` |
| RN-25 | The supervisor sends the event of each question, so `pent denials` shows the refusal and names the answer. | `a_unix_socket_question_decides_the_connection` |
| RN-27 | Without `-w` the workspace is not in the base: the program cannot read or write the working directory, and an access there needs a rule or a flag. `-w` gives the working directory, and `-w=DIR` gives DIR and not the working directory: list, read, write and exec in the subtree, in Landlock and in the flag layer of the chain. Exec goes when phase 5 makes exec ask. `-w` takes DIR only after `=`, so `pent run -w cargo build` runs `cargo`. A DIR that does not exist or is not a directory stops the run before the command starts, and the message names it. | `test_the_workspace_is_in_the_base_only_with_the_flag`, `test_a_workspace_that_is_not_a_directory_stops_the_run`, `linux::tests::a_run_with_no_workspace_gives_the_cwd_no_right`, `decide::tests::the_workspace_flag_gives_each_kind_in_its_subtree`, `cli::tests::the_workspace_flag_takes_its_directory_only_after_an_equals_sign`, `run::tests::the_workspace_resolves_against_the_cwd_and_must_be_a_directory` |
| RN-28 | The flags (`-w`, `--read`, `--write`, `--execute`, `--allow`, `--unix-socket`, `--localhost`) are answers in advance for one run: they go into the flag layer of the chain and into the static layers, and pent never writes them to a rule file. A flag path gives a rule for the path as written and one for its canonical form, so a request in either form finds the flag. A flag never opens the files of pent: the pent class comes first in the chain, and the sandbox hides the config and the state directory of pent with an empty read-only tmpfs, also under `-w=~`. A flag over a sensitive location or a location of the guard list applies, with a warning that names the path. `.pent` of the working directory and of the workspace stays read-only, also under `--write`. `--data-dir` and `--traverse` are gone. | `decide::tests::the_flags_become_rules_of_the_flag_layer`, `a_flag_through_a_link_gives_both_forms`, `a_flag_over_a_guard_location_gives_a_warning`, `test_a_flag_over_a_parent_does_not_open_the_files_of_pent`, `test_dot_pent_of_the_cwd_stays_read_only_under_a_write_flag`, `cli::tests::the_old_flags_of_run_are_gone` |
| RN-30 | An event of the proxy for a connection to a loopback address (also `::ffff:127.0.0.1`) or to a name below `localhost` is the request of a port on localhost, with the shared checks `is_loopback` and `is_localhost_name`; another address names no rule (step 7.9). The proxy never names a connection to a public address with a name below `localhost` that the client did not request (an SNI, a `Host` header, a cached name): the event names the address, so such an event never reads as a port on localhost. Each name gets this check on its own, so a localhost name in the SNI does not hide the name of the DNS cache. | `decide::tests::a_loopback_connection_is_a_port_request`, `proxy::tests::a_peeked_localhost_name_never_names_a_public_address` |
| RN-31 | The context of a question (step 8.1) holds only facts of the program and of its parents in the sandbox. The walk up the parents in `/proc` keeps only the processes in the user namespace of the program, and it stops at the first other one: `pent run`, a process of the host (also a subreaper that took an orphan), and the graft helper above the nested namespace of a run with FUSE areas. It also stops at the init of a PID namespace (the fork of pent), at a parent outside the PID namespace (`PPid` 0), and after 8 processes. It compares no PID with a PID of pent, so the PID namespace of the view does not matter. So a question never carries the command line of the shell of the user or of `pent run`. A program that makes its own user namespace only makes its chain shorter. Without a PID namespace the stub of step 9.6 is the parent of the command; it is in the user namespace of pent (without FUSE areas) or above the nested namespace of the command (with them), so the walk stops at it. pent reads `/proc` only when a question is necessary: never for an access that a rule, a flag or an answer decides, never for an access of the pent class, and only for the first question of a request that waits. So a second caller can send its ask with no context while the first caller reads `/proc`. pentd then gives the open question the context of the later ask (QU-10 in [pentd.md](pentd.md)). Each read is relative to one descriptor of `/proc` (`openat`, `readlinkat`), and the facts of one process come through one descriptor of its own directory `/proc/PID`, so a PID that ends and goes to another process gives errors, not the facts of the new process. A parent counts only when its child still names it after the open. The FUSE server asks only for an open, a create, a change of a name or of the attributes, never in a page fault, so the read of `cmdline` does not wait for a lock that the request holds. | `linux_procfacts::tests::the_chain_stops_at_a_change_of_the_user_namespace`, `linux_graft::tests::each_kind_asks_and_the_files_of_pent_are_hidden`, `decide::tests::only_the_first_question_of_a_waiting_request_reads_its_facts` |
| RN-32 | Each fact of a context is untrusted text: the name, the program file and the command line of a process, its working directory, and the path or the name of an earlier access. `pent monitor` and `pent questions` show one fact on each line, and each text of the program in quotes, with its quotes, backslashes and control characters escaped, then through `safe`. So a word cannot look like a separator, a second process or a second line, and the decision of an earlier access comes before its path. The description of a known place comes from a fixed table and the checked request (`describe_place`), never from a fact of the program; a name from the path in it (`~/.cache/NAME`) goes through `safe` too. Each credential of the guard list gets a description that names a secret (`~/.config/gh/hosts.yml` is "a credential file of gh (a secret)"), and a sensitive access adds the warning of its class to the description. A connection through the proxy has no process: its context holds only the earlier connections of the run. Each program keeps its own 8 newest decisions (at most 64 programs), so a busy program does not push out the history of another one. | `answer::tests::a_question_shows_its_facts_and_escapes_them`, `view::tests::the_details_show_the_facts_of_the_question_as_untrusted_text`, `decide::tests::a_question_has_the_earlier_accesses_of_its_program`, `the_history_of_a_program_survives_a_flood_of_another`, `place::tests::each_credential_of_the_guard_list_names_a_secret`, `a_place_of_the_home_gets_the_description_of_its_longest_entry` |
| RN-33 | The workspace of a run (step 8.4) is the directory of `-w`, else the root of the git repository above the working directory, else the working directory, with its links resolved. `pent run` finds it at the start, outside the sandbox, before the program runs, so the program cannot choose it or change it later. | `run::tests::the_workspace_of_a_run_is_the_flag_the_git_root_or_the_directory` |
| RN-34 | An exact rule goes into the static grants only for a path that is a file at the start. An exact rule on a missing path is held back (`HeldBack::Missing`, SEC-3), and the chain answers it for that path alone, so no path below it gets a right. Outside an area such a rule gets no warning: Landlock skips a missing path, as before. A subtree rule on a missing path stays in the grants (AR-4 in [fuse.md](fuse.md)). | `decide::tests::an_exact_rule_on_a_missing_directory_gives_no_tree` |
| RN-35 | The chain tells the sandbox the class of a sibling and of a moved directory: `Decider::normal_write` is true only for a write in the normal class (SEC-2), and `Decider::moves_guard` names a move of a directory between two places with other name areas of the rules of file names (SEC-4). Without the classes of the user, no path is normal and no move of a directory carries a name: no class check is made at all, and `pent run` warns that it knows no class and that each temporary file of a save asks as itself. | `decide::tests::the_sandbox_sees_the_class_of_a_sibling_and_of_a_moved_directory` |
| RN-36 | A static grant and a graft use the class of their base alone; the questions and the chain use the full class of CL-11 in [rules.md](rules.md). A wide rule or answer that covers the write of `~/.ssh` does not allow it: only an exact rule does, and the question offers only the exact target. | `decide::tests::a_rename_of_a_directory_with_a_guard_location_asks_as_sensitive`, `decide::tests::a_graft_needs_a_clean_subtree` |

## The limits

- **A deny rule and the base.** The static layers cannot refuse a path that
  the base gives. A deny rule for a path in `/usr` or `/etc` has no effect
  until phase 5. A deny rule inside the workspace of `-w` has no effect:
  the flag wins over the rule (see the next point).
- **A flag wins over a rule.** The user gives a flag for this run, so a flag
  wins over a deny rule, and a flag allows a sensitive path, with a warning
  (RN-28). Only the files of pent stay closed to a flag.
- **The rules of the start.** `pent run` reads the rules one time. A rule
  that pentd writes during the run (an answer with the scope "remember")
  applies to the questions of this run at once, but it goes into the
  static layers only at the next run.
- **A held-back rule.** A domain rule that pent holds back applies
  through the chain at the proxy (step 3.2). A held-back file rule has no
  effect until phase 5: the access gets a refusal of the base.
- **The clock of DNS.** A question waits at most 4 s for each query. A
  human rarely answers in 4 s, so the first try of a program often gets
  `SERVFAIL`, and the program must try again (glibc does, a few times).
  The grants before the start (section 8.4 of the design) make this rare.
- **A SNI name is matched to the event of its request.** When the SNI name
  differs from the name of the request, the event of the connection names
  the request, and the hook decision of the SNI name can wait unused. The
  limit of 1024 drops the oldest one.
- **A listing.** The defaults of the sandbox give the traversal of `/`,
  and Landlock gives the right to list each directory below a traversal
  grant. So the program can list the names in a sensitive directory (for
  example `~/.password-store`), also with a list deny rule. The grants of
  the parents of a rule add nothing to this. Phase 5 (FUSE) decides each
  listing.
- **A lost event.** When pentd is slow and the queue is full (RN-13), an
  event goes nowhere, and `pent denials` does not show that refusal.
- **A send with an address.** Only `connect(2)` asks. A `sendto(2)` or
  `sendmsg(2)` to a Unix socket off the list gets `EACCES` with no
  question, also after an "allow" for a `connect(2)` to the same path.
- **A test of a static refusal** keeps pentd away (`block_pentd` in the
  tests), so the refusal comes at once (RN-8).
- **A new server of the host.** The supervisor reads the listening
  sockets of the host at most one time in each second. A connection to a
  server that started less than one second before can stay in the
  namespace of the child, with no question, and get `ECONNREFUSED`.
- **The program of a network event.** The proxy does not know the process
  of a connection, so a network event names the key.

## The properties that later steps add

| Step | Property |
|---|---|
| 4.2 | The workspace is a flag, so a deny rule inside it applies. |
| 5.4 | The files of pent give `ENOENT` in each mode, also for a flag. |
