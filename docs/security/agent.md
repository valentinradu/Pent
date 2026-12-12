# run.sock

This report lists the security properties of `run.sock`, the one
channel of the agent in the sandbox (`docs/design/pent.md`, section 9),
with the test of each property.

## Scope

- `crates/pent-rules/src/agent.rs`: the protocol of `run.sock`
  (`AgentRequest`, `AgentReply`).
- `crates/pent/src/agent.rs`: the server of the socket in `pent run`, the
  list of refusals (`DenialLog`), and the client of `pent denials`,
  `pent deny` and `pent justify` inside the sandbox.
- `crates/pent/src/daemon/client.rs` and `client/waiting.rs`: the relay of
  a deny and a justification to pentd on the connection of the session.
- `crates/pent/src/daemon/hub/answer.rs` and `queue.rs`: the messages
  `AgentDeny` and `Justify` in pentd.

## The design

- `pent run` makes the socket in a new directory with the mode 0700 next
  to the runtime directory of pentd
  (`$XDG_RUNTIME_DIR/pent-run-CODE/run.sock`), or in `/tmp` when that
  path is too long for a socket. Both places are private directories of
  the sandbox, so the program does not see the file. The socket is on the
  list of the supervisor, which connects to it from the host.
  `PENT_RUN_SOCK` names it. A Unix socket in a directory of another run
  is in the pent class (AG-11).
- The socket lives as long as the run, also when pentd restarts.
- `denials`: `pent run` answers from its own list of the refusals of the
  run. The same access of the same program is one entry, with a count. The
  list keeps at most 1024 entries; the oldest entry leaves it first, and the
  reply names the number of refusals that left it.
- `new_denials MARK` (`pent denials --new MARK_FILE`): the same list, but
  only the entries with a refusal at or after the mark. The reply ends with
  the mark for the next request, and it says when an entry with a refusal
  at or after the mark left the list. `pent run` keeps no mark: each client
  keeps its own mark in its own file, so two clients do not take the
  refusals of each other. A mark holds a random code of its run: a mark of
  another run, or a place that the run did not reach, starts at the first
  refusal, so a stale file never hides a refusal. `pent denials --new`
  holds a lock on the file from the read of the mark to the write of the
  new mark, opens no link, and writes the new mark only after it wrote all
  lines. The example hook for Claude Code
  (`examples/claude-code`) uses it after each tool call.
- `deny ID` and `justify ID REASON`: `pent run` relays them to pentd on the
  connection of its session. pentd checks that the question belongs to that
  session.
- `pent run` gives exec access to its own binary, so the first run of
  `pent` in the sandbox asks nothing.

## Threat model

The agent is the program in the sandbox, and it is hostile. It controls
each byte that it writes to `run.sock`, it can open many connections,
and it can read each refusal of its run. It wants to:

- allow an access, for itself or for a later run;
- answer or read a question of another run;
- write a wide deny rule that blocks later runs (a denial of service);
- reach `pentd.sock`, where `pent allow` works;
- put control characters into the screen of the human with the reason of
  a justification.

## The properties

| ID | Property | Test |
|---|---|---|
| AG-1 | No line on `run.sock` allows. `AgentRequest` has only `denials`, `new_denials`, `deny` and `justify`, and the decoder refuses an unknown field, an unknown verb and another version. No message of `pentd.sock` decodes as a request that changes a question; only `Message::Denials(None)` reads as `denials`, which only reads the list of the run. A line that does not decode closes the connection. | `agent::tests::no_message_of_pentd_decodes_as_a_request_of_the_agent`; `pentd::agent::the_agent_can_deny_and_justify_but_never_allow` (an `answer` with `allow`, an `allow` verb and a bare `allow` close the connection, and the access stays refused) |
| AG-2 | The program cannot reach `pentd.sock`, and `pent allow` fails in the sandbox. See also PD-10 ([pentd.md](pentd.md)). | `pentd::agent::the_agent_can_deny_and_justify_but_never_allow`, `pentd::run::the_program_cannot_see_the_socket_of_pentd` |
| AG-3 | A deny of the agent holds for this run and for the exact target, with the source `agent`: pentd writes no rule for it. `pent deny --width` and `--remember` fail in the sandbox. | `hub::tests::agent::the_agent_of_a_session_denies_only_its_own_questions`, `hub::tests::agent::the_deny_of_the_agent_names_the_exact_target`, `pentd::agent::the_agent_can_deny_and_justify_but_never_allow` |
| AG-4 | The agent of a session can deny or justify only an open question of that session. A question of another session, or a code that does not exist, gives `unknown_question`, so the agent learns nothing of another run. A client of `pentd.sock` that is not a session cannot send `AgentDeny` or `Justify` (`not_permitted`). | `hub::tests::agent::the_agent_of_a_session_denies_only_its_own_questions` |
| AG-5 | A justification keeps the question open for the human, with the reason. The reason has 1 to 512 bytes, and each screen shows it through `safe` and marks it as untrusted: `pent monitor` and `pent questions`. In `pent questions --json`, each justification is a line with the tag `skip`, so a script cannot take it for a question. | `hub::tests::agent::a_justification_of_the_agent_reaches_each_watcher`, `agent::tests::a_reason_is_not_empty_and_has_a_limit`, `view::tests::a_justification_of_the_agent_shows_its_reason_as_untrusted_text`, `pentd::agent::the_agent_can_deny_and_justify_but_never_allow` |
| AG-6 | The list of refusals is only information: no decision reads it. A list far past its limit changes no decision, and the reply counts the refusals that left it. | `decide::tests::chain::a_full_list_of_refusals_changes_no_decision`, `agent::tests::a_full_list_drops_the_oldest_entry_and_counts_its_refusals`, `agent::tests::the_same_refusal_is_one_entry_with_a_count` |
| AG-7 | The program cannot make `pent run` grow or block the agent: at most 16 connections at one time (a later one closes at once), a connection that waits 30 s for its next request closes, a connection that does not read a reply in 30 s closes, at most 1024 entries in the list, and a line of at most 64 KiB. Both ends of `run.sock` and both ends of `pentd.sock` read a line through one bounded reader (`daemon::read_line`), so no peer makes a reader keep an endless line, and a line that the end of the stream cuts (no `\n`) does nothing. After an error of `accept(2)`, the loop waits 100 ms, so a lasting error does not make it busy. | `agent::tests::an_idle_connection_frees_its_place_and_the_drop_removes_the_socket`, `agent::tests::a_peer_that_does_not_read_frees_its_place`; the bounded reader: `daemon::tests::the_reader_stops_a_line_with_no_newline_at_the_limit`; the list: `agent::tests::a_full_list_drops_the_oldest_entry_and_counts_its_refusals`; the pause: no test |
| AG-8 | `run.sock` accepts only a peer with the user ID of `pent run` (`SO_PEERCRED`), through the same check as `pentd.sock` (`daemon::is_same_user`). | `server::tests::only_the_same_user_may_talk_to_pentd` (the shared check on a real socket pair, with the own and another user ID) |
| AG-9 | The end of the run removes the socket and its directory, also on the normal exit, which does not return (`exit_like_child`). | `pentd::agent::the_agent_can_deny_and_justify_but_never_allow`, `agent::tests::an_idle_connection_frees_its_place_and_the_drop_removes_the_socket` |
| AG-10 | A deny of the agent does not wait for the write of the rule of another answer: it writes no rule, so a slow disk cannot make the agent get "no reply in time" for a deny that pentd applies later. | No test: a matter of timing. |
| AG-11 | The `run.sock` of another run is in the pent class (CL-13 in [rules.md](rules.md), SEC-7): a connection of the program to it gets the refusal of the base, with no question, and no rule or answer opens it. The socket of the run itself is on the list of the sandbox, which the supervisor checks before the decider, so the agent of the run reaches it as before. | `class::tests::classes::the_agent_socket_of_another_run_is_in_the_pent_class`; the socket of the run: `pentd::agent::the_agent_can_deny_and_justify_but_never_allow` |
| AG-12 | `pent denials --new MARK_FILE` shows only the refusals at or after the mark in the file, with the full count of each entry, and then writes the new mark into the file. A call with another file does not move the mark. A mark of another run, or a place that the run did not reach, hides nothing. When an entry with a refusal after the mark left the list, the command says so. The new mark goes into the file only after all lines are written; a failed write or a failure of pentd keeps the old mark. The file is never a link, and two calls do not hold it at the same time. With nothing new it prints nothing, so a hook after each tool call adds no text. Outside the sandbox the flag fails and makes no file. | `agent::tests::the_new_refusals_are_the_ones_after_the_mark_of_the_client`, `answer::tests::the_mark_moves_only_after_the_lines_are_written`, `answer::tests::the_mark_file_is_no_link_and_has_one_user_at_a_time`, `run_cli::denials_new_fails_outside_the_sandbox`, `containment_doc_claims::workspace::the_claude_code_hook_reports_each_new_refusal_one_time` (another client runs first with its own file) |

## Limits

- **A restart of pentd** gives the run a new session, and pentd no longer
  knows the old codes. A deny or a justification of an old code then fails with
  `unknown_question`. The access of that question got its refusal when the
  old pentd stopped.
- **The two lists can differ.** pentd can drop an event when the queue of
  the session is full (RN-13), so `pent denials` outside the sandbox can
  miss a refusal that the agent sees.
- **The mark file of the hook** is a file in the sandbox. Each program of
  the run can change it, as it can change each other file of the run, and
  so it can hide a refusal from the hook, or hold its lock so that the hook
  fails. A hook that stops after
  `pent denials --new` wrote the mark, but before Claude Code read the
  output of the hook, loses those lines. `pent denials` always lists each
  refusal of the run.
- **The file of the socket is not visible** in the sandbox: `[ -S
  "$PENT_RUN_SOCK" ]` is false, but `connect(2)` works.
- **A process of the same user on the host** can connect to the socket and
  deny or justify a question of the run. It can reach `pentd.sock` too, so
  this gives it nothing new.
