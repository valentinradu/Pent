# The protocol of pentd

This report lists the security properties of the messages and the codec
of `pentd.sock`, with the test of each property. [pentd.md](pentd.md) has
the socket, the queue and the roles; [agent.md](agent.md) has the
protocol of `agent.sock`.

## Scope

- `crates/pent-rules/src/protocol.rs` and its modules in `protocol/`: the
  messages `Hold`, `Ask`,
  `Question`, `Answer`, `Verdict`, `Watch`, `Rejected`, `Event`,
  `Questions`, `Denials`, `Denial`, `Forget`, `Forgotten`, `End`,
  `Session`, `EventsDropped`, `Gone`, `AgentDeny` and `Skip`, and the JSON
  lines codec. `Rejected` names
  one of ten reasons: `unknown_question`, `bad_width`, `not_human`,
  `not_permitted`, `too_long`, `too_many`, `rule_not_kept`,
  `unknown_session`, `rules_not_written` and `no_answer`. An `Event` has
  the cause `base` when the base decided it with no question.
- The serde forms of the rule types in `rule.rs` and `class.rs`, which the
  messages carry.
- `crates/pent-rules/src/context.rs`: the context of a question in an
  `Ask`, and its limits.

## Threat model

pentd reads lines from each client, and `pent run` reads the lines of
pentd. A line can come from a client with a bug, from a newer or an older
pent, or from a process of the same user. The program in the sandbox
cannot reach `pentd.sock` (PD-10), but it chooses the text of many fields:
the paths, the domain names, the name of the program and the command line.
Thus:

- The decoder must not panic, and it must not use memory without a limit.
  A decoded value must not make pentd panic later, for example in the
  arithmetic of a deadline.
- A decoded message must carry only targets that a rule file also accepts,
  so a message cannot make a rule that the rule file refuses.
- The text that the program chose must stay data: it cannot add a field or
  a second message, and it cannot reach a terminal as a control sequence.

## How to run the tests

```bash
cargo test -p pent-rules protocol

# In the dev shell (nix develop), and only for a fuzz run that you want:
devkit fuzz protocol_line 150
```

## The properties

| ID | Property | Test |
|---|---|---|
| PR-1 | Each message is one frame on one line, `{"v":4,"msg":...}`. The encoder escapes a newline in a string, so a field cannot start a second message. A line with a newline before its end is an error. | `protocol::tests::codec::each_message_survives_a_round_trip_on_one_line`, `a_long_line_or_an_inner_newline_is_refused` |
| PR-2 | The decoder reads only the version first. A frame of another version gives the version error, also when its message is unknown, when the frame has a new field, and when it has no `msg`. `PROTOCOL_VERSION` is 4: version 3 (2026-12-11) has a question with no deadline, and version 4 (the release after 0.3.0) has no `Advice` and no source `model`. Each message refuses an unknown field, so two pents of different versions get the clear version error, not a JSON error. `agent.sock` has its own `AGENT_PROTOCOL_VERSION` 1. It is first released in 0.3.0, with `new_denials`, so no older `pent run` speaks it; the next change after a release increases it. On a line that it cannot decode, `pent run` closes the connection, and the client names a version difference as one possible cause. | `the_version_comes_before_the_frame_and_the_message`, `agent::tests::no_message_of_pentd_decodes_as_a_request_of_the_agent` |
| PR-3 | A line has at most 64 KiB (`MAX_LINE_LEN`), in the decoder and in the encoder. | `a_long_line_or_an_inner_newline_is_refused` |
| PR-4 | The decoder checks each value with the type of the rules: a path is absolute, has no `..` component and no NUL byte, a key is a safe file name, a port is not 0, and a wildcard does not cover a public suffix. | `a_line_with_a_bad_value_is_refused` |
| PR-5 | An unknown field is an error at each level, also in a target of a menu. An unknown message and an unknown value are errors. | `a_line_with_a_bad_value_is_refused` |
| PR-6 | A test holds the form of a line, so a change of the form is a decision, not an accident. | `the_form_of_a_line_is_stable` |
| PR-7 | A line that the decoder accepts encodes to one line that decodes to the same message. | The fuzz target `protocol_line`: 159,966,966 inputs in 600 s, with version 2 and each message, no finding (2026-12-09; `docs/testing/fuzzing-and-coverage.md`). |
| PR-8 | A deadline has at most 600 s (`MAX_DEADLINE`). The decoder refuses a longer one, so `Instant::now() + deadline` in pentd cannot overflow. | `a_line_with_a_bad_value_is_refused`, `a_deadline_has_a_limit` |
| PR-9 | A time is a signed number of milliseconds since 1970. A host with a clock before 1970 can still encode each message. | `a_time_before_1970_is_negative_and_survives` |
| PR-10 | `pent run` sends an `Ask`, which has no number. Only pentd gives a number, in a `Question`. Thus no number has a special meaning. | `each_message_survives_a_round_trip_on_one_line` |
| PR-11 | The text of a decode error escapes each control character and each format character, because the error can quote the line. | `the_text_of_an_error_escapes_control_characters` |
| PR-12 | The mappings between `Access` and `Request` are exhaustive in both directions, so a new kind of access does not compile until the protocol can carry it. | `a_request_and_an_access_map_both_ways` |
| PR-13 | The reply to `questions` and to `denials` ends with `end`, so a client knows the end of a reply without a time limit. A `forget` carries a checked target (PR-4), not the number of a rule, so it cannot name a rule by its place in a file that changed. It also carries the workspace of the rule (a checked rule path, or none), so pentd keeps the rules of the same target in the other workspaces. | `each_message_survives_a_round_trip_on_one_line`, `pent_questions_and_pent_allow_answer_with_a_width_and_a_rule`, `a_forget_by_target_removes_only_that_target`, `a_forget_by_number_keeps_the_rules_of_the_other_workspaces` |
| PR-14 | The code of a session and of a question is a string of 6 characters from `23456789abcdefghjkmnpqrstuvwxyz`. The decoder refuses a number, a shorter or a longer string, and another character; an uppercase letter counts as lowercase. A value with no code does not encode. | `a_code_has_six_characters_and_survives_a_round_trip`, `a_line_with_a_bad_value_is_refused` |
| PR-15 | An `Ask` carries the context of its question: the chain of the processes, the working directory and the earlier accesses of the program. The context has limits: at most 8 processes, 12 words of a command line, 256 bytes for one text, 8 earlier accesses, and 4096 bytes of text in all. `Context::new` cuts the text to fit them, at the end of a character, and the decoder refuses a context over a limit. A path has no limit of its own, so a question with a long path can be too long for one line with its context. Then `pent run` and pentd send it without its context, and the question still goes: both encode the real line first, and drop the context only when that line is too long (`Message::encode_line_shedding_context`). pentd also drops the context in its queue, so a later copy of the question fits too. An empty context is not on the wire. | `context::tests::a_long_text_is_cut_at_the_end_of_a_character`, `a_long_command_line_keeps_its_first_words_and_counts_the_rest`, `the_budget_keeps_the_program_and_the_newest_accesses_first`, `a_long_chain_stops_at_its_limit`, `the_decoder_refuses_a_context_over_a_limit`, `protocol::tests::codec::a_line_with_a_bad_value_is_refused`, `each_message_survives_a_round_trip_on_one_line`, `protocol::tests::codec::a_message_too_long_with_its_context_loses_only_the_context`, `queue::tests::questions::a_question_can_lose_its_context_in_the_queue` |
| PR-16 | The scope `remember_here` asks pentd for a rule with the workspace of the run of the question. `Hold::Run` and `SessionInfo` carry the workspace of the run as a checked rule path (PR-4); a frame with no workspace still decodes. | `each_message_survives_a_round_trip_on_one_line`, `pentd::queue::remember_here_writes_the_workspace_of_the_run` |

The mode of `pentd.sock`, the check of `SO_PEERCRED` and the limit of the
reader are PD-2, PD-3 and PD-8 in [pentd.md](pentd.md). pentd makes the
menu of each question itself, and only the human answers on the socket
(QU-3, QU-5, QU-16).
