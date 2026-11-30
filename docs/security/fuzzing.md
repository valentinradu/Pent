# Fuzzing: the findings

This document holds the findings of the fuzz run of the parsers of pent.
`docs/testing/fuzzing-and-coverage.md` gives the commands, the targets and
the coverage.

The scope is every parser that reads bytes which an attacker chooses:

| Parser | File | Who writes the bytes |
|--------|------|----------------------|
| The DNS message parser and builder | `crates/pent-proxy/src/dns.rs` | The sandboxed program (the query) and the upstream server (the answer) |
| The SOCKS5 and HTTP CONNECT readers | `crates/pent-proxy/src/proxy.rs` | The sandboxed program |
| The TLS ClientHello reader | `crates/pent-proxy/src/inspect.rs` | The sandboxed program |
| The domain filter and the host normalization | `crates/pent-proxy/src/filter.rs` | The sandboxed program |
| The address classification | `crates/pent-proxy/src/netaddr.rs` | The upstream DNS answer and the request |
| The profile document and the draft | `crates/pent-profile/src/{doc.rs,render.rs}` | The recorder, thus the watched program |
| The event line of the watch log | `crates/pent-profile/src/event.rs` | A program with write access to the state directory |
| The HTTP reply of the advisor server (`parse_reply`) | `crates/pent/src/advisor/http.rs` | The process that serves the port of the advisor |

A finding has a test. A test that passes proves the behaviour of today. A
test that fails holds the secure assertion and has the mark
`#[ignore = "OPEN FUZZ-<n>: ..."]`.

## Findings

| ID | Severity | One line | State | Test |
|----|----------|----------|-------|------|
| FUZZ-2 | Low | The DNS server cleared the truncation bit of an upstream answer, so the client never retried over TCP and lost records. | Fixed (`918b6db`); the EDNS part is open | `wire_properties::the_server_keeps_the_truncation_bit` |
| FUZZ-3 | Informational | The documentation of the domain filter stated a pattern form (`*.*.example.com`) that the code rejects. | Fixed (step 7.9): the documentation names `**.example.com` and says that two wildcards are refused | `a_pattern_with_two_wildcards_is_rejected` |
| FUZZ-4 | Low | The text of a target did not read back to the same target: the parser trimmed a path whose last name ends with a space, and an exact path `/a/**` wrote back as a subtree. | Fixed (2026-11-29); the parser went in step 7.9 (no reader) | — |

No input made any parser panic. No input made a parser read outside a
buffer, loop forever, or overflow an integer.

### FUZZ-2 — the DNS server cleared the truncation bit (Low)

**State: fixed by `918b6db` (2026-10-25)**: the bit of the upstream answer
stays, and a client asks again over TCP. The second half of the fix below,
the EDNS record of the client, is still open. The text below is the record
of the finding.

**Where.** `DnsServer::finish_response` in `crates/pent-proxy/src/dns.rs`:

```rust
*flags = (FLAG_QR | rd) & !FLAG_TC;
```

**What happens.** The upstream server sets the truncation bit when the
answer does not fit in one UDP datagram. The bit tells the client to ask
again over TCP. The pent server removes the bit and sends the short answer.
The client takes the short answer as the whole answer.

The comment above the line says that the server does not serve DNS over
TCP. That is no longer true: `DnsServer::run_tcp_on` serves DNS over TCP,
and the Linux child has `127.0.0.1:53` for UDP and for TCP.

The server also drops the EDNS record of the client: `build_dns_query`
writes a query with no additional section. The upstream thus keeps the
512-byte limit, and a large record set is truncated more often than it
needs to be.

**What the attacker gets.** Nothing directly. The effect is in the safe
direction: the client sees fewer addresses, so the proxy blocks more. The
cost is a program that cannot reach a host which has many addresses, and a
user who cannot see why.

**The fix.** Keep the truncation bit of the upstream answer, and forward
the EDNS record of the client.

**Test.** `crates/pent-proxy/src/dns.rs`,
`wire_properties::the_server_keeps_the_truncation_bit` (a plain test since
the fix; the test of the old behaviour went with it).

### FUZZ-3 — the documentation of the filter states a pattern that the code rejects (Informational)

**State: fixed in step 7.9:** the module documentation of `filter.rs` names `**.example.com` for any depth, and says that a pattern with two wildcards is refused. The text below is the record of the finding.

**Where.** The module documentation of `crates/pent-proxy/src/filter.rs`:

```text
//! - Multiple wildcards: `*.*.example.com` (matches `a.b.example.com`)
```

`normalize_pattern` accepts a wildcard only in the first label, so
`DomainPattern::parse("*.*.example.com")` returns
`DomainNameError::InvalidWildcard`. `DomainFilter::new` then logs a warning
and drops the pattern.

**What the attacker gets.** Nothing. The behaviour is fail-closed: a
pattern that the filter drops allows no name. The risk is a user who writes
the documented form, does not read the warning, and believes that the rule
is active.

The run also wrote down two forms that the documentation does not name:
`*` allows every name of one label, and `**` allows every name. The test
`the_catch_all_patterns_allow_everything_below_them` holds them.

**The fix.** Remove the line from the documentation, or accept the form.

**Test.** `crates/pent-proxy/src/filter.rs`,
`filter_properties::a_pattern_with_two_wildcards_is_rejected`.

### FUZZ-4 — the text of a target did not read back to the same target (Low)

**State: fixed on 2026-11-29**, in step 7.1b, by the target `target_text`.
Step 7.9 removed the parser, its test and the target: since step 7.5 no
code reads a target as text. The text below is the record of the finding.

**Where.** `Target::from_str` in `crates/pent-profile/src/rule.rs`.

**What the run found.** `write / / ` read as the exact path `/ ` (a name of
one space), which writes as `write / `. That text read back as `/`,
because the parser trimmed it. The same kind of break: `read /a/**/` read
as the exact path `/a/**`, which writes as `read /a/**`, a subtree.

**What the attacker gets.** Little at that time. pentd read the lines of
the judge (the advisor of today) with this parser, and their values had no
space. But the target
that pentd checks and the target that a rule or a screen shows must be one
target: a subtree that comes back from an exact path is a wider grant.

**The fix.** The parser does not trim the value, and it refuses an exact
path whose last name is `**`.

**Test.** None now: the parser is gone. Until step 7.9,
`tests::a_target_reads_back_from_its_text` and the target `target_text`.

## What the run did not find

- No panic, in any parser, for any input.
- No read outside a buffer. Every parser of `pent-proxy` uses `get` and
  `saturating_*`, and the property tests check the end position of each
  name and each question against the length of the message.
- No loop that does not stop. The pointer loop of `read_name` only moves
  backward and counts its hops; the record loop of
  `process_upstream_response` moves forward by at least twelve bytes for
  each record; the extension loop of `extract_sni` takes at least three
  bytes for each name.
- No draft that fails to parse back, and no draft with a control character,
  for any rule text.
- No event line that holds a line break, so one crafted path cannot write a
  second event into the watch log.
