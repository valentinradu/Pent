# Fuzzing: the findings

This report holds the findings of the fuzz runs of the parsers of pent.
`docs/testing/fuzzing-and-coverage.md` gives the commands, the targets,
the coverage and the record of each run.

The scope is each parser that reads bytes which an attacker chooses:

| Parser | File | Who writes the bytes |
|--------|------|----------------------|
| The DNS message parser and builder | `crates/pent-proxy/src/dns/wire.rs`, `crates/pent-proxy/src/dns/upstream.rs` | The program in the sandbox (the query) and the upstream server (the answer) |
| The SOCKS5 and HTTP CONNECT readers | `crates/pent-proxy/src/proxy/socks5.rs`, `crates/pent-proxy/src/proxy/http.rs` | The program in the sandbox |
| The TLS ClientHello reader | `crates/pent-proxy/src/inspect.rs` | The program in the sandbox |
| The domain filter and the host normalization | `crates/pent-proxy/src/filter.rs` | The program in the sandbox |
| The address classification | `crates/pent-proxy/src/netaddr.rs` | The upstream DNS answer and the request |
| The protocol of `pentd.sock` | `crates/pent-rules/src/protocol.rs` | A client of the socket ([protocol.md](protocol.md), PR-7) |
| The rule files | `crates/pent-rules/src/rule_file.rs` | The user, by hand ([rules.md](rules.md), RF-11) |
| The HTTP reply of the advisor server (`parse_reply`) | `crates/pent/src/advisor/http.rs` | The process that serves the port of the advisor |

`agent.sock` and the requests of the FUSE server have no fuzz target. The
decoder of `agent.sock` is the one of `pentd.sock` (AG-1 in
[agent.md](agent.md)), and the `fuser` crate decodes the FUSE messages.

A finding has a test. A test of an open finding holds the secure assertion
and has the mark `#[ignore = "OPEN FUZZ-<n>: ..."]`.

## Findings

| ID | Severity | One line | State | Test |
|----|----------|----------|-------|------|
| FUZZ-2 | Low | The DNS server cleared the truncation bit of an upstream answer, so the client never asked again over TCP and lost records. | Fixed (`918b6db`); the EDNS part is open | `wire_properties::the_server_keeps_the_truncation_bit` |
| FUZZ-3 | Informational | The documentation of the domain filter stated a pattern form (`*.*.example.com`) that the code refuses. | Fixed: the documentation names `**.example.com` and says that two wildcards are refused | `a_pattern_with_two_wildcards_is_rejected` |
| FUZZ-4 | Low | The text of a target did not read back to the same target. | Fixed (2026-11-29); the parser is removed | None: the parser is gone |

No input made a parser panic, read outside a buffer, loop without end, or
overflow an integer.

### FUZZ-2 — the DNS server cleared the truncation bit

**Where.** `DnsServer::finish_response` in `crates/pent-proxy/src/dns.rs`
removed the bit (`*flags = (FLAG_QR | rd) & !FLAG_TC;`). The comment said
that the server does not serve DNS over TCP, but `DnsServer::run_tcp_on`
serves it on `127.0.0.1:53`.

**The effect.** The client took a short answer as the whole answer. The
effect is in the safe direction: the client sees fewer addresses, so the
proxy blocks more. The cost is a program that cannot reach a host with
many addresses.

**The fix.** The bit of the upstream answer stays, so a client asks again
over TCP. **Open:** the server drops the EDNS record of the client
(`build_dns_query` writes no additional section), so the upstream keeps
the limit of 512 bytes and truncates a large answer more often than
necessary.

### FUZZ-3 — the documentation of the filter stated a refused pattern

The module documentation of `crates/pent-proxy/src/filter.rs` named
`*.*.example.com`, but a wildcard is valid only in the first label. The
filter dropped the pattern with a warning, so it allowed no name
(fail-closed). The run also found that `*` and `**` allowed each name. The
proxy and the rules share one wildcard type (`DomainWidth`), which refuses
both (`the_catch_all_patterns_are_refused`). The test of the finding is
`filter_properties::a_pattern_with_two_wildcards_is_rejected`.

### FUZZ-4 — the text of a target did not read back

`Target::from_str` in `crates/pent-rules/src/rule.rs` trimmed the value:
`write / / ` read as the path `/ `, which wrote back as `/`. Also
`read /a/**/` read as the exact path `/a/**`, which wrote back as a
subtree, a wider grant. The fix stopped the trim and refused an exact path
whose last name is `**`. No code reads a target as text now, so the
parser, its test (`tests::a_target_reads_back_from_its_text`) and the
target `target_text` are removed.

## What the runs did not find

- No panic, in any parser, for any input.
- No read outside a buffer. Each parser of `pent-proxy` uses `get` and
  `saturating_*`, and the property tests check the end position of each
  name and each question against the length of the message.
- No loop without end. The pointer loop of `read_name` only moves
  backward and counts its hops; the record loop of
  `process_upstream_response` moves forward by at least twelve bytes for
  each record; the extension loop of `extract_sni` takes at least three
  bytes for each name.

The targets of the removed watch flow (`doc_parse`, `draft_reasons`,
`draft_roundtrip`, `event_line`) are gone with their parsers.
