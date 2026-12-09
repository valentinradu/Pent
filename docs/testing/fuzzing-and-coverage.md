# Fuzzing and coverage

This document gives the commands of the fuzz run and of the coverage run,
the target of each fuzz run, the result, the coverage of each crate, and the
code that no test reaches.

`docs/security/fuzzing.md` holds the findings. `docs/testing/ghost-tests.md`
holds the audit of the tests that cannot fail.

## The rule that the run checks

`CLAUDE.md` says: library code must never panic for any input; a parser must
not index a slice without a check; arithmetic must not overflow. Each parser
of pent reads bytes that an attacker chooses, so each of these rules is a
security rule, not a style rule. A panic in the proxy stops the DNS server
or the TCP proxy of the sandbox. A wrong parse makes a policy decision on
bad data.

## How to repeat the runs

### The fuzz targets

Since step 7.9b, devkit (the tools of `rust-scaffolding`) runs the fuzz
targets. All targets are in one crate, `fuzz/` at the root of the
repository. The crate is its own workspace, so `cargo build --workspace`
of pent does not build it, and `cargo clippy --workspace --all-targets`
does not check it. `devkit.sh` holds the values of pent.

The dev shell of the flake gives `devkit`, `cargo-fuzz` and a nightly
toolchain with `llvm-tools` (`DEVKIT_NIGHTLY`). It gives no stable
toolchain: pent builds with the stable toolchain of rustup.

```bash
nix develop
devkit fuzz rule_file 150             # one target, 150 s
devkit fuzz "hostname rule_file" 150  # two targets
devkit fuzz --replay                  # each corpus one time, then stop
devkit fuzz --help
```

Run a fuzz target only when you want that run: a run uses each core.

The state is not in the repository. The corpus of each target is in
`~/.fuzz/pent/corpus/<target>`, and a finding goes to
`~/.fuzz/pent/artifacts/<target>/`. `devkit sweep` keeps the state in the
private S3 (the bucket `pent`, with the key in `secrets/s3.yaml`). The
corpora of before step 7.9b moved there: `protocol_line` (4,812 inputs),
and the corpus of `http_reply`, the old name of `advisor_reply` (119
inputs). The corpus and the one finding of `target_text`, which step 7.9
removed, are in `~/.fuzz/pent/retired/`, out of the way of devkit.

The review of step 7.9b found that `advisor_reply` built replies with a
1xx status, which the reader skips as interim replies since step 7.9: a
correct reader failed the target. It builds the statuses 200 to 999 now.
`http::tests::an_interim_reply_is_skipped` holds the two facts; the target
did not run after the change.

#### The long run of step 10.2

On 2026-12-09 each target of `fuzz/` ran for 600 seconds (four times the
earlier runs), one after the other, with `devkit fuzz` and the stored
corpus of `~/.fuzz/pent`. The host is a NixOS machine with Linux 7.3.6,
twelve cores. Builds and tests of pent ran at the same time for a part of
the run, so the number of inputs is the honest measure, not the time.

| Crate | Target | Inputs | Coverage (edges) | Features | Corpus |
|-------|--------|-------:|-----------------:|---------:|-------:|
| `pent` | `advisor_reply` | 32,351,965 | 188 | 573 | 126 |
| `pent-rules` | `domain_filter` | 11,084,509 | 364 | 1,630 | 546 |
| `pent-rules` | `hostname` | 124,838,533 | 144 | 378 | 121 |
| `pent-rules` | `protocol_line` | 159,966,966 | 804 | 2,403 | 1,243 |
| `pent-rules` | `rule_file` | 40,990,210 | 2,129 | 10,243 | 2,355 |
| | **Total** | **369,232,183** | | | |

No target found a crash, a leak, a time-out or a broken property. The
artifacts directory of each target stays empty.

This run makes the stale records above current:

- `protocol_line` ran with `PROTOCOL_VERSION` 2 and each message of
  `pentd.sock` up to the review of phase 9: the cause `base`, the
  operation `list`, `AgentDeny`, `Skip`, `Advice` with one note, the
  `home` and `workspace` of `Hold::Run`, the `context` of `Ask`, and the
  `workspace` of `Forget`.
- `hostname` and `domain_filter` ran with the types of step 9.4
  (`DomainName`, `DomainWidth`) and their stricter properties.
- `rule_file` ran with the field `workspace` of a rule entry and the scope
  `remember_here`.
- `advisor_reply` ran with `parse_reply` as before. `ReplyEnd` keeps only
  its unit tests in `pent`: the target does not read it.

Two surfaces still have no fuzz target. Step 10.2 names them, but no
target exists for them:

- `agent.sock` (`AgentRequest`, also the verb `new_denials` of step 10.3).
  Its decoder is the one of `pentd.sock` (`decode_line` with
  `deny_unknown_fields`), and AG-1 has a unit test for each refused form.
- The requests of the FUSE server. The `fuser` crate decodes the kernel
  messages. Pent sees typed calls (`lookup`, `rename`, ...), and the tests
  of `linux_fuse.rs` and of `containment_*` run them on real mounts.

### The property tests

The property tests need no nightly toolchain. They run with the normal test
command, and `PENT_PROPERTY_ROUNDS` sets the number of inputs:

```bash
PENT_REQUIRE_ALL_TESTS=1 cargo test --workspace --lib -- _properties
PENT_PROPERTY_ROUNDS=1000000 cargo test --workspace --lib -- _properties
```

Each property test has a seeded generator (`xorshift64*`) with the seed in
the source, so every run reads the same inputs. A failure is repeatable
without a corpus file.

Each property test also counts the inputs that reach the property, and it
fails when too few reach it. A generator that stops to make valid input
thus fails the test instead of turning it into a ghost test.

### The coverage

```bash
PENT_REQUIRE_ALL_TESTS=1 cargo llvm-cov --workspace --no-fail-fast --no-report
cargo llvm-cov report --summary-only
cargo llvm-cov report --html --output-dir target/llvm-cov
cargo llvm-cov report --text --output-dir target/llvm-cov-text
```

The HTML report is in `target/llvm-cov/html/index.html`, and the summary is
in `target/llvm-cov/summary.txt`.

## The fuzz targets

The host of the run is a NixOS machine with Linux 7.1.2, twelve cores. Four
other jobs ran at the same time, and the load average was about 36, so the
number of inputs is the honest measure, not the time.

Each target ran for 150 seconds.

| Crate | Target | What it reads | Inputs |
|-------|--------|---------------|-------:|
| `pent-proxy` | `hostname` | A host name. The one validator (`DomainName`, since step 9.4) must give a name that follows the rules (no label starts or ends with `-` since step 9.4), and a second parse must give the same name. | 13,213,320 |
| `pent-proxy` | `domain_filter` | A pattern and a list of names. A wildcard must match only a name below its suffix, and each wildcard has a base (since step 9.4). | 3,007,962 |
| | | **Total** | **16,221,282** |

Step 9.1 (2026-12-06) removed four targets of `pent-profile` with the
code that they read: `draft_roundtrip`, `doc_parse`, `draft_reasons` and
`event_line`. Their records went with them.

Step 9.2 renamed the crate `pent-profile` to `pent-rules`. The records of
the earlier runs (the coverage tables below) keep the old name.

The parsers of `pent-proxy` are private, so a fuzz
target cannot reach them without a change to the production code. The task
forbids such a change, so the property tests of those parsers sit next to
the code.

### The targets of the branch `next`

Each step of `PLAN.md` that adds a parser adds its fuzz target in the same
commit.

| Step | Crate | Target | What it reads | Inputs |
|------|-------|--------|---------------|-------:|
| 1.2 | `pent-rules` | `rule_file` | The text of a rule file. A file that `RuleSet::from_toml` accepts must give the same rules after `to_toml` and after `update_toml` with no change. With the first rule removed or with a rule added, the file must hold the same rules with the same count of each rule, in any order. | 2,014,385 |
| 1.4, 2.2, 2.4, 2.5 | `pent-rules` | `protocol_line` | One line of the protocol of `pentd.sock`, with the messages, the reasons and the codes of step 2.5. A line that `Message::decode_line` accepts must encode to one line that decodes to the same message. | 10,132,170 |
| 7.1b | `pent` | `advisor_reply` | The reply of the server of the advisor (`crates/pent/fuzz` until step 7.9b, now `fuzz/`; the target includes `advisor/http.rs` as it is, because the reader is private to the binary). `parse_reply` must not panic, and its body is never longer than the reply. A reply that the target builds, with `Content-Length` or with chunks of any size and bytes after the body, must read back to its status and its body. | 1,413,932 |
| 7.3, 7.1b | `pent-profile` | `target_text` | Removed in step 7.9 with `Target::from_str` (no reader since step 7.5). It read the text of a target, as the judge wrote it before a run. | 6,108,438 |

Each run took 151 seconds (`protocol_line` on 2026-11-23, the others on 2026-11-22) on a NixOS machine with Linux
7.3.3, with no finding. An earlier run of `rule_file` found that an update
can change the order of equal rules. The order has no effect on a
decision, so the property of the target now compares the rules in any
order. `docs/security/rules.md` (RF-11) and
`docs/security/protocol.md` (PR-7) name the properties.

**The record of `protocol_line` is stale.** Step 3.1 adds the cause `base`
to `Event` (`DecidedBy::Base`). The target reads the new form, but it did
not run with it yet. Run it again before phase 3 ends.

Step 5.4 adds the operation `list` to `FsOp`, which the events of
`pentd.sock` carry. The target reads it, but it did not run with it yet:
one more reason for the next run.

Step 6.1 adds the messages `AgentDeny` and `Skip` and the source `agent`
to `pentd.sock`, and a new protocol on `agent.sock` (`AgentRequest`). No
fuzz target reads `agent.sock` yet, and `protocol_line` did not run with
the new messages.

Step 7.2 adds the message `Advice` to `pentd.sock`, and step 7.3 the
messages of the grants before the start and the cause `predicted`;
`protocol_line` did not run with them. Step 7.3 also adds the parser of
the text of a target (`Target::from_str`), which reads the lines of the
model.

Step 7.5 removes the messages of the grants before the start (`Predict`,
`Proposal`, `Accept`, `Granted`, `Used`, `ProposalDone`) and the cause
`predicted`. `Target::from_str` had no reader in the code after that, only
its test and `target_text`; step 7.9 removed the three.

Step 7.7 changes the fields of `Advice` (one `note`, no choice and no
width) and removes `Choice`; `protocol_line` did not run with it.

The second review of step 7.9 adds the field `home` to `Hold::Run`;
`protocol_line` did not run with it.

Step 8.1 adds the field `context` to `Ask` (`context.rs`), with its limits;
`protocol_line` did not run with it. The record of `protocol_line` stays
stale.

Step 9.4 replaces the validator and the matcher of the proxy with the
types of the rules (`DomainName`, `DomainWidth`), and the targets
`hostname` and `domain_filter` read the new API with stricter properties.
Their records are stale until step 10.2.

Step 8.4 adds the field `workspace` to a rule entry, the scope
`remember_here`, and the workspace of `Hold::Run` and of `SessionInfo`.
The plan asked for a new run of `rule_file` in this step; the user runs a
fuzz target only on request, so the records of `rule_file` and
`protocol_line` are stale until step 10.2.

The review of phase 8 adds the field `workspace` to `Forget` and raises
`PROTOCOL_VERSION` to 2. The record of `protocol_line` is for version 1, so
it is stale. `protocol_line` did not run with version 2 or with the new
field.

The third review of step 7.1b moved the reader of the reply from
`pent-proxy` into `pent` (`advisor/http.rs`), with its target, and added
`is_complete` (now `ReplyEnd`), which `advisor_reply` does not read yet: the record of
`advisor_reply` holds for `parse_reply` only, and the next run must add the
property of `ReplyEnd`.

`advisor_reply` (then `http_reply` in `pent-proxy`, later `judge_reply` in `pent`) and `target_text` ran for 151 seconds each on 2026-11-29, on
a NixOS machine with Linux 7.3.3 and a load average of about 40. The first
run of `target_text` found FUZZ-4 (`docs/security/fuzzing.md`): a target
that did not read back from its text. After the fix, the crash input
passes, and a second run of 151 seconds found nothing. `advisor_reply` found
nothing.

Step 7.1 added a reader of the header of a GGUF file; it went with the
model in the process (2026-11-28), so no target needs it.

## The property tests

Each test ran with `PENT_PROPERTY_ROUNDS=1000000`. The whole run took 196
seconds. The default of the test suite is smaller (20,000 to 200,000, in
the source of each module), so a normal `cargo test` stays short.

| File | Module | The property |
|------|--------|--------------|
| `pent-proxy/src/dns.rs` | `wire_properties` | `read_name` keeps its rules for every message and every start position; `read_question` never ends after the message; an error response always has the QR bit and the right question count; `process_upstream_response` clamps every TTL; the name that the server checks is the name that it forwards; `clamp_ttl` stays in the bounds. |
| `pent-proxy/src/proxy.rs` | `handshake_properties` | A SOCKS5 request gives back exactly the bytes of the client; an HTTP CONNECT target that the parser calls a domain is never an IP address; the parser takes only a line whose method is `CONNECT`, and it never changes the port. |
| `pent-proxy/src/inspect.rs` | `inspect_properties` | The inspector finds the server name of a well-formed ClientHello; it never reports a name that is not in the record; a full record is always complete, so the read always stops; the `Host` reader never reports an IP address. |
| `pent-proxy/src/filter.rs` | `filter_properties` | A normalized name follows the rules and the normalization is idempotent; a wildcard matches only a name below its suffix. |
| `pent-proxy/src/netaddr.rs` | `netaddr_properties` | The IPv4 ranges are the documented ones, checked against a second table with plain arithmetic; every boundary of every range holds; the IPv4-mapped and the NAT64 forms keep the class of their IPv4 address. |
| `pent-rules/src/event.rs` | `event_properties` | One event is one line, and the line reads back as the same event; a line that a program changed gives an error or the same event. |

The generator of each module builds a message that looks like the real
thing and then breaks it in one place, so the parser sees a valid input
often enough and a broken input in every position. A generator that makes
only noise reaches only the first check of a parser.

## The findings

Two findings. `docs/security/fuzzing.md` holds the attack, the effect and
the fix of each one.

| ID | Severity | One line | State |
|----|----------|----------|-------|
| FUZZ-2 | Low | The DNS server cleared the truncation bit of an upstream answer. | Fixed (`918b6db`); the EDNS part is open |
| FUZZ-3 | Informational | The documentation of the domain filter named a pattern form that the code rejects. | Fixed (step 7.9) |

**No input made any parser panic.** No input made a parser read outside a
buffer, loop forever, or overflow an integer. The parsers of `pent-proxy`
already use `get` and `saturating_*` everywhere, and the property tests
check the end position of each name and each question against the length of
the message.

## The coverage

The run uses the whole test suite with `PENT_REQUIRE_ALL_TESTS=1`, so no
test skips. The numbers are after the new tests of this change.

| Crate | Regions | Functions | Lines |
|-------|---------|-----------|-------|
| `pent` | 87.04% (2397/2754) | 91.24% (177/194) | 88.44% (1515/1713) |
| `pent-profile` | 97.50% (5349/5486) | 98.98% (387/391) | 98.38% (3393/3449) |
| `pent-proxy` | 94.25% (13387/14204) | 97.25% (813/836) | 95.02% (7064/7434) |
| `pent-sandbox` | 79.23% (12690/16016) | 73.22% (708/967) | 78.18% (7174/9176) |
| `pent-settings` | 92.04% (2290/2488) | 89.78% (167/186) | 91.50% (1152/1259) |
| **Total** | **88.19%** | **87.49%** | **88.13%** |

The numbers hold the test code too, because the test modules sit in the
source files. A file with a large property test thus shows missed regions
that belong to the generator, not to the production code. The lists below
count only the lines above the first `#[cfg(test)]` of each file.

### The parsers after the new tests

| File | Lines with no test |
|------|-------------------:|
| `pent-profile/src/event.rs` | 0 |
| `pent-proxy/src/filter.rs` | 0 |
| `pent-proxy/src/netaddr.rs` | 0 |
| `pent-proxy/src/inspect.rs` | 1 |
| `pent-proxy/src/server.rs` | 10 |
| `pent-proxy/src/proxy.rs` | 26 |
| `pent-proxy/src/dns.rs` | 44 |

Before the new tests the same files had 4, 0, 5, 0, 5, 29, 27 and 86
lines with no test. Step 9.1 removed `doc.rs` and `render.rs` from the
table.

### The gaps that the run found, by kind

**An error path that no test reaches.** This is the most common gap and the
most valuable one: the code that runs when something goes wrong is the code
that runs when an attacker is at work.

| Where | The path | State |
|-------|----------|-------|
| `dns.rs`, `handle_query` | A query with an opcode that is not 0, a zone transfer, a class that is not IN, a name that is not a host name. | Closed |
| `dns.rs`, `build_servfail_response` | The answer of an internal error. | Closed |
| `dns.rs`, `query_upstream` | No upstream server; an upstream that answers an error code. | Closed |
| `dns.rs`, `receive_reply` | A datagram that does not match the query. | Closed |
| `dns.rs`, `run_on` and `run_tcp_on` | A message that already has the QR bit; a connection above the limit; a connection with no query. | Closed |
| `proxy.rs`, `send_failure` | The 502 answer of an HTTP CONNECT to a destination that refuses. | Closed |
| `server.rs`, `TryFrom<&ProxySettings>` | Each field that the user sets. | Closed |
| `event.rs`, `path_json::deserialize` | A path that is neither a string nor an object; an object with no `bytes` field. | Closed |
| `dns.rs`, `run_on` and `serve_tcp` | A receive error, a send error, a write error, a task that panicked, a response that is too long for TCP. | Open: these need an I/O failure that a test cannot make on a loopback socket. |
| `dns.rs`, `query_upstream` | A bind, connect or send that fails on the upstream socket. | Open: same reason. |
| `dns.rs`, `read_system_resolvers` | A `/etc/resolv.conf` with an entry that is not an address, or with no entry. | Open: the function reads a fixed path. A test would need a parameter for the path, which is a change of the production code. |
| `proxy.rs`, `serve` | A read error of the first client data, and a write error of the first bytes to the destination. | Open: same reason as above. |
| `proxy.rs`, `check_target` | A domain on the allowlist that does not resolve. | Open: the test would need a name resolution that fails, which depends on the resolver of the host. A test that relies on it is a ghost test on a machine with a wildcard resolver. |

**A whole function that no test reaches.**

| Where | The function | State |
|-------|--------------|-------|
| `server.rs` | `ProxyHandle::allowlist`, `connections_accepted_ref`, `dropped_events`, `add_domain`. `add_domain` changes the allowlist of a running proxy, so it is a security function. | Closed |
| `event.rs` | `PathVisitor::expecting`. | Closed |

**A branch of a security decision that no test reaches.**

| Where | The branch | State |
|-------|-----------|-------|
| `dns.rs` | NOTIMP for an opcode that is not 0, for a zone transfer and for a class that is not IN. A zone transfer would give the program the whole zone. | Closed |
| `dns.rs` | NXDOMAIN for a name that is not a host name, with the violation message. | Closed |
| `dns.rs` | The server ignores an upstream datagram that does not match. This is the defence against a spoofed answer. | Closed |
| `dns.rs` | The server never answers a message that has the QR bit, over UDP and over TCP. | Closed |
| `server.rs` | `private_destinations` from the settings: `deny` must give `Deny` and `allow` must give `Allow`. | Closed |
| `inspect.rs` | `Inspect::for_port(80)`: the whole HTTP `Host` inspection starts here, and no test chose it. | Closed |
| `proxy.rs`, `serve` | The branch that blocks a connection because the TLS server name or the HTTP `Host` header is not on the allowlist. | Open: see below. |

### What the run does not cover, and why

- **The end of the inspection path in `proxy.rs`.** The proxy inspects only
  port 443 and port 80. A test must thus make the destination listen on one
  of those ports, and an unprivileged test cannot bind a port below 1024
  (`/proc/sys/net/ipv4/ip_unprivileged_port_start` is 1024). The decision
  function `check_requested_host` has unit tests for the allowed name, the
  missing name and the fronted name (`test_check_requested_host_sni`,
  `test_sni_names_ip_connection`), so the rule is proven; only the wiring
  in `serve` is open. A test for the wiring needs a machine that lowers
  `ip_unprivileged_port_start`, or a change that makes the port list a
  setting.
- **Two error paths that no caller can reach.** `ProxyHandle::attach_listeners`
  returns `ProxyError::Shutdown` when the proxy is stopped, but
  `ProxyHandle::shutdown` takes `self`, so no caller holds a handle after
  the stop. `ProxyServer::start` maps an error of `local_addr` on a socket
  that it just bound. Both are defensive code. A test cannot reach them
  without a change to the production code.
- **`pent-sandbox` below 80%.** `linux_landlock.rs` (43% of lines),
  `linux_proxynet.rs` (45%), `linux.rs` (68%) and `linux_overlayfs.rs`
  (75%; step 9.1 removed it) hold the kernel calls. Their uncovered parts are the error paths of
  `landlock(2)`, `mount(2)` and `unshare(2)`, which need a kernel that
  refuses the call. Another change owns these files, so this run did not
  touch them.
- **`pent/src/commands/check.rs` (50% of lines) and `config.rs` (58%).**
  These print the report of the host and the settings. The low number comes
  from the branches for a host that has no Landlock and no user namespace.
  They are not parsers and not security decisions.
- **The fuzz corpora.** The run keeps no corpus in the repository. Each
  target starts from an empty corpus and reaches the numbers above in 150
  seconds. A longer run with a stored corpus would go deeper.

## The tests that this change adds

### The fuzz targets

- `crates/pent-proxy/fuzz/fuzz_targets/{hostname,domain_filter}.rs`

Since step 7.9b, these files are in `fuzz/fuzz_targets/`.

### The property tests

- `pent-proxy/src/dns.rs`, `mod wire_properties`: six properties.
- `pent-proxy/src/proxy.rs`, `mod handshake_properties`: three properties.
- `pent-proxy/src/inspect.rs`, `mod inspect_properties`: four properties.
- `pent-proxy/src/filter.rs`, `mod filter_properties`: two properties and
  the two tests of FUZZ-3.
- `pent-proxy/src/netaddr.rs`, `mod netaddr_properties`: four properties.
- `pent-rules/src/event.rs`, `mod event_properties`: two properties.

`pent-proxy/src/test_support.rs` and `pent-rules/src/fixture.rs` hold the
seeded generator `Rng` and the function `rounds`.

### The tests of the findings

- `dns.rs`: `the_server_keeps_the_truncation_bit` (FUZZ-2; a plain test
  since the fix, which removed the test of the old behaviour).
- `filter.rs`: `a_pattern_with_two_wildcards_is_rejected` (FUZZ-3) and
  `the_catch_all_patterns_are_refused`.

### The tests of the coverage gaps

- `dns.rs`: `every_query_type_has_a_text`,
  `a_query_with_another_opcode_gets_notimp`, `a_zone_transfer_gets_notimp`,
  `a_query_in_another_class_gets_notimp`,
  `a_name_that_is_not_a_host_name_is_blocked`,
  `the_servfail_answer_repeats_the_question`,
  `a_server_without_an_upstream_cannot_resolve`,
  `the_server_ignores_an_upstream_datagram_that_does_not_match`,
  `the_server_does_not_answer_a_response`,
  `the_tcp_server_answers_and_closes_on_a_response`,
  `the_tcp_server_closes_an_empty_connection_and_holds_its_limit`,
  `an_upstream_error_code_makes_the_server_try_the_next_one`.
- `inspect.rs`: `only_the_two_ports_of_a_first_client_message_get_an_inspection`,
  `a_first_byte_that_is_not_a_method_ends_the_http_read`,
  `the_reader_stops_at_the_end_of_the_client_data`.
- `netaddr.rs`: `each_reason_has_its_own_text`.
- `proxy.rs`: `an_http_connect_to_a_closed_port_gets_502`.
- `server.rs`: `each_setting_reaches_the_configuration`,
  `a_domain_added_at_run_time_reaches_the_filter`.
- `event.rs`: `the_outcome_of_each_kind_of_event`,
  `a_path_of_another_type_names_both_forms`,
  `a_path_object_without_bytes_is_an_error`.

### One test that this change repairs

`server.rs`, `test_integration_direct_ip_blocked` used two fixed ports and
dropped the result of the read. An empty read left the buffer at zero, and
the test then failed with the message "Direct IP should be rejected", which
names the wrong cause. The test failed one time in the coverage run, under
load. It now binds port 0, takes the address from the handle, and reads the
whole reply with a timeout.
