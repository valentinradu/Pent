# Fuzzing and coverage

This file gives the commands, the fuzz targets, the record of each run, the
property tests and the coverage. [fuzzing.md](../security/fuzzing.md)
holds the findings. [ghost-tests.md](ghost-tests.md) holds the audit of the
tests that cannot fail.

`CLAUDE.md` says: library code must never panic for any input, a parser
must not index a slice without a check, and arithmetic must not overflow.
Each parser of pent reads bytes that an attacker chooses, so each rule is a
security rule. A panic in the proxy stops the DNS server or the TCP proxy of
the sandbox. A wrong parse makes a policy decision on bad data.

## The commands

### The fuzz targets

devkit (the tools of `rust-scaffolding`) runs the fuzz targets. All
targets are in one crate, `fuzz/`, which is its own workspace: `cargo build
--workspace` and `cargo clippy --workspace` of pent do not touch it.
`devkit.sh` holds the values of pent. The dev shell of the flake gives
`devkit`, `cargo-fuzz` and a nightly toolchain with `llvm-tools`
(`DEVKIT_NIGHTLY`). It gives no stable toolchain: pent builds with the
stable toolchain of rustup.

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
corpus and the finding of the removed target `target_text` are in
`~/.fuzz/pent/retired/`.

### The property tests

The property tests need no nightly toolchain. `PENT_PROPERTY_ROUNDS` sets
the number of inputs:

```bash
PENT_REQUIRE_ALL_TESTS=1 cargo test --workspace --lib -- _properties
PENT_PROPERTY_ROUNDS=1000000 cargo test --workspace --lib -- _properties
```

Each property test has a seeded generator (`xorshift64*`, `Rng` and
`rounds` in `pent-proxy/src/test_support.rs` and `pent-rules/src/fixture.rs`),
so each run reads the same inputs, and a failure repeats with no corpus
file. Each test counts the inputs that reach the property, and it fails
when too few reach it: a generator that stops to make valid input fails the
test and does not become a ghost test.

### The coverage

```bash
PENT_REQUIRE_ALL_TESTS=1 cargo llvm-cov --workspace --no-fail-fast --no-report
cargo llvm-cov report --summary-only
cargo llvm-cov report --html --output-dir target/llvm-cov
cargo llvm-cov report --text --output-dir target/llvm-cov-text
```

The HTML report is in `target/llvm-cov/html/index.html`.

## The fuzz targets

| Target | The code that it reads | The property |
|---|---|---|
| `advisor_reply` | `pent/src/advisor/http.rs`, included as it is (the reader is private to the binary) | `parse_reply` does not panic, and its body is never longer than the reply. A reply that the target builds (status 200 to 999, with `Content-Length` or chunks, and bytes after the body) reads back to its status and its body. The target does not read `ReplyEnd`, which has its own unit tests. |
| `domain_filter` | `pent_proxy::DomainFilter`, which matches with `DomainWidth::covers` of `pent-rules` | A wildcard matches only a name below its suffix, and each wildcard has a base. |
| `hostname` | `pent_rules::DomainName` | The validator gives a name that follows the rules (no label starts or ends with `-`), and a second parse gives the same name. |
| `protocol_line` | `Message::decode_line` of `pentd.sock` (`pent-rules`) | A line that the decoder accepts encodes to one line that decodes to the same message (PR-7). |
| `rule_file` | `RuleSet::from_toml` (`pent-rules`) | A file that the parser accepts gives the same rules after `to_toml` and after `update_toml` with no change. With a rule removed or added, the file holds the same rules with the same count of each rule, in any order (RF-11). |

Two surfaces have no fuzz target:

- `agent.sock` (`AgentRequest`, also the verb `new_denials`). Its decoder
  is the one of `pentd.sock` (`decode_line`), and AG-1 has a unit test for
  each refused form.
- The requests of the FUSE server. The `fuser` crate decodes the kernel
  messages, and pent sees typed calls. The tests of `linux_fuse.rs` and of
  `containment_*` run them on real mounts.

The parsers of `pent-proxy` (DNS, SOCKS5, HTTP CONNECT, the inspection) are
private, so they have property tests next to the code, not fuzz targets.

## The record of the fuzz runs

### The long run of 2026-12-09 (the latest)

Each target ran for 600 s, one after the other, with `devkit fuzz` and the
stored corpus. The host is NixOS with Linux 7.3.6 and twelve cores. Builds
and tests ran at the same time for a part of the run, so the number of
inputs is the honest measure, not the time.

| Target | Inputs | Coverage (edges) | Features | Corpus |
|--------|-------:|-----------------:|---------:|-------:|
| `advisor_reply` | 32,351,965 | 188 | 573 | 126 |
| `domain_filter` | 11,084,509 | 364 | 1,630 | 546 |
| `hostname` | 124,838,533 | 144 | 378 | 121 |
| `protocol_line` | 159,966,966 | 804 | 2,403 | 1,243 |
| `rule_file` | 40,990,210 | 2,129 | 10,243 | 2,355 |
| **Total** | **369,232,183** | | | |

No target found a crash, a leak, a time-out or a broken property. The run
covers the current forms: `protocol_line` with `PROTOCOL_VERSION` 2 and
each message of `pentd.sock` (the cause `base`, the operation `list`,
`AgentDeny`, `Skip`, `Advice` with one note, the `home` and `workspace` of
`Hold::Run`, the `context` of `Ask`, the `workspace` of `Forget`);
`hostname` and `domain_filter` with `DomainName` and `DomainWidth`;
`rule_file` with the field `workspace` and the scope `remember_here`.

### The earlier runs

These runs read older forms of the code. The long run replaces them.

| Date | Target | Time | Inputs | Result |
|---|---|---:|---:|---|
| 2026-10-25 | `hostname` | 150 s | 13,213,320 | No finding. |
| 2026-10-25 | `domain_filter` | 150 s | 3,007,962 | No finding. |
| 2026-11-22 | `rule_file` | 151 s | 2,014,385 | An earlier run found that an update can change the order of equal rules. The order has no effect on a decision, so the property compares the rules in any order. |
| 2026-11-23 | `protocol_line` | 151 s | 10,132,170 | No finding. |
| 2026-11-29 | `advisor_reply` | 151 s | 1,413,932 | No finding. |
| 2026-11-29 | `target_text` | 151 s | 6,108,438 | FUZZ-4; a second run after the fix found nothing. The target is removed with its parser. |

## The property tests

The run of 2026-10-25 used `PENT_PROPERTY_ROUNDS=1000000` and took 196 s.
The default (20,000 to 200,000, in the source of each module) keeps a
normal `cargo test` short.

| File | Module | The property |
|------|--------|--------------|
| `pent-proxy/src/dns.rs` | `wire_properties` | `read_name` keeps its rules for each message and each start position; `read_question` never ends after the message; an error response has the QR bit and the right question count; `process_upstream_response` clamps each TTL; the server forwards the name that it checks. |
| `pent-proxy/src/proxy.rs` | `handshake_properties` | A SOCKS5 request gives back the bytes of the client; an HTTP CONNECT target that the parser calls a domain is never an IP address; the parser takes only `CONNECT` and never changes the port. |
| `pent-proxy/src/inspect.rs` | `inspect_properties` | The inspector finds the server name of a valid ClientHello, never reports a name that is not in the record, and always stops on a full record; the `Host` reader never reports an IP address. |
| `pent-proxy/src/filter.rs` | `filter_properties` | A normalized name follows the rules, and the normalization is idempotent; a wildcard matches only a name below its suffix. |
| `pent-proxy/src/netaddr.rs` | `netaddr_properties` | The IPv4 ranges agree with a second table; each boundary of each range holds; the IPv4-mapped and NAT64 forms keep the class of their IPv4 address. |
| `pent-rules/src/event.rs` | `event_properties` | One event is one line, and the line reads back as the same event; a changed line gives an error or the same event. |

Each generator builds a message that looks real and then breaks it in one
place. Thus the parser sees a valid input often, and a broken input in each
position.

**No input made a parser panic**, read outside a buffer, loop for ever, or
overflow an integer.

## The coverage (2026-10-25)

The run used the whole suite with `PENT_REQUIRE_ALL_TESTS=1`. The crate
`pent-rules` had the name `pent-profile` then, and the run had the old
flow. The numbers hold the test code too, because the test modules are in
the source files.

| Crate | Regions | Functions | Lines |
|-------|---------|-----------|-------|
| `pent` | 87.04% (2397/2754) | 91.24% (177/194) | 88.44% (1515/1713) |
| `pent-profile` | 97.50% (5349/5486) | 98.98% (387/391) | 98.38% (3393/3449) |
| `pent-proxy` | 94.25% (13387/14204) | 97.25% (813/836) | 95.02% (7064/7434) |
| `pent-sandbox` | 79.23% (12690/16016) | 73.22% (708/967) | 78.18% (7174/9176) |
| `pent-settings` | 92.04% (2290/2488) | 89.78% (167/186) | 91.50% (1152/1259) |
| **Total** | **88.19%** | **87.49%** | **88.13%** |

The production lines with no test (above the first `#[cfg(test)]`) after
the new tests of the run: `event.rs` 0, `filter.rs` 0, `netaddr.rs` 0,
`inspect.rs` 1, `server.rs` 10, `proxy.rs` 26, `dns.rs` 44.

The run closed each error path, function and security branch with no test
in `dns.rs` (NOTIMP, NXDOMAIN, SERVFAIL, a datagram that does not match, a
message with the QR bit, the TCP limits), `proxy.rs` (the 502 reply),
`server.rs` (each setting, `add_domain`), `inspect.rs` (port 80) and
`event.rs`. Later seams closed two more: `DnsServerConfig::read_resolvers`
takes the path of the resolver file, and `InspectPorts` lets
`the_proxy_does_not_relay_a_fronted_host` drive the inspection branch of
`serve` (see [mutation.md](mutation.md)).

### The open gaps

| Where | The path | Why it is open |
|---|---|---|
| `dns.rs`, `run_on`, `serve_tcp`, `query_upstream` | A receive, send, write, bind or connect error; a task that panicked; a response too long for TCP. | A test cannot make the I/O fail on a loopback socket. |
| `proxy.rs`, `serve` | A read error of the first client data; a write error of the first bytes to the destination. | Same reason. |
| `proxy.rs`, `check_target` | A domain on the allowlist that does not resolve. | The result depends on the resolver of the host; a test would be a ghost on a host with a wildcard resolver. |
| `server.rs`, `ProxyHandle::attach_listeners`, `ProxyServer::start` | `ProxyError::Shutdown` after a stop; an error of `local_addr` on a new socket. | No caller can reach them: defensive code. |
| `pent-sandbox` (`linux_landlock.rs`, `linux_proxynet.rs`, `linux.rs`) | The errors of `landlock(2)`, `mount(2)` and `unshare(2)`. | They need a kernel that refuses the call. |
| `pent/src/commands/check.rs`, `config.rs` | The branches for a host with no Landlock and no user namespace. | Not parsers and not security decisions. |
