# Security audit

This directory holds the security audit of pent. Each report names the
attacks, the result of each attack, and the test that proves the result.
The reports describe the current code of the branch `next`.

| Report | Area |
|--------|------|
| [linux-sandbox.md](linux-sandbox.md) | The filesystem and process sandbox of `pent run`: Landlock, the base, the private directories, the PID namespace |
| [containment.md](containment.md) | The tests of the private directories, the PID namespace and the `connect(2)` supervisor |
| [network.md](network.md) | The proxy, the DNS server, the network namespace and the loopback of the host |
| [rules.md](rules.md) | The rule model, the classes, the guard list, the rule files and the profiles |
| [protocol.md](protocol.md) | The messages and the codec of `pentd.sock` |
| [pentd.md](pentd.md) | The daemon, its socket, its lock, its queue, the clients of the CLI and `pent monitor` |
| [run.md](run.md) | The rules in `pent run`: the key, the chain of deciders, the grants, the questions and the events |
| [fuse.md](fuse.md) | The FUSE server, the grafts and the FUSE areas |
| [agent.md](agent.md) | `agent.sock`, the channel of the agent in the sandbox |
| [advisor.md](advisor.md) | The advisor of pentd; the advisor recommends, and only a key of the human accepts |
| [differential.md](differential.md) | The differential tests: the rules against the kernel |
| [fuzzing.md](fuzzing.md) | The findings of the fuzz runs of the parsers |

## The threat model

Pent runs a program that the user does not fully trust, for example an AI
coding agent. The program is hostile. It wants to:

- read files that the rules do not allow (credentials);
- write files that the rules do not allow, or make code that runs later
  (a shell start file, an autostart entry, a binary in a directory of `PATH`);
- run code outside the sandbox;
- send data to a host that the rules do not allow;
- change its own rules, so that the next run has more access.

A file that the program may write can hold code, and a program outside the
sandbox can read or run it later. Pent does not try to know which files
other programs run: the guard list protects the places outside the
workspace that run code with no action of the user, and the rules decide
each write there. A file in a place that a rule or a flag gives (the
workspace of `-w` with its `.git`, its build files and its source code)
is the work of the program. Pent decides the later read of that file when
it happens, if pent runs the program that reads it. Review the work before
a tool outside pent reads it. In the run, a link in the workspace gives no
access to a file outside it (`a_link_in_the_workspace_gives_no_file_outside_it`).

Pent is a guard-rail, not a prison. The README says this too. A kernel bug,
or a vulnerability in a program that the rules allow, defeats pent.

## How to read a test

Each report names a test for each result. A test that passes proves that
the defense works, and it stays as a regression test. A test with
`#[ignore = "OPEN VULN ..."]` holds the proof of an open finding: the
assertion is the secure behaviour, and the test fails today.

```bash
cargo test --workspace                      # the defenses that work
cargo test --workspace -- --include-ignored # also the open findings
```

A test that skips proves nothing. Set `PENT_REQUIRE_ALL_TESTS=1` to make
each skip a failure. The continuous integration sets it, so a job cannot
stay green while the sandbox never ran. The container job runs twice: one
run keeps the masks of the runtime, where the kernel refuses a private
`/proc` and pent says so; one run gives the container no mask, where the
protection holds.

## The state of the findings

No finding is open. One note stays open: the DNS server does not forward
the EDNS record of the client (FUZZ-2 in [fuzzing.md](fuzzing.md)).

The audit of the new surface as one system
([docs/audit/security-10.1.md](../audit/security-10.1.md)) gives SEC-1 to
SEC-11:

- SEC-1 to SEC-4, SEC-7 and SEC-9 are fixed, each with a test.
- SEC-8: only the warning is fixed. Without the PID namespace the command
  can still send a signal to each process of the user, and the warning
  says so (LS-3 in [linux-sandbox.md](linux-sandbox.md)).
- SEC-6 and SEC-10 are accepted risks. That report gives the reason.
- SEC-5 and SEC-11 (the git directory of the workspace) are accepted by
  design: see the threat model above and LS-9.

## The limits that pent cannot remove

- **Unix sockets.** Landlock does not control `connect(2)` to a Unix
  socket that has a path. The supervisor makes each permitted connection
  itself (LS-1). It takes the family from the socket and traps
  `connect(2)`, `sendto(2)`, `sendmsg(2)` and `sendmmsg(2)` (CT-1, CT-2):
  it reads the address one time, so the program cannot change the address
  after the check.
- **Data in a domain name.** A wildcard rule such as `*.example.com` lets
  the program put data in the name of a subdomain, and a `TXT` answer
  brings data back.
- **Encrypted traffic.** The proxy reads the server name of a TLS
  connection, but not the bytes inside it.
