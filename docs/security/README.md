# Security audit

This directory holds the audit of pent. Each report gives the attacks that
the auditor tried, the result of each one, and the test that proves the
result.

| Report | Area |
|--------|------|
| [linux-sandbox.md](linux-sandbox.md) | The Linux filesystem and process sandbox of `pent run` |
| [containment.md](containment.md) | The private directories, the PID namespace, the `connect(2)` supervisor and the guard |
| [network.md](network.md) | The proxy, the DNS server and the network namespace |
| [rules.md](rules.md) | The rule model, the classes, the guard list and the rule files of the new design (branch `next`) |
| [protocol.md](protocol.md) | The messages and the codec of `pentd.sock` (branch `next`) |
| [pentd.md](pentd.md) | The daemon, its socket, its lock and its holds (branch `next`) |
| [run.md](run.md) | The rules in `pent run`: the key, the chain of deciders, the grants and the events (branch `next`) |
| [fuse.md](fuse.md) | The FUSE server, the grafts and the areas of the files (branch `next`) |
| [agent.md](agent.md) | `agent.sock`, the channel of the agent in the sandbox (branch `next`) |
| [advisor.md](advisor.md) | The advisor of pentd: the server on loopback, the input, the output, the advice; the advisor never decides (branch `next`) |
| [fuzzing.md](fuzzing.md) | The parsers that read bytes which an attacker chooses: the fuzz run and its findings |

## The state of the branch `next`

The branch `next` builds the design in `docs/design/pent.md`, one step of
`PLAN.md` at a time. Each step adds its claims to these reports, with a test
for each claim, in the same commit. Thus the reports always describe the
code of the branch:

- [rules.md](rules.md), [protocol.md](protocol.md), [pentd.md](pentd.md)
  and [run.md](run.md) describe the parts of the new design that exist: the
  rule model, the classes, the rule files, the protocol, pentd and the rules
  in `pent run`. `pent run` reads the rules of its key, sends its events to
  pentd, and asks pentd a question for each access that no rule, flag or
  answer decides: a file, a domain, a Unix socket, a port on localhost.
- [fuse.md](fuse.md) describes the FUSE server, the graft helper and the
  FUSE areas of phase 5. `pent run` covers each directory outside the base
  with FUSE, the server applies the grants, and an access that no rule
  decides asks a question (step 5.4).
- The other reports describe the sandbox, the proxy and the supervisor of
  `pent run`. Step 9.1 of `PLAN.md` removes the flow of version 0.2.x
  (`pent watch`, `pent trust`, `pent profile`, the review and `--trace`)
  from `next`. The report of that flow is gone, and the claims that still
  hold moved to [rules.md](rules.md) (CL-9, CL-10).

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

Each report names a test for each result. A test that passes proves that the
defense works; it stays as a regression test. A test with
`#[ignore = "OPEN VULN ..."]` holds the proof of an open finding: the
assertion is the secure behaviour, and the test fails today. Thus:

```bash
cargo test --workspace                      # the defenses that work
cargo test --workspace -- --include-ignored # also the open findings
```

A test that skips proves nothing either. Set `PENT_REQUIRE_ALL_TESTS=1` to
make each skip a failure. The continuous integration sets it, so a job
cannot stay green while the sandbox never ran.

## The state of the findings

The reports hold the full list. Each finding that is open has a test in the
tree that states the secure behaviour and fails, so `--include-ignored`
names every one of them. No finding is open today; one note stays open: the DNS server does not forward the EDNS record of the client (the second half of FUZZ-2, fuzzing.md).

The audit of the new surface as one system
([docs/audit/security-10.1.md](../audit/security-10.1.md)) found ten
findings, SEC-1 to SEC-10, and the review of its fixes added SEC-11.
SEC-1 to SEC-4 and SEC-7 to SEC-9 are fixed, each with a test. SEC-6 and
SEC-10 are accepted risks, with the reason in that report. SEC-5 and
SEC-11 (the git directory of the workspace) are accepted by design: see
the threat model above. Of SEC-8 only the warning is fixed: without the PID namespace
the command can still send a signal to each process of the user, and the
warning says so.

Each one has a fix, and the test that found it stays as a regression test.
The reports hold the detail.

The tests run on Linux in the pipeline, with
`PENT_REQUIRE_ALL_TESTS=1`, so a skip is a failure, and every job is green.
The container job runs twice: one run keeps the masks of the runtime, where
the kernel refuses a private `/proc` and pent says so, and one run gives the
container no mask, where the protection holds.

## The limits that pent cannot remove

- **Unix sockets.** Landlock up to ABI v6 does not control `connect(2)` on a
  Unix socket that has a path. The supervisor makes each permitted
  connection itself (see linux-sandbox.md, LS-1). The supervisor takes the
  family from the socket and traps `connect(2)`, `sendto(2)`, `sendmsg(2)`
  and `sendmmsg(2)` (CT-1, CT-2 in containment.md): it reads the address one
  time and performs the call itself, so the program cannot change the
  address after the check.
- **Data in a domain name.** A wildcard rule such as `*.example.com` lets the
  program put data in the name of a subdomain, and a `TXT` answer brings data
  back.
- **Encrypted traffic.** The proxy reads the server name of a TLS connection,
  but not the bytes inside it.
