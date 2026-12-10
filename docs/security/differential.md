# Differential tests: the rules and the kernel

This report holds the results of the differential tests. Pent describes
one policy two times:

1. **The rules**: TOML files with paths and domains.
2. **The kernel**: Landlock, FUSE, the mounts, the network namespace and
   the proxy, which enforce the rules.

The two can disagree, and a disagreement is dangerous. A kernel that allows
more than the rules gives the user a limit that does not exist. A refusal
that pent reports but the kernel does not make gives a protection that is
not there. A test compares the two descriptions with a real run of the
`pent` binary. It does not read the code.

DIFF-1 to DIFF-8 come from the review of commit `69cdc99` (2026-10-25).
Each one is fixed or gone.

## The tests

| File | Table | Compares |
|---|---|---|
| `crates/pent/tests/differential_profile_kernel.rs` | `FS_CASES` (39 rows) | the rules against the kernel |
| `crates/pent/tests/differential_network.rs` | `NET_CASES` (7 rows) | the DNS answer, the proxy and the rules |

The tables are in `crates/pent/tests/common/differential.rs`. A row is one
line of data; to add a case, add one line. Each verdict comes from a
measurement on Linux. A row still holds the text of a profile (the old
form), and the test writes each entry as a rule of the same kind (`read`,
`write`, `exec`).

Each test makes its own `HOME` and XDG directories below
`CARGO_TARGET_TMPDIR`. Each probe prints `PENT_CHILD_RAN` first, so a child
that never starts cannot pass. Each test that asserts a denial has a
positive control: a row that asserts the access, or a recorded denial of
the same kind. A test skips with a message when the sandbox, a tool or the
internet is absent; `PENT_REQUIRE_ALL_TESTS=1` makes the skip a failure.

```
cargo test -p pent --test differential_profile_kernel -- --include-ignored
cargo test -p pent --test differential_network        -- --include-ignored
```

A row of an open disagreement has the mark `open`. The normal test skips
the row, and one test with `#[ignore = "OPEN DIFF-<n>: ..."]` runs it. No
row has the mark now.

## The disagreements

| ID | Severity | Wrong description | State | Test |
|---|---|---|---|---|
| DIFF-1 | Medium | The report of pent | Fixed (`deb8ad3`) | `diff_1_a_refused_path_is_a_recorded_denial`, `diff_1_a_test_of_a_path_gives_the_truth_and_no_denial` |
| DIFF-2 | Medium | The kernel | Fixed (`3a754ae`) | `diff_2_a_rule_that_names_a_symbolic_link` |
| DIFF-3 | Low | The kernel | Fixed | `diff_3_a_write_to_a_read_only_rule_succeeds_in_the_run` |
| DIFF-4 | Medium | The kernel | Fixed (`20af17e`) | `diff_4_a_read_rule_also_gives_execute` |
| DIFF-5 | High | The kernel | Gone with the watch guard | — |
| DIFF-6 | High | The kernel | Gone with the watch guard | — |
| DIFF-7 | High | The summary of watch | Gone with the draft | — |
| DIFF-8 | Medium | The report of pent | Fixed (`8d1b11f`) | `proxy::tests::events::test_enforce_reports_a_refused_private_destination` (`pent-proxy`) |

**DIFF-1 — a refused read was not a recorded denial.** The program got
`ENOENT` for a hidden path, and pent recorded nothing, so a user who
debugs a program got no hint. A second form came from a test of a path
(`statx`, `access`) with no `open`. Now FUSE covers the home directory. A
refused read is an event of the FUSE server, and `pent denials` shows it.
A test of a path gives the truth ("see" is free, KC-1 in
[fuse.md](fuse.md)), so it is no denial. Both tests start a pentd in the
foreground and read `pent denials`.

**DIFF-2 — a rule that names a symbolic link gave nothing.** The rule
`read ~/link.txt`, with a link to `~/real.txt`, gave neither file. Now the
Landlock rule, which the child binds by opening the path, reaches the inode
of the target. Landlock binds a rule to an inode, so the target under its
own name opens too: the row `symlink-the-target-by-its-own-name` states
`allow`. Rows `symlink-the-named-link` and
`symlink-the-target-by-its-own-name`.

**DIFF-3 — a write to a read rule worked inside the run.** The write went
to an overlay, so later reads of the run saw the new content, and the host
file did not change. The overlay is gone. A `read` rule gives no write
right, so the write fails. The test asserts that the write fails or the
content does not change, and that the read works (row `read-rule-write`).
The name of the test keeps the form of the finding.

**DIFF-4 — a `read` rule also gave execute.** A rule that gave read to a
directory of downloads let the program run each file. The right came from
a rule of `access::ALL` on the home directory. That rule now gives
`access::ALL_NO_EXECUTE`, so the right to run a file comes from its own
rule: an `exec` rule, a `write` rule on a directory, a directory of
`PATH`, a system path or the workspace. The test runs six cases on
`~/tools` with the kinds `read`, `exec` and `write`. Rows
`read-rule-does-not-run`, `execute-rule-run`, `read-write-rule-run`,
`execute-rule-write` and `execute-rule-read`.

**DIFF-5, DIFF-6 and DIFF-7 — gone.** The watch guard missed a private key
behind a symbolic link (DIFF-5) and a key that the program made during the
run (DIFF-6), and the draft of watch granted a path that its summary showed
as a credential (DIFF-7). `pent watch`, its guard and its draft are
removed. An access to a credential is now sensitive, and its menu holds
only the exact target (CL-2 and CL-5 in [rules.md](rules.md)).

**DIFF-8 — the proxy refused a destination and recorded nothing.** Pent
sets `HTTP_PROXY`, so a client sends an `http://` URL as a plain request in
the absolute form, not as `CONNECT`. The proxy read only `CONNECT` and
answered 400 with no reason. Now `proxy/http.rs` reads the absolute form
(`parse_http_forward_target`) and applies the checks of a tunnel: the
allowlist, the private address and the `Host` header. Each refusal is a
`Denied` event, and the message of a destination that is not public names
the setting `private_destinations`. A forwarded request asks the server to
close the connection after its answer (`forward_head`), so one connection
carries one checked request.

## Where the descriptions agree

Each result comes from a real run of the `pent` binary, three times, alone,
on Linux.

**The rules against the kernel (39 of 39 rows).**

- A rule on one file gives the file and no sibling.
- A rule on one directory gives each child, at any depth, and no other
  directory.
- A rule that names a symbolic link gives the file, also under its own
  name.
- A path with a space, a quotation mark, a newline or a name that is not
  ASCII works, and its sibling stays closed. The TOML escape of a newline
  survives the whole flow.
- A rule path is always absolute. The test writes a relative entry as a
  path below the workspace, and the same name in the home directory stays
  closed.
- A subtree rule on the whole home directory does not apply, because it
  covers the files of pent and the credentials (RN-5 in [run.md](run.md)).
  The two rows of `~` expect a refusal and the warning, and the run fails
  when the warning comes on another row.
- A directory that does not exist at the start works: the program makes
  it and writes in it, and the files stay on the host.
- A `write` rule gives read and write, and on a directory also execute. A
  `read` rule gives no execute. An `exec` rule gives read and execute, and
  no write.
- A socket rule gives the named socket. Another socket of the same
  directory stays closed, also with a read rule on the directory.
- A rule that covers another rule keeps the wider access.
- No rule, or only a network rule, closes the home directory and keeps the
  workspace read-write.

**The three layers of the network (7 of 7 rows).**

- A domain of the rules resolves and connects.
- Another domain resolves to nothing and gets HTTP 403 from the proxy.
- `*.github.com` covers `api.github.com` and not `github.com`, in the DNS
  layer and in the proxy.
- An address written as a number does not connect.
- A domain of the rules that resolves to a loopback or a private address
  does not connect: the DNS layer gives the address, and the proxy refuses
  the connection.

## Flakes

None. Each table ran three times alone with `--test-threads=1`
(2026-10-25), and the times were stable:

| Test | Times |
|---|---|
| `the_rules_and_the_kernel_agree` (39 rows) | 3.1 s, 3.2 s, 3.1 s |
| `the_three_layers_of_the_network_agree` (7 rows) | 1.0 s, 1.0 s, 1.0 s |

Each test of a disagreement failed in all three runs of the review, with
the same message. After the fixes, the test of each fixed finding passes.
