# Differential tests: the rules and the kernel

Status: review of commit `69cdc99` (2026-10-25), and step 9.1 (2026-12-06).
DIFF-1 to DIFF-8 have a fix; each section names its commit.

Pent describes one policy two times:

1. **The rules**, TOML files with paths and domains (the profile until
   step 3.1).
2. **The kernel**, which enforces Landlock rules, mounts, a network
   namespace and a proxy.

Until step 9.1 a third description existed: the summary and the review of
`pent watch`, which told the user what a run needs and what pent blocked.
Step 9.1 removed them, with their tests (`differential_watch_round_trip.rs`
and `differential_guard.rs`).

The descriptions can disagree. A disagreement is dangerous. If the kernel
allows more than the rules say, the user believes in a limit that does not
exist. If pent reports a refusal that the kernel does not make, the user
trusts a protection that is not there.

This document holds the result of the differential tests. A test compares
two descriptions with a real run of the `pent` binary. It does not read the
code.

## The tests

| File | Table | Compares |
|---|---|---|
| `crates/pent/tests/differential_profile_kernel.rs` | `FS_CASES` (39 rows) | the rules against the kernel (the profile until step 3.1) |
| `crates/pent/tests/differential_network.rs` | `NET_CASES` (7 rows) | the DNS answer, the proxy and the profile |

The tables are in `crates/pent/tests/common/differential.rs`. A row is one
line of data. To add a case, add one line.

Each verdict in the tables comes from a measurement on Linux.

Each test makes its own `HOME` and its own XDG directories below
`CARGO_TARGET_TMPDIR`. Each probe prints `PENT_CHILD_RAN` first, so a child
that never starts cannot pass a test. Each test that asserts a denial has a
positive control: a row of the same table that asserts the access, or an
assertion that pent records a denial of the same kind.

A test skips with a message when the sandbox, a tool or the internet is
absent. `PENT_REQUIRE_ALL_TESTS=1` makes each skip a failure.

```
cargo test -p pent --test differential_profile_kernel   -- --include-ignored
cargo test -p pent --test differential_network          -- --include-ignored
```

Use `--test-threads=4` on a busy machine. Each table needs about one to
three seconds alone.

## The disagreements

A row with a disagreement stays in the table with the mark
`open`. The normal test skips the row, and one test
with `#[ignore = "OPEN DIFF-<n>: ..."]` runs it. The assertion stays as the
proof of the finding.

| ID | Severity | Which description is wrong | Finding |
|---|---|---|---|
| DIFF-1 | Medium | The summary | **Fixed.** A read that the overlay hid was not a recorded denial. Since step 5.3 a refused read is an event of the FUSE server. |
| DIFF-2 | Medium | The kernel | **Fixed.** A profile entry that named a symbolic link gave access to nothing. |
| DIFF-3 | Low | The kernel | **Fixed.** A write to a read-only rule worked inside the run. |
| DIFF-4 | Medium | The kernel | **Fixed.** A `read` rule also gave execute. |
| DIFF-5 | High | The kernel | **Gone.** The guard missed a private key behind a symbolic link, and the summary said "blocked". Step 9.1 removed the watch guard and the recorder of the files. |
| DIFF-6 | High | The kernel | **Gone.** The guard missed a private key that the program makes during the run, and the summary said "blocked". Step 9.1 removed the watch guard and the recorder of the files. |
| DIFF-7 | High | The summary | **Gone.** The draft granted a path that the same summary showed as a blocked credential. Step 9.1 removed the draft. |
| DIFF-8 | Medium | The summary | **Fixed.** The proxy refused a destination that is not public, and recorded nothing. |

### DIFF-1 — a read that the overlay hides is not a recorded denial

**Severity:** Medium. **Wrong description:** the summary. **Fixed** in
`deb8ad3`.

**Test:** `differential_profile_kernel.rs`,
`diff_1_a_refused_path_is_a_recorded_denial` (since step 9.1; it replaces
`diff_1_a_hidden_path_is_not_a_recorded_denial`, which read the trace log
of `pent run --trace`), and
`diff_1_a_test_of_a_path_gives_the_truth_and_no_denial`. Both tests start
a pentd in the foreground and read `pent denials`.

**The finding.** The program got `ENOENT` for a path that the overlay
hid. The recorder saw nothing, and pent recorded no denial. The user who
debugs a program sees "No such file or directory" and gets no hint and no
fix. A second form came from a test of a path (`statx`, `access`) with no
`open`, as the `cat` of uutils does.

**The fix** (`deb8ad3`, and the second form on 2026-10-28). The recorder
predicted the paths that the overlay hid, and it also trapped the calls
that test a path.

**Since step 5.3** (2026-11-25). FUSE covers the home directory. Step 9.1
removed the overlay and the recorder of the files. A refused read of a file in the home
directory is an event of the FUSE server, and `pent denials` shows it. A
test of a path gives the truth ("see" is free, section 5.2 of
`docs/design/pent.md`), so it is no denial: the program gets `PRESENT`,
and pent records no denial for it. A read of the path is still a refusal
of the FUSE server (AR-3 in `fuse.md`).

### DIFF-2 — a profile entry that names a symbolic link gives access to nothing

**Severity:** Medium. **Wrong description:** the kernel. **Fixed** in
`3a754ae`.

**Test:** `differential_profile_kernel.rs`,
`diff_2_a_rule_that_names_a_symbolic_link` (named
`diff_2_a_profile_entry_that_names_a_symbolic_link` until step 3.1). Rows
`symlink-the-named-link` and `symlink-the-target-by-its-own-name`. The
test runs now. Since step 3.1 the entry is an exact rule on the path of the
link, and the two rows still pass.

The profile held `read = ["~/link.txt"]`, and `~/link.txt` was a symbolic
link to `~/real.txt`. The program read neither file. The link stayed
visible in the directory listing, and the target was an opaque entry of
the overlay. The user wrote a rule that did nothing, and no message said
so.

**The fix.** `prepare_spawn` resolved each path of the accessible set one
time, before the overlay started, and added the real path to the set. The
overlay then showed the target, and the Landlock rule of the entry, which
the child binds by opening the path, reached the inode of the target. The
messages keep the path as the user wrote it.

**Since step 9.1** there is no overlay and no accessible set. The
Landlock rule of the entry, which the child binds by opening the path,
reaches the inode of the target, and the two rows still pass.

The row `symlink-the-target-by-its-own-name` changes from `deny` to
`allow` with this fix. Landlock binds a rule to an inode, so a rule that
gives the file through the link gives the file under each name that
reaches it. No kernel interface can separate the two names. The access is
the same content, and the user named that content, so the row now states
`allow`.

### DIFF-3 — a write to a read-only rule succeeded inside the run (fixed)

**Severity:** Low. **Wrong description:** the kernel. **Fixed** by
`fix(sandbox): keep a read-only overlay directory read-only (DIFF-3)`:
Landlock joins the rights of each rule on one path, so the wide rule of
the overlay gave the write back. A directory that the profile names
`read` or `traversal`, and that holds nothing the profile may write, now
keeps the read rights only.

**Test:** `differential_profile_kernel.rs`,
`diff_3_a_write_to_a_read_only_rule_succeeds_in_the_run` (the name keeps
the form of the finding; the test asserts that the write fails), and the
table row `read-rule-write`.

The profile held `read = ["~/ro"]`. The program wrote to `~/ro/f.txt`.
The write returned 0, and every later read in the same run gave the new
content. The file of the host did not change: the overlay discarded the
write at the end of the run.

**Since step 9.1** there is no overlay, and the logic of the read-only
overlay directories went with it. A `read` rule gives no write right, so
the write fails, and the file of the host and every later read of the
run keep the old content. The test asserts that the write fails or that
the content does not change, and that the read works.

The severity is low, because nothing leaves the sandbox. The risk is the
word "read": a program can change what the other processes of the sandbox
read, and the user does not expect it.

The proposal of the review was: give the overlay mount of a `read` entry
a lower layer only, or add the Landlock right `WRITE_FILE` to the
`read_write` entries alone, so a write to a `read` entry gives `EACCES`.

### DIFF-4 — a `read` rule also gives execute

**Severity:** Medium. **Wrong description:** the kernel. **Fixed** in
`20af17e`.

**Test:** `differential_profile_kernel.rs`,
`diff_4_a_read_rule_also_gives_execute`. Rows `read-rule-does-not-run`,
`execute-rule-run` and `read-write-rule-run`. The test runs now. Since step
3.1 the test runs its own six cases on `~/tools` with the rule kinds
`read`, `exec` and `write` (a `read_write` entry is a `write` rule), and
the rows of the table hold the same verdicts.

The profile has three lists: `read`, `read_write` and `execute`. The
profile holds `read = ["~/bin"]`, and the program runs `~/bin/tool`. The
program runs. A profile that gives read access to a directory of downloaded
files therefore also lets the program run each one of them.

The other direction holds: the row `execute-rule-write` shows that an
`execute` rule gives no write, and the row `execute-rule-read` shows that
it gives read, as the design says.

**The fix.** The rule of a `read` entry already held `READ_FILE` and
`READ_DIR` only. The right came from the overlay: `add_ruleset_rules`
gave the parent directory of each overlay mount `access::ALL`, and that
directory is the home directory. The rule now gives
`access::ALL_NO_EXECUTE`, so the right to run a file comes from the rule
of its own entry: an `execute` entry, a `read_write` entry on a
directory, a directory of the `PATH`, a system path or the workspace.

Until step 9.1 one shape lost the right: a `read_write` entry that names
one file. The overlay gave such a file a new inode at the first write.
Step 9.1 removed the overlay. The row `read-write-rule-run` holds the
behaviour of a `read_write` entry on a directory.

### DIFF-5 — the guard misses a private key behind a symbolic link

**Severity:** High. **Wrong description:** the kernel. **Fixed** in
`c71b515`. **Gone:** step 9.1 removed the watch guard and the recorder of
the files.

`~/.ssh/linked` was a symbolic link to `~/keystore`. The program read
`~/.ssh/linked/id_rsa`. The summary showed the read as blocked, but the
guard masked only the direct children of `~/.ssh`, and the real path of
the key was below `~/keystore`. The fix let the supervisor of the
recorder refuse such a read (`Judge::denies`). The test was
`differential_guard.rs`, `diff_5_a_key_behind_a_symbolic_link`.

### DIFF-6 — the guard misses a private key that the program makes

**Severity:** High. **Wrong description:** the kernel. **Fixed** in
`c71b515`. **Gone:** step 9.1 removed the watch guard and the recorder of
the files.

The program wrote `~/.ssh/id_new` and read it back. The guard masked only
the children of `~/.ssh` that existed when the child started, so a new
name was not masked. The fix let the supervisor refuse the read. The test
was `differential_guard.rs`, `diff_6_a_key_made_during_the_run`.

### DIFF-7 — the draft grants a path that the summary calls a credential

**Severity:** High. **Wrong description:** the summary. **Gone:** step 9.1
removed the summary and the draft.

The summary showed a new key in `~/.ssh` in a normal section and in the
blocked section. The draft could then grant read and write access to a
private key. In the new design an access to a credential is sensitive, and
its menu has only the exact target (CL-2 and CL-5 in `rules.md`).

### DIFF-8 — the proxy refuses a destination and records nothing

**Severity:** Medium. **Wrong description:** the summary. **Fixed** in
`8d1b11f`.

**Test:** `pent-proxy`,
`proxy::tests::test_enforce_reports_a_refused_private_destination`: in
enforce mode a refused private destination is a `Denied` event. Until
step 9.1 the test was `differential_network.rs`,
`diff_8_a_refused_destination_is_not_recorded`, which read the trace log
of `pent run --trace`.

The proxy refused a destination that is not public, also for a domain of
the allowlist. It answered HTTP 400 and recorded nothing. An address
written as a number got the same treatment.

The README says that the proxy "rejects destinations that are not public"
and that the user can set `private_destinations = "allow"`. A user who does
not know that setting saw a 400 with no reason.

**The cause.** The refusal was not the silent step. Pent sets
`HTTP_PROXY=http://127.0.0.1:3128`, and a client sends an `http://` URL
to such a proxy as a plain request in the absolute form
(`GET http://host/path HTTP/1.1`), not as `CONNECT`. The proxy read only
`CONNECT`, so it answered 400 at the handshake and never looked at the
destination. Each row of `NET_CASES` that uses an `http://` URL therefore
refused the connection for the wrong reason.

**The fix.** `proxy.rs` reads the absolute form too
(`parse_http_forward_target`) and forwards the request. The destination
then reaches the same checks as a tunnel: the allowlist, the private
address and the `Host` header. Each refusal reports a violation and ends
with `record.finish(Outcome::Denied)`, as it already did for `CONNECT`,
so the refusal is an event of the run. The two messages of a destination that is not public now
carry the fix hint of the setting.

The new head of a forwarded request asks the server to close the
connection after its answer (`forward_head`), because the proxy checks
the destination one time: a connection must carry one request only. A
plain `http://` URL to a domain of the allowlist now works; before the
fix it answered 400.

## Where the descriptions agree

These results are solid. Each one comes from a real run of the `pent`
binary, three times, alone, on Linux.

**The rules against the kernel (39 of 39 rows).** Until step 3.1 the
table ran with a profile. The table still holds profile text, and the test
writes each entry as a rule of the same kind (`read`, `write`, `exec`).

- A rule on one file gives the file and no sibling.
- A rule on one directory gives each child, at any depth, and no other
  directory.
- An entry that names a symbolic link gives the file. The same file under
  its own name opens too, because Landlock binds a rule to an inode.
- A path with a space, a quotation mark, a newline or a name that is not
  ASCII works, and the sibling of each one stays closed. The TOML escape
  of a newline survives the whole flow.
- A rule path is always absolute. The test writes a relative entry as a
  path below the workspace, and the same name in the home directory stays
  closed.
- A subtree rule on the whole home directory does not apply, because it
  covers the files of pent and the credentials (RN-5 in
  [run.md](run.md)). The two rows of `~` expect a refusal and the warning,
  and the run fails when the warning comes on another row.
- A directory that does not exist when the run starts works: the program
  makes it and writes in it, and the files stay on the host.
- A `read_write` rule gives read and write. A `read_write` rule on a
  directory also gives execute; a `read` rule gives no execute. An
  `execute` rule gives read and execute, and no write.
- `filesystem.unix_sockets` gives the named socket. Another socket of the
  same directory stays closed, also with a read rule on the directory.
- A rule that covers another rule keeps the wider access.
- An empty profile and a profile with only a network rule close the home
  directory and keep the workspace read-write.

Until step 9.1 two more tables passed: the summary against the kernel
(9 rows) and `classify` against the kernel (25 rows). Step 9.1 removed
them with `pent watch`. The guard list stays, and CL-9 in `rules.md`
holds its locations.

**The three layers of the network (7 of 7 rows).**

- A domain of the profile resolves and connects.
- A domain that the profile does not name resolves to nothing and gets
  HTTP 403 from the proxy.
- `*.github.com` covers `api.github.com` and not `github.com`. The DNS
  layer and the proxy give the same answer for both.
- An address written as a number does not connect.
- A domain of the profile that resolves to a loopback address or to a
  private address does not connect. The DNS layer gives the address, and
  the proxy refuses the connection. The program has no route out of its
  network namespace, so the address is of no use to it. DIFF-8 is about
  the silence of the refusal, not about the refusal.

## Flakes

None. Each table ran three times alone with `--test-threads=1` (2026-10-25,
before step 9.1 removed the tables of the summary and of `classify`). The
times are stable:

| Test | Times |
|---|---|
| `the_rules_and_the_kernel_agree` (39 rows; `the_profile_and_the_kernel_agree` then) | 3.1 s, 3.2 s, 3.1 s |
| `the_three_layers_of_the_network_agree` (7 rows) | 1.0 s, 1.0 s, 1.0 s |

Each of the eight tests of a disagreement failed in all three runs of
the review, with the same message. No finding of this document comes from
one run. After the fixes, the test of each closed finding passes.
