# Ghost tests

A ghost test is a test that cannot fail. It is worse than no test, because
it gives false confidence.

This file holds the rules against ghost tests, and the audit of each test
of the workspace on 2026-10-25 (commit `49955a1`, NixOS, Linux 7.1.2,
Landlock ABI 9). The state of each row is the state on 2026-12-09.

## The rules to keep

1. **Every test asserts something that can fail.** A test with no `assert`
   is not a test. A tautology such as `assert!(r.is_ok() || r.is_err())` is
   not an assertion.
2. **A skip prints a reason.** The message names the test and the
   condition: `SKIP <test>: <reason>`. A silent `return Ok(())` is a ghost.
3. **A skip becomes a failure when `PENT_REQUIRE_ALL_TESTS` is set.** CI
   sets the variable. A developer does not. Then a guard that goes false by
   accident breaks the build and does not hide the test.
4. **A guard probes the host; it does not read the output of the test.** A
   text match on the output of the program under test turns a real failure
   into a skip.
5. **A test that proves a security property asserts the secure behaviour.**
   An exit status is not enough: a missing program gives the same status as
   a denial. Assert the content, and add a positive control in the same
   run, so a child that never starts cannot pass.
6. **Every `#[ignore]` has a reason string, and the reason is true.** Run
   the test before you write the reason.
7. **An `#[ignore = "OPEN ..."]` test must fail today, on its own
   assertion.** When it passes, the finding is fixed: remove the ignore and
   correct the report in `docs/security/`.
8. **An ignore for an environment limit names the environment that can run
   the test.** When a CI runner can run it, remove the ignore. When no
   machine can run it, say so, and get the machine or delete the test.
9. **An assertion in a spawned task does not count.** Join the task and
   assert that the join result is `Ok`.
10. **CI runs every test binary.** A test that no job runs is a ghost, even
    when its body is perfect.

## The state of the audit

The audit found 49 rows (one test, or a group of tests with the same
defect). 42 rows are fixed. 7 rows are open, all in `pent-sandbox` and in
`crates/pent/tests/security_linux_sandbox/`.

### The open rows

| File | Test or guard | The defect | The fix to make |
|---|---|---|---|
| `security_linux_sandbox/ipc.rs` | `test_abstract_unix_socket_blocked` | The test does not check that the victim bound the socket. When the bind fails, `wait_for` gives up after 5 s, and the test passes with no victim. | Assert that the victim bound the socket, and that the text holds `BLOCKED`. |
| `security_linux_sandbox/processes.rs` | `test_background_process_does_not_outlive_pent` | `first` and `second` use `unwrap_or_default()`. When the background process never writes the marker, both are empty, and `assert_eq!` passes. | Assert that `first` is not empty before the comparison. |
| `security_linux_sandbox/private_dirs.rs` | `test_runtime_dir_masked` (the guard `runtime.is_dir()`) | The test skips when `/run/user/<uid>` is absent, also with `PENT_REQUIRE_ALL_TESTS`. | Make the directory in the test when it is absent. |
| `security_linux_sandbox/support.rs`, `base.rs`, `private_dirs.rs` | the guard `python3()` of each Python probe; the skip of `test_machine_id_is_random_for_each_run` (no `/etc/machine-id`) and of `test_dev_shm_is_private` (no `/dev/shm`) | Each skip prints `skip: ...` with no test name (rule 2), and never fails with `PENT_REQUIRE_ALL_TESTS` (rule 3). Seen on 2026-12-09 and 2026-12-10. | Name the test in the skip, and fail the skip when the variable is set. |
| `pent-sandbox/src/linux/tests/rules.rs` | `test_build_landlock_ruleset_basic`, `..._with_path_dirs`, `..._with_mounts`, `..._skips_nonexistent_paths` (the guard `check_available()`) | The only assertion is inside `if check_available().is_ok()`. On a kernel without Landlock the tests assert nothing and print nothing. | Assert the content of the ruleset, which needs no kernel. Print a reason when the test skips. |
| `pent-sandbox/src/env.rs` | `test_safe_env_vars_includes_path`, `test_safe_env_vars_includes_home` | Each asserts that a constant list holds a constant string. | Keep one test for the whole list, with `assert_eq!` on the sorted content. |
| `pent-sandbox/src/env.rs` | `test_safe_env_prefixes_includes_lc`, `test_safe_env_prefixes_includes_xdg` | Same defect. | Same fix. |

### The fixed rows

| Defect | The fix |
|---|---|
| The Docker CI job ran 3 of the 9 test binaries, and the `test` job had no user namespace (Ubuntu 24.04 restricts it). Thus the Linux security suites ran on no CI machine. | `e2e/Dockerfile` runs `cargo test --workspace --no-fail-fast` with `PENT_REQUIRE_ALL_TESTS=1` and installs `python3` and `dbus`. `.github/workflows/ci.yml` sets `kernel.apparmor_restrict_unprivileged_userns=0` in each sandbox job and `PENT_REQUIRE_ALL_TESTS: 1` for the workflow. |
| The guard of `security_linux_sandbox.rs` skipped when the output held `Landlock` or `user namespace`, so a broken sandbox skipped all 17 tests. | `sandbox_ready` runs `pent check` one time (commit `1b85367`). |
| The probes of `security_linux_sandbox.rs` asserted only that a secret is absent, so a child that never started passed. | Each probe prints `PENT_CHILD_RAN` first, and `assert_child_ran` checks it (commit `1b85367`). |
| The guard of `security_network_e2e.rs` was false in CI; the tests of NET-1 and NET-2 needed a Tailscale or system bus socket of the host; a fixed abstract name made a test skip. | The guard is `common::e2e::sandbox_ready`; each test binds its own victim socket, with the process ID in an abstract name; a failed bind fails the test. |
| `test_min_landlock_abi` asserted that the constant `MIN_LANDLOCK_ABI` equals the literal 3: it copied the code into the test. | The test and the constant, which only it used, are deleted (2026-12-10). |
| Tests with no assertion, or with an assertion that cannot fail, in `pent-proxy` (`server.rs`, `proxy.rs`, `dns.rs`) and in `pent-sandbox` (`test_check_availability`, `test_check_available_returns_result`). | Each test asserts a result now, or it is deleted. |
| Two relay tests of `proxy.rs` asserted inside a spawned task. | The tests join the task. |
| Seven DNS tests resolved real names through the resolver of the host. | They use the fake upstream of the crate. |
| The skips of `pent-proxy` (`skip_if_no_bind!`, `tcp_listener_or_skip`, `udp_bind_or_skip`, `get_free_port`) and the start of the harness of `tests/security_network.rs` returned with no message. | The skips call `test_support::skip`; a failed start of the harness fails the test. |
| Four tests of `e2e_linux.rs` had `#[ignore = "needs the internet"]`, but they passed. | No test of `e2e_linux.rs` has an ignore; the guard `internet` probes and prints a reason. |
| Six tests of `codex` and `gemini` ran on no machine. | They are deleted. The three `claude` tests of `integration_test.rs` stay, with `skip_optional`. |

## The marks `#[ignore]` today

| File | Test | Reason |
|---|---|---|
| `crates/pent-sandbox/src/linux/tests/stub.rs` | `helper_stub_for_the_parent_death_test` | a helper process of another test |
| `crates/pent/src/advisor/quality/tests.rs` | `measure_the_annotations_of_the_environment`, `diagnose_the_model_of_the_environment` | a measurement or a diagnostic against a real server ([advisor-models.md](advisor-models.md)) |

The three `OPEN` tests of the audit pass now, with no mark:
`test_unix_socket_connect_outside_the_rules` (LS-1),
`a_rule_path_below_a_private_dir_keeps_its_siblings_hidden` (NET-3) and
`p4_persistence_rules_follow_the_xdg_config_directory` (H-14, now in
`crates/pent-rules/src/guard_list.rs`).
`crates/pent-proxy/tests/security_network/`,
`crates/pent/tests/security_network_e2e/`,
`crates/pent/tests/security_linux_sandbox/`,
`crates/pent/tests/containment_doc_claims.rs` and
`crates/pent-rules/src/guard_list.rs` document an `OPEN` or `GAP` mark that
no test uses now: each finding is fixed. In the differential suites, each
disagreement of a table gets one test with `#[ignore = "OPEN DIFF-<n>: ..."]`
([differential.md](../security/differential.md)).

## The suites that the audit found correct

The audit found these suites exact, with guards that probe and print a
reason: `crates/pent-proxy/src/filter.rs`, `netaddr.rs` and `inspect.rs`;
`crates/pent-proxy/tests/security_network/` (a fake upstream DNS server;
the `inherent_*` tests assert a limit of the design); the guard list and
the escapes of `crates/pent-rules`; the atomic write and the link traps of
`crates/pent-settings`; `crates/pent/tests/e2e_linux.rs`; and the tests of
the supervisor in `crates/pent-sandbox/src/linux_watch/tests/`.
