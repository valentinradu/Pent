//! A local binary with `--version` exits before the deadline.

use tempfile::TempDir;

use crate::common::TEST_PROFILE;

use super::{detect_binary, pent_timeout, rules_home};

// ── local binaries: --version flag ────────────────────────────────────────
//
// detect_binary uses the REAL $HOME (the test process's env) to locate the
// binary.  pent itself gets a fresh empty home so it finds no global config.
//
// Only `claude` has a test here. The tests for `codex` and `gemini` are
// gone: no machine that we use installs those two programs, so the six
// tests skipped on each machine and proved nothing. A developer with one
// of them runs the `claude` tests with the other name by hand. Install a
// program in `e2e/Dockerfile` before you add a test for it.

#[allow(clippy::unwrap_used)] // infrastructure helper: to_str() only fails on non-UTF-8 paths
fn assert_version_exits_quickly(name: &str) {
    let Some(bin) = detect_binary(name) else {
        crate::common::e2e::skip_optional(name, "not in PATH or ~/.local/bin");
        return;
    };
    let bin_s = bin.to_str().unwrap();
    let dir = TempDir::new().unwrap();
    let home = rules_home(TEST_PROFILE, &[]);
    let (ok, stderr) = pent_timeout(
        dir.path(),
        home.path(),
        &["run", "-w", "--key", TEST_PROFILE, "--", bin_s, "--version"],
        5,
    );
    assert!(
        ok,
        "pent run -- {name} --version timed out (5s)\nstderr:\n{stderr}"
    );
}

#[test]
fn claude_version_exits_quickly() {
    assert_version_exits_quickly("claude");
}
