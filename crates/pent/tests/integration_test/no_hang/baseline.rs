//! The baseline: system binaries exit before the deadline.

use tempfile::TempDir;

use crate::common::{self, TEST_PROFILE};
use crate::support::TestResult;

use super::{pent_timeout, rules_home};

// ── baseline: system binaries ─────────────────────────────────────────────

/// `true` from PATH: the simplest possible exit.  Should always finish in <2s.
#[test]
fn system_true_exits_quickly() -> TestResult {
    let dir = TempDir::new()?;
    let home = rules_home(TEST_PROFILE, &[]);
    let (ok, stderr) = pent_timeout(
        dir.path(),
        home.path(),
        &["run", "-w", "--key", TEST_PROFILE, "--", "true"],
        2,
    );
    assert!(ok, "pent run -- true timed out (2s)\nstderr:\n{stderr}");
    Ok(())
}

/// Same as above but with explicit --network blocked (the default).
#[test]
fn system_true_blocked_network_exits_quickly() -> TestResult {
    let dir = TempDir::new()?;
    let home = rules_home(TEST_PROFILE, &[]);
    let (ok, stderr) = pent_timeout(
        dir.path(),
        home.path(),
        &[
            "run",
            "-w",
            "--key",
            TEST_PROFILE,
            "--network",
            "blocked",
            "--",
            "true",
        ],
        2,
    );
    assert!(
        ok,
        "pent run --network blocked -- true timed out (2s)\nstderr:\n{stderr}"
    );
    Ok(())
}

/// `curl --version`: a real binary with shared libraries. It must end
/// before 10 s.
#[test]
fn system_curl_version_exits_quickly() -> TestResult {
    if common::e2e::which("curl").is_none() {
        crate::common::e2e::skip("system_curl_version_exits_quickly", "curl is not in PATH");
        return Ok(());
    }
    let dir = TempDir::new()?;
    let home = rules_home(TEST_PROFILE, &[]);
    let (ok, stderr) = pent_timeout(
        dir.path(),
        home.path(),
        &[
            "run",
            "-w",
            "--key",
            TEST_PROFILE,
            "--",
            "curl",
            "--version",
        ],
        // A hang never ends. The first `curl` on a fresh CI machine loads
        // its shared libraries from a cold disk cache, which took more
        // than 2 s once; 10 s still catches a hang.
        10,
    );
    assert!(
        ok,
        "pent run -- curl --version timed out (10s)\nstderr:\n{stderr}"
    );
    Ok(())
}
