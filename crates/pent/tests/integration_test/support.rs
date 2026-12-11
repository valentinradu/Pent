//! The shared helpers of the CLI tests: a run of pent in a temporary
//! directory, and the checks of its exit status.

use std::path::Path;
use std::process::{Command, Output};

use crate::common::{self, Xdg, PENT, TEST_PROFILE};

pub(crate) type TestResult = Result<(), Box<dyn std::error::Error>>;

// ============================================================================
// Infrastructure
// ============================================================================

/// Invoke `pent` with the given arguments in `cwd` and return the full Output.
///
/// `XDG_CONFIG_HOME` and `XDG_STATE_HOME` point into `cwd/.test-home`, thus
/// the test does not read or change the real user config.
#[allow(clippy::panic)] // infrastructure helper: spawn failure is a hard test setup error
pub(crate) fn run_pent(cwd: &Path, args: &[&str]) -> Output {
    let home = cwd.join(".test-home");
    let runtime =
        common::runtime_dir().unwrap_or_else(|e| panic!("cannot make a runtime directory: {e}"));
    common::use_runtime(&mut Command::new(PENT), &runtime)
        .args(args)
        .current_dir(cwd)
        .env_remove("PENT_LOG") // keep test output clean
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("PENT_QUESTION_LIMIT_MS", "300")
        .output()
        .unwrap_or_else(|e| panic!("Failed to spawn pent binary: {e}"))
}

/// Assert exit-success and return stdout as a String.
#[track_caller]
pub(crate) fn expect_success(out: &Output) -> String {
    assert!(
        out.status.success(),
        "pent exited {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Assert that the command exited with a non-zero status.
#[track_caller]
pub(crate) fn expect_failure(out: &Output) {
    assert!(
        !out.status.success(),
        "Expected pent to fail but it succeeded\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Invoke `pent run --key pent-test [extra_args] -- [cmd_args]` in
/// `workspace`.
///
/// The key has no rule file, in temporary XDG directories. `HOME` stays the
/// real home directory, so that the tests can place files outside the
/// sandbox defaults.
#[allow(clippy::panic)] // infrastructure helper: setup failure is a hard test setup error
pub(crate) fn sandboxed_run(workspace: &Path, extra_args: &[String], cmd_args: &[&str]) -> Output {
    let xdg = Xdg::new().unwrap_or_else(|e| panic!("cannot make the XDG directories: {e}"));
    let mut args: Vec<String> = vec![
        "run".into(),
        "-w".into(),
        "--key".into(),
        TEST_PROFILE.into(),
    ];
    args.extend_from_slice(extra_args);
    args.push("--".into());
    for a in cmd_args {
        args.push((*a).to_string());
    }
    xdg.apply(&mut Command::new(PENT))
        .args(&args)
        .current_dir(workspace)
        .output()
        .unwrap_or_else(|e| panic!("Failed to spawn pent: {e}"))
}
