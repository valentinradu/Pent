//! The guards that skip a test when the host cannot run it.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use super::output::{stderr, stdout};
use super::process::clean_env;
use super::{env::TestEnv, BoxError};

/// The name of the variable that makes each skip a failure.
pub const REQUIRE_ALL_TESTS: &str = "PENT_REQUIRE_ALL_TESTS";

/// Return true if the caller asks for all tests.
///
/// The value `0` and the empty value mean "no".
pub fn require_all_tests() -> bool {
    std::env::var_os(REQUIRE_ALL_TESTS).is_some_and(|v| !v.is_empty() && v != "0")
}

/// Print `SKIP <test>: <reason>` and return false.
///
/// With `PENT_REQUIRE_ALL_TESTS=1` the function fails the test instead. Use
/// it for each environment limit that the continuous integration must not
/// have: a missing sandbox, a missing tool, or a missing internet
/// connection.
///
/// # Panics
/// Fails the test when `PENT_REQUIRE_ALL_TESTS` is set.
#[track_caller]
pub fn skip(test: &str, reason: &str) -> bool {
    assert!(
        !require_all_tests(),
        "{REQUIRE_ALL_TESTS}=1 but {test} skips: {reason}. \
         The test must run here. Fix the environment, or remove the test."
    );
    eprintln!("SKIP {test}: {reason}");
    false
}

/// Print `SKIP (optional) <test>: <reason>` and return false.
///
/// Use it only for a program of another project (`claude`, `codex`,
/// `gemini`). A continuous integration runner cannot install them, so
/// `PENT_REQUIRE_ALL_TESTS` does not make this skip a failure. Never use it
/// for the sandbox, for a system tool, or for the network.
pub fn skip_optional(test: &str, reason: &str) -> bool {
    eprintln!("SKIP (optional) {test}: {reason}");
    false
}

/// Return true when pent can give the command its own PID namespace with
/// its own `/proc`. Else print the skip reason for `test` and return false.
///
/// A container runtime hides a part of `/proc` with its own mounts, and the
/// kernel then refuses a new `proc` mount (finding LS-3 in
/// `docs/security/linux-sandbox.md`). Pent runs the command there without
/// the PID namespace, and it says so. The protection is thus genuinely
/// absent in a container, and a test of it cannot hold.
///
/// `PENT_REQUIRE_ALL_TESTS` does not make this skip a failure: the
/// continuous integration runs the same tests in a container and outside
/// one, and the test must prove the protection outside one. Use this
/// function only for a test of the PID namespace or of the private `/proc`.
#[cfg(target_os = "linux")]
pub fn private_proc_ready(test: &str) -> bool {
    let isolation = pent_sandbox::proc_isolation();
    if isolation.is_private() {
        return true;
    }
    eprintln!(
        "SKIP (container) {test}: this host gives the command no private /proc, \
         so the protection is absent here: {}",
        isolation.warning_lines().join("; ")
    );
    false
}

/// Find the executable `name` in `PATH`.
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// Return true if all `tools` are in `PATH`. Else print the skip reason for
/// `test` and return false.
pub fn have_tools(test: &str, tools: &[&str]) -> bool {
    let missing: Vec<&str> = tools
        .iter()
        .copied()
        .filter(|t| which(t).is_none())
        .collect();
    if missing.is_empty() {
        return true;
    }
    skip(test, &format!("not in PATH: {}", missing.join(", ")))
}

/// The messages that a shell prints when the sandbox denies a write.
///
/// Landlock gives `EACCES` ("Permission denied"). A read-only mount or a
/// refusal of the supervisor can give `EPERM` ("Operation not permitted").
const DENIAL_MESSAGES: &[&str] = &["Permission denied", "Operation not permitted"];

/// Return true if pent can make its sandbox on this host. Else print the
/// skip reason for `test` and return false.
///
/// The check runs one time for each test binary: `pent check`, then a run
/// that writes outside the workspace. When the file exists after the run,
/// the sandbox does not enforce its rules.
pub fn sandbox_ready(test: &str) -> bool {
    static READY: OnceLock<Result<(), String>> = OnceLock::new();
    let ready = READY.get_or_init(|| {
        let probe = || -> Result<Result<(), String>, BoxError> {
            if which("sh").is_none() {
                return Ok(Err("sh is not in PATH".to_string()));
            }
            let env = TestEnv::new()?;
            let out = env.pent(&["check"])?;
            if !out.status.success() {
                return Ok(Err(format!(
                    "pent check reports that the sandbox is not available:\n{}{}",
                    stdout(&out),
                    stderr(&out)
                )));
            }
            let outside = env.root.join("outside");
            let script = format!("echo probe > '{}'", outside.display());
            let out = env.pent(&["run", "-w", "--key", "probe", "--", "sh", "-c", &script])?;
            if outside.exists() {
                return Ok(Err("the sandbox does not enforce its rules".to_string()));
            }
            let err = stderr(&out);
            if DENIAL_MESSAGES.iter().any(|m| err.contains(m)) {
                Ok(Ok(()))
            } else {
                Ok(Err(format!("the probe run did not get a denial:\n{err}")))
            }
        };
        probe().unwrap_or_else(|e| Err(format!("the probe failed: {e}")))
    });
    match ready {
        Ok(()) => true,
        Err(why) => skip(test, why),
    }
}

/// Return true if the host can reach `https://example.com` without pent.
/// Else print the skip reason for `test` and return false.
pub fn internet(test: &str) -> bool {
    static ONLINE: OnceLock<bool> = OnceLock::new();
    if !have_tools(test, &["curl"]) {
        return false;
    }
    let online = *ONLINE.get_or_init(|| {
        let mut cmd = Command::new("curl");
        clean_env(&mut cmd)
            .args([
                "-sS",
                "-o",
                "/dev/null",
                "--max-time",
                "10",
                "https://example.com",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    if !online {
        return skip(
            test,
            "curl https://example.com fails without pent (no internet)",
        );
    }
    true
}
