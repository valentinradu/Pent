//! The `--execute` flag of `pent run`.

use tempfile::TempDir;

use crate::common;
use crate::support::{sandboxed_run, TestResult};

// ============================================================================
// K. Run — --execute flag
// ============================================================================

#[test]
#[cfg(target_os = "linux")]
fn test_execute_flag_allows_binary() -> TestResult {
    // Without Landlock, `pent run` fails, and the test fails with it.
    //
    // execute_access is ReadDir | Execute (no ReadFile), so the binary must
    // also be listed under --read for execve to succeed. The test finds
    // `true` in PATH: some systems (NixOS) do not have /usr/bin/true.
    let Some(bin) = common::e2e::which("true") else {
        common::e2e::skip("test_execute_flag_allows_binary", "true is not in PATH");
        return Ok(());
    };
    // Run the path in PATH: on NixOS it is a link to a multi-call binary,
    // which needs its name. Allow the directory of the link and of the
    // target.
    let real = bin.canonicalize()?;
    let dir = bin.parent().ok_or("the binary has no directory")?;
    let real_dir = real.parent().ok_or("the binary has no directory")?;
    let bin = bin.to_str().ok_or("the path is not UTF-8")?;
    let dir = dir.to_str().ok_or("the path is not UTF-8")?;
    let real_dir = real_dir.to_str().ok_or("the path is not UTF-8")?;
    let ws = TempDir::new()?;
    let out = sandboxed_run(
        ws.path(),
        &[
            "--network",
            "unrestricted",
            "--execute",
            dir,
            "--read",
            dir,
            "--execute",
            real_dir,
            "--read",
            real_dir,
            "--read",
            "/usr/lib",
            "--read",
            "/usr/lib64",
            "--read",
            "/lib",
            "--read",
            "/lib64",
        ]
        .map(String::from),
        &[bin],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Skip if the sandbox itself cannot be set up.
    if !out.status.success()
        && (stderr.contains("Operation not permitted") || stderr.contains("user namespace"))
    {
        common::e2e::skip(
            "test_execute_flag_allows_binary",
            &format!("the sandbox is not available: {stderr}"),
        );
        return Ok(());
    }
    assert!(
        out.status.success(),
        "pent --execute DIR --read DIR -- {bin} should succeed\nstderr: {stderr}",
    );
    Ok(())
}
