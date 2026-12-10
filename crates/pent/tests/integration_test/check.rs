//! The `pent check` command.

use tempfile::TempDir;

use crate::support::{run_pent, TestResult};

// ============================================================================
// B. Check command
// ============================================================================

#[test]
fn test_check_reports_platform() -> TestResult {
    // `pent check` should always print platform info even when sandboxing
    // is unavailable. The exit status may be non-zero in restricted envs.
    let dir = TempDir::new()?;
    let out = run_pent(dir.path(), &["check"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("platform"),
        "Expected 'platform' in check stderr, got: {stderr}"
    );
    Ok(())
}
