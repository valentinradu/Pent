//! The `pent config` command: `init` and `show`.

use std::fs;
use tempfile::TempDir;

use crate::support::{expect_failure, expect_success, run_pent, TestResult};

// ============================================================================
// A. Config command tests — no sandbox execution needed
// ============================================================================

#[test]
fn test_config_init_creates_global_config() -> TestResult {
    let dir = TempDir::new()?;
    let out = run_pent(dir.path(), &["config", "init"]);
    expect_success(&out);

    let config_path = dir.path().join(".test-home/.config/pent/pent.toml");
    assert!(config_path.exists(), "pent.toml was not created");
    assert!(
        !dir.path().join(".pent").exists(),
        "pent has no project config now"
    );
    let contents = fs::read_to_string(&config_path)?;
    assert!(
        toml::from_str::<toml::Value>(&contents).is_ok(),
        "Generated config is not valid TOML:\n{contents}"
    );
    Ok(())
}

#[test]
fn test_config_init_fails_if_already_exists() -> TestResult {
    let dir = TempDir::new()?;
    // First init should succeed
    expect_success(&run_pent(dir.path(), &["config", "init"]));
    // Second init should fail with a clear error
    let out = run_pent(dir.path(), &["config", "init"]);
    expect_failure(&out);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("already exists") || stderr.contains("Config file"),
        "Expected 'already exists' in stderr, got: {stderr}"
    );
    Ok(())
}

#[test]
fn test_config_show_toml_is_valid() -> TestResult {
    let dir = TempDir::new()?;
    expect_success(&run_pent(dir.path(), &["config", "init"]));

    let out = run_pent(dir.path(), &["config", "show", "--format", "toml"]);
    let stdout = expect_success(&out);
    assert!(
        toml::from_str::<toml::Value>(&stdout).is_ok(),
        "config show --format toml is not valid TOML:\n{stdout}"
    );
    Ok(())
}

#[test]
fn test_config_show_json_is_valid() -> TestResult {
    let dir = TempDir::new()?;
    expect_success(&run_pent(dir.path(), &["config", "init"]));

    let out = run_pent(dir.path(), &["config", "show", "--format", "json"]);
    let stdout = expect_success(&out);
    assert!(
        serde_json::from_str::<serde_json::Value>(&stdout).is_ok(),
        "config show --format json is not valid JSON:\n{stdout}"
    );
    Ok(())
}

#[test]
fn test_config_show_json_has_sandbox_and_proxy_keys() -> TestResult {
    let dir = TempDir::new()?;
    expect_success(&run_pent(dir.path(), &["config", "init"]));

    let out = run_pent(dir.path(), &["config", "show", "--format", "json"]);
    let stdout = expect_success(&out);
    let json: serde_json::Value = serde_json::from_str(&stdout)?;

    assert!(json.get("sandbox").is_some(), "Missing 'sandbox' key");
    assert!(json.get("proxy").is_some(), "Missing 'proxy' key");
    Ok(())
}

#[test]
fn test_config_show_without_config_file_uses_defaults() -> TestResult {
    // No config init — should still produce valid output using defaults
    let dir = TempDir::new()?;
    let out = run_pent(dir.path(), &["config", "show", "--format", "json"]);
    let stdout = expect_success(&out);
    let json: serde_json::Value = serde_json::from_str(&stdout)?;
    assert!(json.get("sandbox").is_some());
    assert!(json.get("proxy").is_some());
    Ok(())
}
