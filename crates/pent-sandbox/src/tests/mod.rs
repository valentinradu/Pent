//! The tests of the crate root: the errors, the check of the host, a
//! spawn in the sandbox, and the automatic grants of a spawn.

use super::*;

mod grants;
mod spawn;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn test_sandbox_error_display() {
    let err = SandboxError::SandboxUnavailable {
        reason: "Landlock is not supported on this kernel".to_string(),
        remediation: "Upgrade to kernel 5.19 or later".to_string(),
    };
    assert!(err.to_string().contains("Landlock"));
    assert!(err.to_string().contains("5.19"));
}

#[test]
fn test_sandbox_error_invalid_config() {
    let err = SandboxError::InvalidConfig("bad path".to_string());
    assert!(err.to_string().contains("bad path"));
}

#[test]
fn test_check_availability() {
    // The result depends on the kernel, so the test asserts what does
    // not: a refusal names the reason.
    if let Err(e) = check_availability() {
        assert!(
            !e.to_string().is_empty(),
            "a refusal must tell the user what is missing"
        );
    }
}
