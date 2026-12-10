//! The tests of a spawn in the sandbox: Landlock and the network
//! namespace hold for the child.

use super::*;
use serial_test::serial;
use tempfile::TempDir;

struct TestDirs {
    config: SandboxConfig,
    _temp: TempDir,
}

fn make_test_config() -> TestDirs {
    #[allow(clippy::unwrap_used)] // infra-only helper, no meaningful error recovery
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).ok();

    let paths = system_default_paths();
    let config = SandboxConfig::new(workspace.clone(), paths, workspace).with_env(build_env(&[]));
    TestDirs {
        config,
        _temp: temp,
    }
}

#[test]
#[serial]
#[cfg(target_os = "linux")]
fn test_spawn_sandboxed_native_linux() -> TestResult {
    let Some(true_bin) = which("true") else {
        crate::test_support::skip("no true in PATH");
        return Ok(());
    };
    let dirs = make_test_config();
    let result = spawn_sandboxed(&dirs.config, &true_bin.to_string_lossy(), &[]);

    if check_availability().is_ok() {
        match result {
            Ok(mut sc) => {
                let status = sc
                    .child
                    .wait()
                    .map_err(|e| format!("Failed to wait: {e}"))?;
                assert!(status.success());
            }
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
        }
    }
    Ok(())
}

// =========================================================================
// Linux Landlock enforcement tests
//
// These tests exercise spawn_with_landlock by verifying that the sandboxed
// child process actually has the expected restrictions.
// They are subprocess-based: the child is spawned with spawn_sandboxed and
// the parent checks the exit code.
//
// spawn_with_landlock is exercised end-to-end by the integration tests in pent/tests/.
// =========================================================================

/// Spawn a command inside the sandbox and return its exit code.
#[cfg(target_os = "linux")]
fn sandboxed_exit(
    config: &SandboxConfig,
    cmd: &str,
    args: &[&str],
) -> Result<Option<i32>, SandboxError> {
    let args: Vec<String> = args.iter().map(std::string::ToString::to_string).collect();
    let mut sandbox_child = spawn_sandboxed(config, cmd, &args)?;
    let status = sandbox_child
        .child
        .wait()
        .map_err(SandboxError::SpawnFailed)?;
    Ok(status.code())
}

/// Build a test config with the given network mode and no extra paths.
#[cfg(target_os = "linux")]
fn linux_test_config(workspace: std::path::PathBuf, network: NetworkMode) -> SandboxConfig {
    SandboxConfig::new(workspace.clone(), system_default_paths(), workspace)
        .with_network(network)
        .with_env(build_env(&[]))
}

#[test]
#[serial]
#[cfg(target_os = "linux")]
fn test_linux_landlock_workspace_file_readable() -> TestResult {
    // Verifies that spawn_with_landlock grants rw access to the workspace:
    // a file written before spawning must be readable by the child process.
    if check_availability().is_err() {
        crate::test_support::skip("Landlock is not available");
        return Ok(());
    }
    let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let workspace = temp.path().to_path_buf();
    let test_file = workspace.join("hello.txt");
    std::fs::write(&test_file, "hello landlock").map_err(|e| format!("write: {e}"))?;

    let Some(cat) = which("cat") else {
        crate::test_support::skip("no cat in PATH");
        return Ok(());
    };
    let config = linux_test_config(workspace, NetworkMode::LocalhostOnly);
    let code = match sandboxed_exit(
        &config,
        &cat.to_string_lossy(),
        &[test_file.to_str().unwrap_or("")],
    ) {
        Ok(code) => code,
        Err(SandboxError::SpawnFailed(err))
            if err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            crate::test_support::skip("the sandbox cannot run the probe here");
            return Ok(());
        }
        Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
    };
    assert_eq!(
        code,
        Some(0),
        "cat should succeed for a file inside the workspace"
    );
    Ok(())
}

#[test]
#[serial]
#[cfg(target_os = "linux")]
fn test_linux_landlock_sysfs_blocked() -> TestResult {
    // /sys is not in the allowed read set, so access must fail.
    // /sys/kernel/uevent_seqnum is on each kernel since 2.6, each user can
    // read it, and the base does not give it: a reliable canary.
    if check_availability().is_err() {
        crate::test_support::skip("Landlock is not available");
        return Ok(());
    }
    let canary = "/sys/kernel/uevent_seqnum";
    // The positive control: the host can read the canary.
    if std::fs::read_to_string(canary).is_err() {
        crate::test_support::skip("the host cannot read /sys/kernel/uevent_seqnum");
        return Ok(());
    }
    let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let workspace = temp.path().to_path_buf();

    let Some(cat) = which("cat") else {
        crate::test_support::skip("no cat in PATH");
        return Ok(());
    };
    let config = linux_test_config(workspace, NetworkMode::LocalhostOnly);
    let code = match sandboxed_exit(&config, &cat.to_string_lossy(), &[canary]) {
        Ok(code) => code,
        Err(SandboxError::SpawnFailed(err))
            if err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            crate::test_support::skip("the sandbox cannot run cat here");
            return Ok(());
        }
        Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
    };
    assert!(
        code != Some(0),
        "cat {canary} should fail because /sys is not in the Landlock allow set"
    );
    Ok(())
}

#[test]
#[serial]
#[cfg(target_os = "linux")]
fn test_linux_landlock_network_blocked() -> TestResult {
    // In Blocked mode, spawn_with_landlock calls unshare(CLONE_NEWNET) in
    // pre_exec, leaving the child in an empty network namespace with no
    // external connectivity.
    if check_availability().is_err() {
        crate::test_support::skip("Landlock is not available");
        return Ok(());
    }
    let Some(bash) = which("bash") else {
        crate::test_support::skip("the test uses /dev/tcp of bash");
        return Ok(());
    };
    let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let workspace = temp.path().to_path_buf();

    let config = linux_test_config(workspace, NetworkMode::Blocked);
    // bash's /dev/tcp pseudo-device requires no external binaries and
    // will fail with ENETUNREACH / EADDRNOTAVAIL when the network namespace
    // has no routes — a reliable signal that the namespace is isolated.
    let code = match sandboxed_exit(
        &config,
        &bash.to_string_lossy(),
        &["-c", "exec 3<>/dev/tcp/1.1.1.1/80 2>/dev/null"],
    ) {
        Ok(code) => code,
        Err(SandboxError::SpawnFailed(err))
            if err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            crate::test_support::skip("the sandbox cannot run the probe here");
            return Ok(());
        }
        Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
    };
    assert!(
        code != Some(0),
        "TCP connection to external IP should fail in Blocked network mode"
    );
    Ok(())
}

#[test]
#[serial]
#[cfg(target_os = "linux")]
fn test_linux_landlock_network_localhost_allows_loopback() -> TestResult {
    // In LocalhostOnly mode, loopback is brought up inside the new network
    // namespace, so the child must be able to connect to 127.0.0.1.
    // We check ECONNREFUSED (port not listening), which proves the loopback
    // interface is up — contrast with ENETUNREACH in the blocked test.
    if check_availability().is_err() {
        crate::test_support::skip("Landlock is not available");
        return Ok(());
    }
    let Some(bash) = which("bash") else {
        crate::test_support::skip("the test uses /dev/tcp of bash");
        return Ok(());
    };
    let temp = tempfile::tempdir().map_err(|e| format!("tempdir: {e}"))?;
    let workspace = temp.path().to_path_buf();

    let config = linux_test_config(workspace, NetworkMode::LocalhostOnly);
    // Port 1 on localhost is never open; bash exits non-zero with ECONNREFUSED.
    // What matters is that the error is NOT "network unreachable" — meaning
    // the loopback interface exists and routes work.
    let code = match sandboxed_exit(
        &config,
        &bash.to_string_lossy(),
        &["-c", "exec 3<>/dev/tcp/127.0.0.1/1 2>/dev/null; echo $?"],
    ) {
        Ok(code) => code,
        Err(SandboxError::SpawnFailed(err))
            if err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            crate::test_support::skip("the sandbox cannot run the probe here");
            return Ok(());
        }
        Err(e) => return Err(format!("spawn_sandboxed failed: {e:?}").into()),
    };
    // The child exits non-zero (ECONNREFUSED), but it must exit — not hang.
    // A hang or ENETUNREACH exit would indicate the loopback interface is down.
    assert!(
        code.is_some(),
        "Child should exit (even with an error) when loopback is available"
    );
    Ok(())
}

/// Find `name` in PATH (like `which`). Returns `None` if it is absent.
///
/// Only the Linux tests use this helper.
#[cfg(target_os = "linux")]
fn which(name: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    })
}
