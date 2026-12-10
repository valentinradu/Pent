//! The tests of a spawn: the command runs, keeps the real user ID, and
//! gets the proxy listeners.

use super::*;

#[test]
#[serial]
fn test_spawn_with_landlock_true_command() -> TestResult {
    use std::collections::HashMap;

    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    );
    let Some(true_bin) = which("true") else {
        crate::test_support::skip("no true in PATH");
        return Ok(());
    };
    let path_dirs = test_path_dirs(&true_bin);
    let env = HashMap::new();

    let result = spawn_with_landlock(&config, &true_bin.to_string_lossy(), &[], &env, &path_dirs);

    if check_available().is_ok() {
        match result {
            Ok((mut child, _proxy)) => {
                let status = child
                    .wait()
                    .map_err(|e| format!("Failed to wait on child: {e}"))?;
                assert!(status.success(), "true command should succeed");
            }
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                // Some CI/container environments expose Landlock but deny
                // applying it in pre_exec.
            }
            Err(e) => return Err(format!("spawn_with_landlock failed: {e:?}").into()),
        }
    }
    Ok(())
}

#[test]
#[serial]
fn test_spawn_with_landlock_echo_command() -> TestResult {
    use std::collections::HashMap;

    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    );
    let Some(echo_bin) = which("echo") else {
        crate::test_support::skip("no echo in PATH");
        return Ok(());
    };
    let path_dirs = test_path_dirs(&echo_bin);
    let env = HashMap::new();

    let result = spawn_with_landlock(
        &config,
        &echo_bin.to_string_lossy(),
        &["hello".to_string()],
        &env,
        &path_dirs,
    );

    if check_available().is_ok() {
        match result {
            Ok((mut child, _proxy)) => {
                let status = child
                    .wait()
                    .map_err(|e| format!("Failed to wait on child: {e}"))?;
                assert!(status.success());
            }
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                // Some CI/container environments expose Landlock but deny
                // applying it in pre_exec.
            }
            Err(e) => return Err(format!("spawn_with_landlock failed: {e:?}").into()),
        }
    }
    Ok(())
}

#[test]
#[serial]
fn test_spawn_with_landlock_nonexistent_command() {
    use std::collections::HashMap;

    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    );
    let env = HashMap::new();

    let result = spawn_with_landlock(&config, "/nonexistent/command/12345", &[], &env, &[]);

    if check_available().is_ok() {
        // Should fail to spawn nonexistent command
        assert!(result.is_err());
    }
}

#[test]
fn test_write_helper_writes_all() -> TestResult {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let (mut r, w) = std::os::unix::net::UnixStream::pair()?;
    write_all_fd(w.as_raw_fd(), b"abcd")?;
    drop(w);
    let mut buf = Vec::new();
    r.read_to_end(&mut buf)?;
    assert_eq!(buf, b"abcd");
    Ok(())
}

/// With `LocalhostOnly`, the child must write its UID map
/// before Landlock applies. A wrong order runs the child as UID 65534.
#[test]
#[serial]
fn test_spawn_keeps_real_uid() -> TestResult {
    use std::collections::HashMap;
    if check_available().is_err() {
        crate::test_support::skip("Landlock is not available");
        return Ok(());
    }
    let (Some(sh), Some(id_bin)) = (which("sh"), which("id")) else {
        crate::test_support::skip("no sh or id in PATH");
        return Ok(());
    };
    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    )
    .with_network(NetworkMode::LocalhostOnly);
    let mut path_dirs = test_path_dirs(&sh);
    path_dirs.extend(test_path_dirs(&id_bin));
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let script = format!("[ \"$({} -u)\" = {uid} ]", id_bin.display());
    let (mut child, _proxy) = spawn_with_landlock(
        &config,
        &sh.to_string_lossy(),
        &["-c".to_string(), script],
        &HashMap::new(),
        &path_dirs,
    )
    .map_err(|e| format!("spawn failed: {e:?}"))?;
    assert!(
        child.wait()?.success(),
        "the child must run with the real UID, not 65534"
    );
    Ok(())
}

/// `ProxyOnly` without privileges: the child makes the proxy listeners
/// in its network namespace, and the parent receives them. The child
/// reaches the proxy on 127.0.0.1:3128 and its DNS on 127.0.0.1:53, and
/// it has no route to another address.
#[test]
#[serial]
fn test_proxy_only_passes_the_listeners() -> TestResult {
    use std::io::Read as _;
    if check_available().is_err() || check_user_namespaces().is_err() {
        crate::test_support::skip("no Landlock or no user namespaces");
        return Ok(());
    }
    let Some(bash) = which("bash") else {
        crate::test_support::skip("the test uses /dev/tcp of bash");
        return Ok(());
    };
    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    )
    .with_network(NetworkMode::ProxyOnly {
        proxy_addr: crate::linux_proxynet::child_proxy_addr(),
        dns_port: crate::linux_proxynet::CHILD_DNS_PORT,
    });
    // The first connection succeeds. A connection to a public address
    // fails at once (no route), so the script then writes "isolated".
    let script = "exec 3<>/dev/tcp/127.0.0.1/3128 && printf ok >&3; \
                      if (exec 4<>/dev/tcp/192.0.2.1/80) 2>/dev/null; then printf leak >&3; \
                      else printf ' isolated' >&3; fi; \
                      read -r ns < /etc/resolv.conf; \
                      [ \"$ns\" = 'nameserver 127.0.0.1' ] && printf ' resolv' >&3; \
                      [ \"$HTTPS_PROXY\" = http://127.0.0.1:3128 ] && printf ' env' >&3";
    let (mut child, listeners) = spawn_with_landlock(
        &config,
        &bash.to_string_lossy(),
        &["-c".to_string(), script.to_string()],
        &std::collections::HashMap::new(),
        &test_path_dirs(&bash),
    )
    .map_err(|e| format!("spawn failed: {e:?}"))?;
    let listeners = listeners.ok_or("no proxy listeners")?;
    assert_eq!(listeners.dns_udp.local_addr()?.to_string(), "127.0.0.1:53");
    assert_eq!(listeners.dns_tcp.local_addr()?.to_string(), "127.0.0.1:53");
    let tcp = listeners.tcp.first().ok_or("no TCP listener")?;
    assert_eq!(tcp.local_addr()?.to_string(), "127.0.0.1:3128");
    let (mut conn, _) = tcp.accept()?;
    conn.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let mut got = String::new();
    conn.read_to_string(&mut got)?;
    assert!(child.wait()?.success());
    assert_eq!(got, "ok isolated resolv env");
    Ok(())
}
