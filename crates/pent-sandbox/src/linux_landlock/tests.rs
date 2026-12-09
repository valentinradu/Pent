
use super::*;

#[test]
fn test_handled_fs_grows_with_abi() {
    assert_eq!(handled_fs_for_abi(1) & access::REFER, 0);
    assert_ne!(handled_fs_for_abi(2) & access::REFER, 0);
    assert_eq!(handled_fs_for_abi(2) & access::TRUNCATE, 0);
    assert_ne!(handled_fs_for_abi(3) & access::TRUNCATE, 0);
    assert_eq!(handled_fs_for_abi(4) & access::IOCTL_DEV, 0);
    assert_ne!(handled_fs_for_abi(5) & access::IOCTL_DEV, 0);
    assert_eq!(handled_fs_for_abi(6), access::ALL);
}

#[test]
fn test_scopes_only_on_v6() {
    assert_eq!(scopes_for_abi(5), 0);
    assert_eq!(scopes_for_abi(6), SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL);
}

#[test]
fn test_execute_only_excludes_read_file() {
    assert_eq!(access::EXECUTE_ONLY & access::READ_FILE, 0);
    assert_ne!(access::READ_EXECUTE & access::READ_FILE, 0);
    assert_eq!(access::READ & access::EXECUTE, 0);
}

#[test]
fn test_abi_version_meets_minimum_or_errors() {
    match abi_version() {
        Ok(abi) => assert!(abi >= MIN_ABI),
        Err(e) => assert!(
            matches!(e, SandboxError::SandboxUnavailable { .. }),
            "unexpected error: {e:?}"
        ),
    }
}

/// Fork a child, install the filter there, and check the `ioctl` result.
#[test]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn test_tiocsti_filter_returns_eperm() {
    // SAFETY: the child uses only async-signal-safe calls and `_exit`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // SAFETY: raw system calls in the forked child, then `_exit`.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(10);
            }
            if install_tiocsti_filter().is_err() {
                libc::_exit(11);
            }
            // fd -1: without the filter the kernel returns EBADF.
            let c = 0u8;
            let r = libc::ioctl(-1, libc::TIOCSTI, &c);
            let e = *libc::__errno_location();
            if r != -1 || e != libc::EPERM {
                libc::_exit(12);
            }
            let mut ws = std::mem::zeroed::<libc::winsize>();
            let r = libc::ioctl(-1, libc::TIOCGWINSZ, &mut ws);
            let e = *libc::__errno_location();
            if r != -1 || e != libc::EBADF {
                libc::_exit(13);
            }
            libc::_exit(0);
        }
    }
    let mut status = 0;
    // SAFETY: wait for the child that this test forked.
    let ret = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(ret, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0, "filter check failed");
}
