//! The user namespace and the network namespace of the child: the check
//! of the host, the identity maps, the capabilities and the loopback.

use super::raw::{last_err, write_proc_file};
use crate::SandboxError;

/// Check that this user can create a user namespace with a network
/// namespace and a PID namespace in it. The sandbox needs all three, and no
/// other privilege.
///
/// The check forks a short-lived child that calls `unshare`.
///
/// # Errors
/// * `SandboxUnavailable` with a remediation if the kernel refuses.
/// * `SpawnFailed` if the fork or the wait fails.
pub fn check_user_namespaces() -> Result<(), SandboxError> {
    // SAFETY: the child of the fork calls only the async-signal-safe
    // unshare(2) and _exit(2), so the fork is safe in a multithreaded
    // process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(SandboxError::SpawnFailed(std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // SAFETY: unshare(2) with integer flags.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ok =
            unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWPID) }
                == 0;
        let code = if ok {
            0
        } else {
            // The exit code carries the error number (all are below 256).
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EPERM)
                & 0xff
        };
        // SAFETY: _exit(2) ends the child without the atexit handlers of the
        // parent.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(code) };
    }
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waitpid(2) on our own child with a valid status pointer.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if ret == pid {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(SandboxError::SpawnFailed(err));
        }
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        return Ok(());
    }
    let errno = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        libc::EPERM
    };
    Err(SandboxError::SandboxUnavailable {
        reason: format!(
            "this user cannot create a user namespace, a network namespace and a PID \
             namespace: {}",
            std::io::Error::from_raw_os_error(errno)
        ),
        remediation: "Let unprivileged users create user namespaces: set the sysctl \
                      user.max_user_namespaces above 0, and kernel.unprivileged_userns_clone \
                      to 1 where it exists. On Ubuntu 24.04 and later, also set \
                      kernel.apparmor_restrict_unprivileged_userns to 0, or add an AppArmor \
                      profile for pent"
            .to_string(),
    })
}

/// Bring up the loopback interface in the current network namespace.
///
/// Called after `unshare(CLONE_NEWNET)` for `LocalhostOnly` and `ProxyOnly`.
/// Async-signal-safe.
pub(super) fn bring_up_loopback() -> std::io::Result<()> {
    const IFNAMSIZ: usize = 16;
    const IFF_UP: i16 = 0x1;

    /// Mirrors the C `struct ifreq` layout for SIOCGIFFLAGS / SIOCSIFFLAGS.
    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; IFNAMSIZ],
        ifr_flags: i16,
        _pad: [u8; 22],
    }
    // Compile-time check that our hand-written layout matches the expected size.
    const _: () = assert!(std::mem::size_of::<IfReq>() == 40);

    let mut req = IfReq {
        ifr_name: [0; IFNAMSIZ],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    req.ifr_name[0] = b'l';
    req.ifr_name[1] = b'o';

    // SAFETY: socket(2) with constant arguments.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(last_err(b"pent: socket for loopback setup failed\n"));
    }
    // SAFETY: `req` is a valid `struct ifreq` for SIOCGIFFLAGS, and `sock`
    // is a socket that this function owns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let got = unsafe {
        libc::ioctl(
            sock,
            libc::SIOCGIFFLAGS as _,
            std::ptr::addr_of_mut!(req).cast::<libc::c_void>(),
        )
    };
    let result = if got == 0 {
        req.ifr_flags |= IFF_UP;
        // SAFETY: as above, for SIOCSIFFLAGS.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let set = unsafe {
            libc::ioctl(
                sock,
                libc::SIOCSIFFLAGS as _,
                std::ptr::addr_of_mut!(req).cast::<libc::c_void>(),
            )
        };
        if set == 0 {
            Ok(())
        } else {
            Err(last_err(b"pent: SIOCSIFFLAGS on lo failed\n"))
        }
    } else {
        Err(last_err(b"pent: SIOCGIFFLAGS on lo failed\n"))
    };
    // SAFETY: `sock` is a file descriptor that this function opened.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::close(sock) };
    result
}

/// Write the UID and GID maps for a new user namespace.
///
/// The maps are identity maps that the parent prepared: the real UID and GID
/// map to themselves. The sandboxed process thus has the real UID of the
/// user (not root, not 65534). Async-signal-safe.
///
/// # Errors
/// Returns the OS error of the first write that fails. A failure is fatal:
/// without the maps the child runs as the overflow UID 65534.
pub(super) fn setup_userns_mappings(uid_map: &[u8], gid_map: &[u8]) -> std::io::Result<()> {
    // An unprivileged process must write "deny" to setgroups before gid_map.
    write_proc_file(c"/proc/self/setgroups", b"deny")
        .map_err(|_| last_err(b"pent: write /proc/self/setgroups failed\n"))?;
    write_proc_file(c"/proc/self/gid_map", gid_map)
        .map_err(|_| last_err(b"pent: write /proc/self/gid_map failed\n"))?;
    write_proc_file(c"/proc/self/uid_map", uid_map)
        .map_err(|_| last_err(b"pent: write /proc/self/uid_map failed\n"))?;
    Ok(())
}

/// Clear the inheritable capability set and make the process dumpable.
///
/// A binary with file capabilities (for example an old install with
/// `setcap`) has two problems with the user namespace setup:
///
/// 1. The process is not dumpable. Its `/proc/self` files belong to root,
///    so the writes to `uid_map` fail with EACCES. `PR_SET_DUMPABLE` fixes
///    this.
/// 2. Linux 5.11 and later refuse `unshare(CLONE_NEWUSER)` with a non-empty
///    inheritable set. `capset` clears it.
///
/// Async-signal-safe.
pub(super) fn prepare_caps_for_userns() -> std::io::Result<()> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const CAP_V3: u32 = 0x2008_0522;

    // SAFETY: prctl with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_DUMPABLE) failed\n"));
    }
    let mut hdr = CapHeader {
        version: CAP_V3,
        pid: 0,
    };
    let mut data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: `hdr` and `data` have the layout that capget(2) expects for
    // version 3 (two data words) and are writable.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::syscall(libc::SYS_capget, &raw mut hdr, data.as_mut_ptr()) } != 0 {
        return Err(last_err(b"pent: capget failed\n"));
    }
    if data.iter().all(|d| d.inheritable == 0) {
        return Ok(());
    }
    for d in &mut data {
        d.inheritable = 0;
    }
    // SAFETY: the same valid buffers, now read by capset(2).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::syscall(libc::SYS_capset, &raw mut hdr, data.as_ptr()) } != 0 {
        return Err(last_err(b"pent: capset failed\n"));
    }
    Ok(())
}

/// Enter a nested user namespace with the same identity maps, so that the
/// program has no capability over the mounts of the session.
/// Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `unshare(2)` or of a write of the maps.
pub(super) fn enter_nested_userns(uid_map: &[u8], gid_map: &[u8]) -> std::io::Result<()> {
    // SAFETY: unshare(2) with integer flags.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        return Err(last_err(b"pent: the nested user namespace failed\n"));
    }
    setup_userns_mappings(uid_map, gid_map)
}
