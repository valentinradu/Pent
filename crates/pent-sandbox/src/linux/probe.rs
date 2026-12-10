//! The probe that asks the kernel for a private `/proc`. The probe runs one
//! time for the life of the process, before the first `unshare`.

use super::namespaces::prepare_caps_for_userns;
use super::procfs::{ProcDenial, ProcIsolation};
use super::raw::write_proc_file;

/// How many times [`probe_proc_isolation`] forked. The cache must make it
/// run one time for the life of the process.
#[cfg(test)]
pub(super) static PROBE_RUNS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Ask whether the kernel gives the child its own PID namespace and its own
/// `/proc` on this host.
///
/// The answer comes from one probe, and the probe runs one time for the life
/// of the process.
///
/// The question must have an answer **before** the real child unshares. A
/// process cannot leave a PID namespace, and the `/proc` that it inherits
/// then names the processes of another namespace, which confuses each tool
/// that reads it.
#[must_use]
pub fn proc_isolation() -> ProcIsolation {
    static ANSWER: std::sync::OnceLock<ProcIsolation> = std::sync::OnceLock::new();
    *ANSWER.get_or_init(probe_proc_isolation)
}

#[cfg(test)]
thread_local! {
    /// A test of this crate sets this to run the sandbox as on a host that
    /// gives no private `proc` mount (a container): with no PID namespace.
    /// The flag holds for the thread of the test only.
    pub(crate) static TEST_NO_PID_NAMESPACE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// The answer of [`proc_isolation`] for a spawn. A test can ask for the
/// answer of a container; see `TEST_NO_PID_NAMESPACE`.
pub(super) fn isolation_for_spawn() -> ProcIsolation {
    #[cfg(test)]
    if TEST_NO_PID_NAMESPACE.with(std::cell::Cell::get) {
        return ProcIsolation::Shared(ProcDenial(libc::EPERM));
    }
    proc_isolation()
}

/// Probe whether a new `proc` mount works on this host.
///
/// The probe forks a short-lived child, as
/// [`check_user_namespaces`](super::namespaces::check_user_namespaces) does.
/// The child unshares a user namespace, a mount namespace and a PID
/// namespace, writes the identity maps, and forks again: only a child of
/// the process that unshares is in the new PID namespace. The grandchild
/// makes its mount tree private and mounts a new `proc` over `/proc`. The
/// exit status carries the answer: 0 for a mount that works, else the error
/// number of the step that failed.
///
/// Each mount of the probe lives in the mount namespace of the grandchild,
/// which the kernel removes with it. The probe changes nothing on the host.
pub(super) fn probe_proc_isolation() -> ProcIsolation {
    #[cfg(test)]
    PROBE_RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    // SAFETY: getuid/getgid have no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    // The maps come from the parent: after `fork` the child may only call
    // async-signal-safe functions.
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();

    // SAFETY: the child of the fork calls only async-signal-safe system
    // calls (see `probe_child`), so the fork is safe in a multithreaded
    // process.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return ProcIsolation::Shared(ProcDenial(errno_now()));
    }
    if pid == 0 {
        let code = probe_child(&uid_map, &gid_map);
        // SAFETY: _exit(2) ends the child without the atexit handlers of
        // the parent.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(code) };
    }
    match wait_for_code(pid) {
        Ok(0) => ProcIsolation::Private,
        Ok(code) => ProcIsolation::Shared(ProcDenial(code)),
        Err(errno) => ProcIsolation::Shared(ProcDenial(errno)),
    }
}

/// The error number of the last system call, or `EPERM` when the error
/// carries none.
fn errno_now() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EPERM)
}

/// An error number that fits in an exit code.
fn exit_code_of_errno() -> libc::c_int {
    errno_now() & 0xff
}

/// Wait for `pid` and return its exit code.
///
/// # Errors
/// Returns the error number of the `waitpid` that failed, or `EPERM` when a
/// signal ended the child.
fn wait_for_code(pid: libc::pid_t) -> Result<libc::c_int, i32> {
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
            return Err(err.raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    if libc::WIFEXITED(status) {
        Ok(libc::WEXITSTATUS(status))
    } else {
        Err(libc::EPERM)
    }
}

/// The steps of the probe in the short-lived child. Returns the exit code:
/// 0 for a private `/proc`, else an error number.
///
/// Async-signal-safe. The function writes no message: the caller reports the
/// answer one time, with [`ProcIsolation::warning_lines`].
fn probe_child(uid_map: &[u8], gid_map: &[u8]) -> libc::c_int {
    if prepare_caps_for_userns().is_err() {
        return exit_code_of_errno();
    }
    // SAFETY: unshare(2) with integer flags.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let unshared =
        unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID) == 0 };
    if !unshared {
        return exit_code_of_errno();
    }
    // The same three writes as `setup_userns_mappings`, without its
    // messages.
    if write_proc_file(c"/proc/self/setgroups", b"deny").is_err()
        || write_proc_file(c"/proc/self/gid_map", gid_map).is_err()
        || write_proc_file(c"/proc/self/uid_map", uid_map).is_err()
    {
        return exit_code_of_errno();
    }
    // SAFETY: the child of this fork calls only async-signal-safe system
    // calls (see `probe_proc_mount`).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return exit_code_of_errno();
    }
    if pid == 0 {
        let code = probe_proc_mount();
        // SAFETY: _exit(2) ends the grandchild at once.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::_exit(code) };
    }
    match wait_for_code(pid) {
        Ok(code) => code,
        Err(errno) => errno & 0xff,
    }
}

/// Mount a new `proc` over `/proc`, as
/// [`MountPlan::apply`](super::mounts::MountPlan::apply) does. Returns 0 or
/// the error number. Async-signal-safe.
fn probe_proc_mount() -> libc::c_int {
    // Make the tree private, as the real child does. The result does not
    // change the answer: after `unshare(CLONE_NEWUSER | CLONE_NEWNS)` each
    // inherited mount is a slave already, so no mount of the probe reaches
    // the host.
    // SAFETY: mount(2) with static NUL-terminated strings.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let _ignored = unsafe {
        libc::mount(
            c"none".as_ptr(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    // SAFETY: mount(2) with static NUL-terminated strings. The flags are
    // the flags of the real mount, because the kernel compares them with
    // the flags of the `proc` mount that the namespace already holds.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    if ret == 0 {
        0
    } else {
        exit_code_of_errno()
    }
}
