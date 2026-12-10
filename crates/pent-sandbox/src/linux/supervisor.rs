//! The part that each supervisor of the sandbox shares: the relay of the
//! signals, the wait for the command, and the reap of the other children.

use super::raw::write_stderr_static;
use std::sync::atomic::{AtomicI32, Ordering};

/// The process that the supervisor of this process waits for. A signal
/// handler reaches only a static, so the PID lives here.
pub(super) static SUPERVISED_PID: AtomicI32 = AtomicI32::new(0);

/// The signals that a supervisor passes on.
///
/// The terminal sends `SIGINT`, `SIGQUIT` and `SIGWINCH` to the whole
/// process group. A process group holds its members across a PID namespace,
/// so the command gets these signals directly and needs no relay. The other
/// signals come from `kill`, and pent sends them to the direct child.
const FORWARDED_SIGNALS: [libc::c_int; 4] =
    [libc::SIGTERM, libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2];

/// The parent of the stub of a session with no PID namespace, or 0 in
/// each other supervisor. The handler of `SIGTERM` compares it with
/// `getppid()`: see [`forward_signal`].
pub(super) static STUB_PARENT: AtomicI32 = AtomicI32::new(0);

/// The value that marks a `SIGTERM` of [`request_end`].
const END_REQUEST: usize = 0x7065_6e74;

/// Ask the sandbox child `pid` to end the session now.
///
/// The call sends `SIGTERM` with a value (`sigqueue(3)`). A supervisor of
/// pent then sends `SIGKILL` to the command, and the stub of a session
/// with no PID namespace ends each orphan before it exits. A child with no
/// supervisor (a run without enforcement) gets a plain `SIGTERM`.
///
/// # Errors
/// Returns the OS error of `sigqueue(3)`, for example `ESRCH` when the
/// child is gone.
pub fn request_end(pid: u32) -> std::io::Result<()> {
    let pid =
        libc::pid_t::try_from(pid).map_err(|_| std::io::Error::from_raw_os_error(libc::ESRCH))?;
    let value = libc::sigval {
        sival_ptr: END_REQUEST as *mut libc::c_void,
    };
    // SAFETY: sigqueue(3) with integer arguments and a value that carries
    // no pointer to memory.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::sigqueue(pid, libc::SIGTERM, value) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Pass the signal to the supervised process. Async-signal-safe.
///
/// A `SIGTERM` that must end the session sends `SIGKILL` instead: a
/// `SIGTERM` of [`request_end`], or the parent-death signal of the stub of
/// a session with no PID namespace (its parent is then not
/// [`STUB_PARENT`]). Each other `SIGTERM` goes on as it is, so that the
/// command can stop in its own way.
extern "C" fn forward_signal(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    _context: *mut libc::c_void,
) {
    let pid = SUPERVISED_PID.load(Ordering::Relaxed);
    if pid <= 0 {
        return;
    }
    // SAFETY: `__errno_location` gives the `errno` of this thread. The
    // handler keeps the value of the code that it interrupts.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let saved_errno = unsafe { *libc::__errno_location() };
    let mut send = sig;
    if sig == libc::SIGTERM && (is_end_request(info) || stub_parent_gone()) {
        send = libc::SIGKILL;
    }
    // SAFETY: kill(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::kill(pid, send) };
    // SAFETY: as above.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { *libc::__errno_location() = saved_errno };
}

/// Whether `info` is the `SIGTERM` of [`request_end`]. Async-signal-safe.
fn is_end_request(info: *const libc::siginfo_t) -> bool {
    if info.is_null() {
        return false;
    }
    // SAFETY: the kernel gives a valid `siginfo_t` to a handler with
    // `SA_SIGINFO`. The value field holds data for `SI_QUEUE`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        (*info).si_code == libc::SI_QUEUE && (*info).si_value().sival_ptr as usize == END_REQUEST
    }
}

/// Whether this process is the stub of a session with no PID namespace and
/// its parent is gone: the `SIGTERM` is then its parent-death signal (see
/// [`fork_stub`](super::stub::fork_stub)). Async-signal-safe.
fn stub_parent_gone() -> bool {
    let parent = STUB_PARENT.load(Ordering::Relaxed);
    // SAFETY: getppid(2) has no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    parent > 0 && unsafe { libc::getppid() } != parent
}

/// Install [`forward_signal`] for each signal of [`FORWARDED_SIGNALS`].
/// Async-signal-safe.
pub(super) fn install_signal_forwarders() {
    for sig in FORWARDED_SIGNALS {
        // SAFETY: a zeroed `sigaction` is a valid, empty structure, and the
        // code below fills each field that `sigaction(2)` reads.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
        act.sa_sigaction = forward_signal as *const () as usize;
        act.sa_flags = libc::SA_RESTART | libc::SA_SIGINFO;
        // SAFETY: `act` is a valid, writable structure, and then a valid
        // structure that sigaction(2) reads.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::sigemptyset(&raw mut act.sa_mask);
            libc::sigaction(sig, &raw const act, std::ptr::null_mut());
        }
    }
}

/// Wait for `pid`, pass the signals on to it, and reap every other child.
/// Returns the wait status of `pid`. Async-signal-safe.
pub(super) fn wait_and_reap(pid: libc::pid_t) -> libc::c_int {
    SUPERVISED_PID.store(pid, Ordering::Relaxed);
    install_signal_forwarders();
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid(2) on the children of this process, with a
        // writable status.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let done = unsafe { libc::waitpid(-1, &raw mut status, 0) };
        if done == pid {
            return status;
        }
        if done < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // ECHILD: the supervised process is gone and left no status.
            write_stderr_static(b"pent: the sandbox supervisor lost the command\n");
            // SAFETY: _exit(2) with an integer argument.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::_exit(1) };
        }
    }
}

/// When a supervisor that serves the grafts reaps its other children.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reap {
    /// While it serves: the stub with no PID namespace is a subreaper, and
    /// each orphan that ends during the run is a zombie of the stub.
    WhileServing,
    /// Only after `child` ends: the supervisor has no other child.
    OnlyAtEnd,
}

/// Serve the graft requests of pent until `child` ends; see
/// `linux_graft.rs`. The signals of pent reach `child` meanwhile.
/// Async-signal-safe.
pub(super) fn serve_grafts_for(ctl: libc::c_int, child: libc::pid_t, reap: Reap) {
    SUPERVISED_PID.store(child, Ordering::Relaxed);
    install_signal_forwarders();
    match reap {
        Reap::WhileServing => {
            let mut tick = || reap_finished_except(child);
            crate::linux_graft::serve_grafts(ctl, child, Some(&mut tick));
        }
        Reap::OnlyAtEnd => crate::linux_graft::serve_grafts(ctl, child, None),
    }
}

/// The most children that one call of [`reap_finished_except`] reaps. A
/// tree that makes zombies as fast as the stub reaps them must not stop
/// the service of the grafts.
const MAX_REAPS_PER_TICK: usize = 1024;

/// Reap each finished child of this process, but not `command`: the
/// status of the command is the status of the run, and `wait_and_reap`
/// takes it. Async-signal-safe.
///
/// `waitid(WNOWAIT)` names a finished child and leaves it a zombie. Only a
/// child that is not `command` is then reaped. When the finished child is
/// `command`, the call stops: the service ends soon, and `wait_and_reap`
/// reaps the rest.
fn reap_finished_except(command: libc::pid_t) {
    for _ in 0..MAX_REAPS_PER_TICK {
        // SAFETY: a zeroed `siginfo_t` is valid. With `WNOHANG`, waitid(2)
        // leaves `si_pid` at 0 when no child has finished.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid(2) on the children of this process, with a
        // writable `siginfo_t`.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::waitid(
                libc::P_ALL,
                0,
                &raw mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        // SAFETY: waitid(2) filled `info`, or left it zeroed.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pid = unsafe { info.si_pid() };
        if ret != 0 || pid <= 0 || pid == command {
            return;
        }
        // SAFETY: waitpid(2) on a finished child of this process, with no
        // status.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
    }
}
