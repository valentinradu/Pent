//! The stub of a session with no PID namespace. It is a child subreaper,
//! and it ends each orphan of the command when the command exits.

use super::orphans::end_orphans;
use super::raw::{close_inherited_fds, exit_like, last_err, write_stderr_static};
use super::supervisor::{
    install_signal_forwarders, serve_grafts_for, wait_and_reap, Reap, STUB_PARENT, SUPERVISED_PID,
};
use std::ffi::CStr;
use std::sync::atomic::Ordering;

/// The children list of this thread. The stub is the one thread of its
/// process, so the file names each child of the process.
const CHILDREN_FILE: &CStr = c"/proc/thread-self/children";

/// Make this process a child subreaper, and open the children list of this
/// thread. Async-signal-safe.
///
/// The subreaper gets each orphan of its tree in place of the init of the
/// container. It needs no privilege. The descriptor of the list opens
/// before the command forks, so no mount of the command can change it.
///
/// Returns `None` and writes a warning when a step fails: the run goes on,
/// but an orphan can then outlive it.
fn become_subreaper() -> Option<libc::c_int> {
    // SAFETY: prctl(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
        write_stderr_static(
            b"pent: the sandbox cannot become a subreaper: a background process can outlive the command\n",
        );
        return None;
    }
    // SAFETY: open(2) on a NUL-terminated literal.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { libc::open(CHILDREN_FILE.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        write_stderr_static(
            b"pent: the sandbox cannot read its children: a background process can outlive the command\n",
        );
        return None;
    }
    Some(fd)
}

/// Make the stub of a session with no PID namespace: the caller stays as
/// the stub, and only the command returns. Async-signal-safe.
///
/// The stub is the direct child of pent. Without FUSE areas it forks
/// before the `unshare` and stays in the user namespace of pent; with them
/// it is the graft helper in the namespaces of the session, above the
/// nested user namespace of the command. Thus the walk up the parents of a
/// question never takes the stub. It is a child subreaper (see
/// [`become_subreaper`]), it serves the grafts when the session has FUSE
/// areas (`grafts`) and reaps each orphan that ends meanwhile, it passes
/// the signals and the status of the command, and it ends each orphan of
/// the tree when the command exits (see [`end_orphans`]). It ends like the
/// command.
///
/// The parent-death signal of the stub is `SIGTERM`, not `SIGKILL`: when
/// pent dies, the handler sends `SIGKILL` to the command (see
/// `forward_signal`), and the stub then ends the orphans. A `SIGKILL`
/// would end the stub before that, and the orphans would go to the init of
/// the container.
///
/// # Errors
/// Returns the OS error of `fork(2)` or of `prctl(2)`.
pub(super) fn fork_stub(grafts: Option<libc::c_int>) -> std::io::Result<()> {
    // With `SIG_IGN` or a handler with `SA_NOCLDWAIT` for `SIGCHLD`, the
    // kernel reaps a child itself and can give its PID to another process;
    // see `end_orphans`. The default action keeps each zombie.
    // SAFETY: signal(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    // SAFETY: getppid(2) has no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let parent = unsafe { libc::getppid() };
    let children = become_subreaper();
    // SAFETY: fork(2) has no preconditions. The child uses only
    // async-signal-safe calls.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let command = unsafe { libc::fork() };
    if command < 0 {
        return Err(last_err(b"pent: fork of the command failed\n"));
    }
    if command > 0 {
        let mut keep = [-1 as libc::c_int; 2];
        let mut kept = 0usize;
        for fd in [grafts, children].into_iter().flatten() {
            if let Some(slot) = keep.get_mut(kept) {
                *slot = fd;
                kept = kept.saturating_add(1);
            }
        }
        let keep = keep.get_mut(..kept).unwrap_or_default();
        keep.sort_unstable();
        close_inherited_fds(keep);
        SUPERVISED_PID.store(command, Ordering::Relaxed);
        STUB_PARENT.store(parent, Ordering::Relaxed);
        install_signal_forwarders();
        // The old parent-death signal (`SIGKILL`) holds until this call, so
        // the stub has a parent-death signal at each moment.
        // SAFETY: prctl(2) with integer arguments only.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) } != 0 {
            write_stderr_static(b"pent: prctl(PR_SET_PDEATHSIG) failed in the stub\n");
        }
        // A second guard, as in `ChildPlan::run`: when pent is already gone,
        // no parent-death signal comes after the call above.
        // SAFETY: getppid(2) has no preconditions.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        if unsafe { libc::getppid() } != parent {
            // SAFETY: kill(2) with integer arguments only; `command` is a
            // child of this process that nobody reaped.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { libc::kill(command, libc::SIGKILL) };
        }
        if let Some(ctl) = grafts {
            serve_grafts_for(ctl, command, Reap::WhileServing);
        }
        let status = wait_and_reap(command);
        end_orphans(children);
        exit_like(status);
    }
    if let Some(fd) = children {
        // The command keeps no descriptor of the stub.
        // SAFETY: close(2) on the descriptor that `become_subreaper` opened.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(fd) };
    }
    // SAFETY: prctl(2) with integer arguments only. `fork` clears the
    // parent-death signal, so the command sets it again.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_PDEATHSIG) failed\n"));
    }
    Ok(())
}
