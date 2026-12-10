//! The two supervisors of the PID namespace. The `pre_exec` hook forks
//! twice, so the command is never PID 1 ([`fork_pid_namespace`]).

use super::raw::{close_inherited_fds, exit_like, last_err, read_all_fd, write_all_fd};
use super::supervisor::{serve_grafts_for, wait_and_reap, Reap};

/// The supervisor that stays in the old PID namespace. It is the direct
/// child of pent, so its status is the status that pent reports.
///
/// PID 1 of the new namespace cannot end itself with a signal (the kernel
/// drops a signal with the default action for the init of a namespace), so
/// it sends the wait status of the command through `status_fd`, and this
/// supervisor ends itself with that status.
///
/// Async-signal-safe; it never returns.
fn supervise_outer(init: libc::pid_t, status_fd: libc::c_int, grafts: Option<libc::c_int>) -> ! {
    if let Some(ctl) = grafts {
        // PID 1 of the namespace is the one child of this supervisor: the
        // orphans of the session go to PID 1, so no zombie stays here.
        serve_grafts_for(ctl, init, Reap::OnlyAtEnd);
    }
    let status = wait_and_reap(init);
    let mut buf = [0u8; 4];
    if read_all_fd(status_fd, &mut buf) == buf.len() {
        exit_like(libc::c_int::from_ne_bytes(buf));
    }
    exit_like(status)
}

/// The supervisor that is PID 1 of the new PID namespace. It reaps the
/// orphans of the session. When it exits, the kernel ends every other
/// process of the namespace.
///
/// Async-signal-safe; it never returns.
fn supervise_init(command: libc::pid_t, status_fd: libc::c_int) -> ! {
    let status = wait_and_reap(command);
    // The outer supervisor needs the real status; see `supervise_outer`.
    // Nothing can answer a failure here, and the exit code below still
    // carries the reason.
    let _ = write_all_fd(status_fd, &status.to_ne_bytes());
    exit_like(status)
}

/// Make the two supervisors of the new PID namespace. Only the command
/// returns from this function; each supervisor ends its process.
///
/// `unshare(CLONE_NEWPID)` does not move the caller, so the first child of
/// the caller is PID 1 of the new namespace. The command must not be that
/// PID 1: the kernel drops each signal that has the default action for the
/// init of a namespace, so `kill` and the terminal could not stop the
/// command. Thus pent forks twice:
///
/// 1. the stub, in the old namespace: it is the direct child of pent, and
///    it passes the status and the signals of PID 1. With FUSE areas it is
///    also the graft helper (`grafts`);
/// 2. PID 1 of the new namespace: it reaps the orphans of the session and
///    passes the status and the signals of the command;
/// 3. the command, PID 2.
///
/// Each step gets `PR_SET_PDEATHSIG`, so the whole namespace ends when pent
/// ends. Async-signal-safe.
///
/// # Errors
/// Returns the OS error of `pipe2(2)`, of `fork(2)` or of `prctl(2)`.
pub(super) fn fork_pid_namespace(grafts: Option<libc::c_int>) -> std::io::Result<()> {
    // The pipe that carries the wait status of the command from PID 1 of
    // the namespace to the stub; see `supervise_outer`.
    let mut pipe_fds = [-1 as libc::c_int; 2];
    // SAFETY: pipe2(2) writes two descriptors into a valid array.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(last_err(b"pent: the status pipe of the sandbox failed\n"));
    }
    let (read_fd, write_fd) = (pipe_fds[0], pipe_fds[1]);
    // SAFETY: fork(2) has no preconditions. The child uses only
    // async-signal-safe calls.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let init = unsafe { libc::fork() };
    if init < 0 {
        return Err(last_err(b"pent: fork for the PID namespace failed\n"));
    }
    if init > 0 {
        // The stub is also the graft helper; see `linux_graft.rs`.
        match grafts {
            Some(ctl) => close_inherited_fds(&[read_fd.min(ctl), read_fd.max(ctl)]),
            None => close_inherited_fds(&[read_fd]),
        }
        supervise_outer(init, read_fd, grafts);
    }
    // SAFETY: prctl(2) with integer arguments only. `fork` clears the
    // parent-death signal, so each step sets it again.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_PDEATHSIG) failed\n"));
    }
    // SAFETY: as above.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let command = unsafe { libc::fork() };
    if command < 0 {
        return Err(last_err(b"pent: fork of the command failed\n"));
    }
    if command > 0 {
        close_inherited_fds(&[write_fd]);
        supervise_init(command, write_fd);
    }
    // The command keeps no end of the status pipe.
    // SAFETY: close(2) on descriptors that `pipe2` made.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        libc::close(read_fd);
        libc::close(write_fd);
    }
    // SAFETY: prctl(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(last_err(b"pent: prctl(PR_SET_PDEATHSIG) failed\n"));
    }
    Ok(())
}
