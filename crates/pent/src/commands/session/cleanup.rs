//! The cleanup of one child session of `pent run`: it ends the child when
//! the session ends early.

use std::time::Duration;

use super::send_signal;

/// The time that the child has to end after the request of
/// [`SessionCleanup`], before pent sends `SIGKILL`.
const END_GRACE: Duration = Duration::from_secs(2);

/// Stops the child when the session ends early.
///
/// Call [`SessionCleanup::finish`] after the child exits. If the value drops
/// before `finish` (for example on an error or during a panic), the drop
/// ends the child: it asks the child to end (`pent_sandbox::request_end`),
/// and it sends `SIGKILL` only when the child is still there after
/// [`END_GRACE`]. The request lets the stub of the sandbox kill the command
/// and end its orphans before it exits; a `SIGKILL` at once would end the
/// stub first, and the orphans would live on.
pub(crate) struct SessionCleanup {
    /// The child PID while the child can still run.
    running_child: Option<u32>,
    /// A pidfd of the child: it becomes readable when the child exits.
    /// `None` when the kernel gives none.
    pidfd: Option<std::os::fd::OwnedFd>,
    /// The time between the request and the `SIGKILL`.
    grace: Duration,
}

impl SessionCleanup {
    /// Track the child `child_pid`. Call it before anything can reap the
    /// child, so that the pidfd names the child.
    pub fn new(child_pid: u32) -> Self {
        Self::with_grace(child_pid, END_GRACE)
    }

    /// Track the child `child_pid`, with `grace` between the request and
    /// the `SIGKILL`.
    pub(super) fn with_grace(child_pid: u32, grace: Duration) -> Self {
        Self {
            running_child: Some(child_pid),
            pidfd: open_pidfd(child_pid),
            grace,
        }
    }

    /// Mark the child as exited.
    pub fn finish(mut self) {
        self.running_child = None;
    }
}

impl Drop for SessionCleanup {
    fn drop(&mut self) {
        let Some(pid) = self.running_child.take() else {
            return;
        };
        if let Err(error) = pent_sandbox::request_end(pid) {
            // ESRCH: the child is already gone.
            tracing::debug!(pid, %error, "could not ask the child to end");
        }
        if !exits_within(self.pidfd.as_ref(), pid, self.grace) {
            send_signal(pid, libc::SIGKILL);
        }
    }
}

/// A pidfd of the process `pid`, or `None` when the kernel gives none.
fn open_pidfd(pid: u32) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    let pid = libc::pid_t::try_from(pid).ok()?;
    // SAFETY: pidfd_open(2) takes integers.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    let fd = libc::c_int::try_from(fd).ok().filter(|fd| *fd >= 0)?;
    // SAFETY: pidfd_open(2) gave a new descriptor that nothing else owns.
    Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Whether the child `pid` exits (also as a zombie) within `limit`.
fn exits_within(pidfd: Option<&std::os::fd::OwnedFd>, pid: u32, limit: Duration) -> bool {
    use std::os::fd::AsRawFd as _;
    let deadline = std::time::Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match pidfd {
            Some(fd) => {
                let mut poll = libc::pollfd {
                    fd: fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // Round up, so that the wait is never shorter than `limit`.
                let ms = libc::c_int::try_from(left.as_nanos().div_ceil(1_000_000))
                    .unwrap_or(libc::c_int::MAX);
                // SAFETY: `poll` is one valid entry.
                let n = unsafe { libc::poll(&raw mut poll, 1, ms) };
                if n > 0 {
                    return true;
                }
                let failed = n < 0
                    && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted;
                if failed || std::time::Instant::now() >= deadline {
                    return false;
                }
            }
            None => {
                // Without a pidfd a zombie still answers, so the wait can
                // take all of `limit`; the `SIGKILL` then does no harm.
                let Ok(raw) = libc::pid_t::try_from(pid) else {
                    return true;
                };
                // SAFETY: kill(2) with signal 0 only asks whether the
                // process is there.
                if unsafe { libc::kill(raw, 0) } != 0 {
                    return true;
                }
                if left.is_zero() {
                    return false;
                }
                std::thread::sleep(left.min(Duration::from_millis(50)));
            }
        }
    }
}
