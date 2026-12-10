//! The start of the recorder: the filter in the child, the hand-over of
//! the listener to the parent, and the supervisor thread.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::mpsc;

use pent_rules::WatchEvent;

use super::filter::{native_filter, SECCOMP_SET_MODE_FILTER};
use super::supervisor::Supervisor;
use crate::SandboxError;

/// The data that the `pre_exec` hook needs to install the recorder.
#[derive(Clone)]
pub(crate) struct RecorderChild {
    filter: Vec<libc::sock_filter>,
    /// The socket end of the child. The child sends the listener on it.
    sock: RawFd,
}

impl RecorderChild {
    /// Install the recorder filter, give the listener to the parent, and
    /// close the copy of the child.
    ///
    /// The child does **not** pass the listener with `SCM_RIGHTS`. The
    /// filter traps `sendmsg(2)` for the control of the Unix sockets, and
    /// the supervisor cannot answer a notification before it holds the
    /// listener, so such a send would wait forever. Instead:
    ///
    /// 1. The child sends a pidfd of itself, while no filter traps the
    ///    call.
    /// 2. It installs the filter and writes the number of the listener
    ///    with `write(2)`, which the filter does not trap.
    /// 3. It waits for one byte: the parent took the listener with
    ///    `pidfd_getfd(2)`. The number of the listener must stay valid
    ///    until then, so the child closes it only after the answer.
    ///
    /// # Safety
    /// Call this only in a `pre_exec` hook, after `PR_SET_NO_NEW_PRIVS`. The
    /// function uses only raw system calls on data that the parent prepared.
    ///
    /// # Errors
    /// Returns the OS error if the kernel refuses the filter or a step of
    /// the hand-over fails.
    pub(crate) unsafe fn install_in_child(&self) -> std::io::Result<()> {
        // SAFETY: the `pre_exec` hook runs in a new process of pent.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let pidfd = unsafe { crate::linux_fdpass::self_pidfd() }?;
        // SAFETY: `pidfd` and `self.sock` are open file descriptors.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let sent = unsafe { crate::linux_fdpass::send_fds(self.sock, &[pidfd]) };
        // SAFETY: the parent holds its own copy of the pidfd now.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe { libc::close(pidfd) };
        sent?;
        let len = libc::c_ushort::try_from(self.filter.len())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let prog = libc::sock_fprog {
            len,
            filter: self.filter.as_ptr().cast_mut(),
        };
        // SAFETY: `prog` points to a valid BPF program that lives until the
        // call returns. NO_NEW_PRIVS is set (see the caller).
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
                std::ptr::addr_of!(prog),
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::c_int::try_from(ret)
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EBADF))?;
        // SAFETY: `self.sock` is an open file descriptor, and `write(2)`
        // and `read(2)` are not in the filter.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let done = unsafe {
            crate::linux_fdpass::write_all(self.sock, &fd.to_ne_bytes()).and_then(|()| {
                let mut ack = [0u8; 1];
                crate::linux_fdpass::read_message(self.sock, &mut ack)
            })
        };
        // SAFETY: close the copies of this process; the parent has the
        // listener now, and `exec` does not need the socket.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            libc::close(fd);
            libc::close(self.sock);
        }
        match done {
            Ok(true) => Ok(()),
            // The parent went away before it took the listener.
            Ok(false) => Err(std::io::Error::from_raw_os_error(libc::EPIPE)),
            Err(e) => Err(e),
        }
    }
}

// ── The parent side ─────────────────────────────────────────────────────────

/// The recorder before the spawn: the data for the child and the event
/// channel.
pub(crate) struct RecorderSetup {
    /// The data for the `pre_exec` hook.
    pub(crate) child: RecorderChild,
    child_sock: OwnedFd,
    events: mpsc::Receiver<WatchEvent>,
    /// A sender of the same channel, for the FUSE server.
    sender: mpsc::Sender<WatchEvent>,
}

impl RecorderSetup {
    /// A sender of the event channel. The channel closes when the
    /// recorder and each sender end.
    pub(crate) fn sender(&self) -> mpsc::Sender<WatchEvent> {
        self.sender.clone()
    }

    /// Close the parent copy of the socket end of the child, and return the
    /// event channel. Call this after `spawn`.
    pub(crate) fn into_events(self) -> mpsc::Receiver<WatchEvent> {
        drop(self.child_sock);
        self.events
    }
}

/// The setup of the recorder for one spawn.
pub(crate) struct RecorderPlan {
    /// The control of `connect(2)` to a Unix socket.
    pub(crate) unix: crate::linux_unixconn::UnixControl,
    /// The control of a TCP connection to the loopback of the host.
    pub(crate) loopback: crate::linux_loopback::LoopbackControl,
    /// The decider of a Unix socket or a port that the lists do not hold.
    pub(crate) decider: Option<std::sync::Arc<dyn crate::AccessDecider>>,
}

/// Start the supervisor thread of the recorder.
///
/// # Errors
/// Returns `SandboxUnavailable` on a CPU architecture without a recorder, or
/// `SpawnFailed` if the socket pair or the thread cannot be created.
pub(crate) fn start_recorder(plan: RecorderPlan) -> Result<RecorderSetup, SandboxError> {
    let filter = native_filter()?;
    let (parent_sock, child_sock) = crate::linux_fdpass::seqpacket_pair()?;
    let (tx, rx) = mpsc::channel();
    let sender = tx.clone();
    std::thread::Builder::new()
        .name("pent-recorder".to_string())
        .spawn(move || supervise(&parent_sock, plan, &tx))
        .map_err(SandboxError::SpawnFailed)?;
    Ok(RecorderSetup {
        child: RecorderChild {
            filter,
            sock: child_sock.as_raw_fd(),
        },
        child_sock,
        events: rx,
        sender,
    })
}

/// The body of the supervisor thread.
pub(super) fn supervise(sock: &OwnedFd, plan: RecorderPlan, tx: &mpsc::Sender<WatchEvent>) {
    let listener = match take_listener(sock) {
        Ok(Some(listener)) => listener,
        Ok(None) => return,
        Err(e) => {
            // The listener closes with the socket. Then the recorded system
            // calls of the child fail with ENOSYS and the spawn fails.
            tracing::warn!("the recorder did not get the seccomp listener: {e}");
            return;
        }
    };
    Supervisor::new(listener, plan).run(tx);
}

/// Take the seccomp listener of the child (see
/// [`RecorderChild::install_in_child`]). Returns `Ok(None)` when the child
/// died before the hand-over.
///
/// # Errors
/// Returns the OS error of a step of the hand-over.
pub(super) fn take_listener(sock: &OwnedFd) -> std::io::Result<Option<OwnedFd>> {
    let Some(fds) = crate::linux_fdpass::recv_fds(sock)? else {
        return Ok(None);
    };
    // The child sends exactly one descriptor. `recv_fds` checks that the
    // count byte matches, so more than one is not possible from the hook;
    // take the first and close the rest.
    let Some(pidfd) = fds.into_iter().next() else {
        return Ok(None);
    };
    let mut number = [0u8; std::mem::size_of::<RawFd>()];
    // SAFETY: the socket of the parent is open.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if !unsafe { crate::linux_fdpass::read_message(sock.as_raw_fd(), &mut number) }? {
        return Ok(None);
    }
    let listener = crate::linux_fdpass::take_remote_fd(&pidfd, RawFd::from_ne_bytes(number))?;
    // The child waits for this byte before it closes the listener.
    // SAFETY: the socket of the parent is open.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { crate::linux_fdpass::write_all(sock.as_raw_fd(), &[1u8]) }?;
    Ok(Some(listener))
}
