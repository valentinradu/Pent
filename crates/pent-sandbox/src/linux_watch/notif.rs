//! The notifications of the seccomp listener: the ioctl numbers, the
//! answer to one notification, and the responses that send it.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// Build an ioctl request number (`_IOC`) for the seccomp magic `'!'`.
#[allow(clippy::cast_possible_truncation)]
pub(super) const fn seccomp_ioc(dir: u32, nr: u32, size: usize) -> libc::Ioctl {
    ((dir << 30) | ((size as u32) << 16) | (0x21 << 8) | nr) as libc::Ioctl
}

pub(super) const IOC_WRITE: u32 = 1;
pub(super) const IOC_READ_WRITE: u32 = 3;
pub(super) const NOTIF_RECV: libc::Ioctl = seccomp_ioc(
    IOC_READ_WRITE,
    0,
    std::mem::size_of::<libc::seccomp_notif>(),
);
pub(super) const NOTIF_SEND: libc::Ioctl = seccomp_ioc(
    IOC_READ_WRITE,
    1,
    std::mem::size_of::<libc::seccomp_notif_resp>(),
);
pub(super) const NOTIF_ID_VALID: libc::Ioctl =
    seccomp_ioc(IOC_WRITE, 2, std::mem::size_of::<u64>());
pub(super) const NOTIF_ADDFD: libc::Ioctl =
    seccomp_ioc(IOC_WRITE, 3, std::mem::size_of::<NotifAddfd>());
pub(super) const NOTIF_SET_FLAGS: libc::Ioctl =
    seccomp_ioc(IOC_WRITE, 4, std::mem::size_of::<u64>());
/// `SECCOMP_ADDFD_FLAG_SETFD`: the new descriptor takes the number in
/// `newfd`, as `dup2(2)` does.
pub(super) const ADDFD_FLAG_SETFD: u32 = 1;

/// `struct seccomp_notif_addfd` of the kernel.
///
/// The supervisor does not use `SECCOMP_ADDFD_FLAG_SEND`. That flag makes
/// the system call return the number of the new descriptor, and
/// `connect(2)` must return 0. Thus the supervisor adds the descriptor and
/// then answers. The child waits in the notification the whole time, so it
/// cannot see a half-finished step; a task that dies between the two steps
/// makes both of them fail with `ENOENT`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct NotifAddfd {
    /// The identifier of the notification.
    id: u64,
    /// `SECCOMP_ADDFD_FLAG_*`.
    flags: u32,
    /// The descriptor of the supervisor.
    srcfd: u32,
    /// The number that the descriptor takes in the child.
    newfd: u32,
    /// `O_CLOEXEC`, or 0.
    newfd_flags: u32,
}
/// `SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` (Linux 6.6): the kernel switches
/// directly between the task and the supervisor on one CPU.
pub(super) const NOTIF_FD_SYNC_WAKE_UP: libc::c_ulong = 1;
pub(super) const SECCOMP_GET_NOTIF_SIZES: libc::c_uint = 3;
/// The size of `struct sockaddr_un`.
pub(super) const SOCKADDR_UN_LEN: usize = std::mem::size_of::<libc::sockaddr_un>();

/// A buffer of `len` bytes with the alignment of `u64`.
pub(super) fn aligned_buffer(len: usize) -> Vec<u64> {
    vec![0u64; len.div_ceil(8).max(1)]
}

/// The answer to one notification.
pub(super) enum Answer {
    /// Let the kernel run the system call.
    Continue,
    /// Fail the call with this error number.
    Fail(i32),
    /// The supervisor did the work; the call returns this value.
    Return(i64),
    /// Put `fd` at the number `at` in the child and return the value 0, or
    /// fail with `error` when it is not 0.
    Give {
        /// The connected socket of the supervisor.
        fd: OwnedFd,
        /// The number that it takes in the child (the socket of the child).
        at: RawFd,
        /// The descriptor of the child was close-on-exec.
        cloexec: bool,
        /// The error number of the call after the hand-over: 0, or
        /// `EINPROGRESS` for a TCP connection that is not complete yet.
        error: i32,
    },
    /// A worker thread answers the notification later (a blocking
    /// connection to the host that is not complete yet).
    Deferred,
}

impl Answer {
    /// The answer for a connection that the supervisor made for the
    /// socket `at` of the child: the hand-over of the socket, or the error.
    pub(super) fn connected(made: Result<OwnedFd, i32>, at: RawFd, cloexec: bool) -> Self {
        match made {
            Ok(fd) => Self::Give {
                fd,
                at,
                cloexec,
                error: 0,
            },
            Err(err) => Self::Fail(err),
        }
    }
}

/// Put the descriptor `fd` of the supervisor at the number `at` in the
/// child of the notification `id`.
///
/// # Errors
/// Returns the error number of the ioctl. `ENOENT` means that the task
/// died; the answer then fails too, and the child needs none.
pub(super) fn add_fd(
    listener: &OwnedFd,
    id: u64,
    fd: &OwnedFd,
    at: RawFd,
    cloexec: bool,
) -> Result<(), i32> {
    let req = NotifAddfd {
        id,
        flags: ADDFD_FLAG_SETFD,
        srcfd: u32::try_from(fd.as_raw_fd()).map_err(|_| libc::EBADF)?,
        newfd: u32::try_from(at).map_err(|_| libc::EBADF)?,
        // The flag value is positive and small.
        #[allow(clippy::cast_sign_loss)]
        newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
    };
    // SAFETY: the ioctl reads one `struct seccomp_notif_addfd`, and `req`
    // lives until the call returns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe { libc::ioctl(listener.as_raw_fd(), NOTIF_ADDFD, &raw const req) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    Ok(())
}

/// Return true if the notification `id` of `listener` still waits: its
/// task runs and has not been answered.
pub(super) fn notif_id_valid(listener: &OwnedFd, id: u64) -> bool {
    // SAFETY: the ioctl reads one u64.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { libc::ioctl(listener.as_raw_fd(), NOTIF_ID_VALID, &raw const id) == 0 }
}

/// The response that fails the call with `err`.
pub(super) const fn fail_resp(id: u64, err: i32) -> libc::seccomp_notif_resp {
    libc::seccomp_notif_resp {
        id,
        val: 0,
        error: -err,
        flags: 0,
    }
}

/// Put `fd` at the number `at` in the child, and return the response: the
/// call returns 0, or fails with `error` when it is not 0 (`EINPROGRESS`).
///
/// The child keeps its descriptor number, so `connect(2)` returns and the
/// program goes on with a connected socket.
pub(super) fn give_resp(
    listener: &OwnedFd,
    id: u64,
    fd: &OwnedFd,
    at: RawFd,
    cloexec: bool,
    error: i32,
) -> libc::seccomp_notif_resp {
    let error = match add_fd(listener, id, fd, at, cloexec) {
        Ok(()) => error,
        Err(e) => e,
    };
    fail_resp(id, error)
}

/// Send the response `resp` through the buffer `buf` (the kernel size of
/// `struct seccomp_notif_resp` or more).
///
/// # Errors
/// Returns the OS error of the ioctl. `ENOENT` (the task died) is not an
/// error: the child needs no answer.
pub(super) fn send_resp(
    listener: &OwnedFd,
    buf: &mut [u64],
    resp: libc::seccomp_notif_resp,
) -> std::io::Result<()> {
    buf.fill(0);
    if buf.len().saturating_mul(8) < std::mem::size_of::<libc::seccomp_notif_resp>() {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: the buffer is aligned for u64 and at least as large as
    // `struct seccomp_notif_resp` (checked above).
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe { std::ptr::write(buf.as_mut_ptr().cast::<libc::seccomp_notif_resp>(), resp) };
    // SAFETY: the buffer holds a valid response; the kernel reads it.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe { libc::ioctl(listener.as_raw_fd(), NOTIF_SEND, buf.as_mut_ptr()) };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(err);
        }
    }
    Ok(())
}
