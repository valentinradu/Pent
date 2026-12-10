//! The calls that the supervisor makes for the child: a connection or a
//! send from a socket of its own, or on the socket of the child.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant};

use super::pin::PinnedSocket;
use super::socket::{socket_kind, ChildSocket, FdFlags};

/// The time between two tries of a connection that the server cannot take
/// yet (its queue is full).
pub(super) const RETRY_PAUSE: Duration = Duration::from_millis(2);

/// Build a `sockaddr_un` for `path`.
///
/// Returns `ENAMETOOLONG` if the path does not fit in `sun_path`.
pub(super) fn sockaddr_un(path: &Path) -> Result<(libc::sockaddr_un, libc::socklen_t), i32> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: a zeroed `sockaddr_un` is a valid, empty address.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    // The last byte stays zero: `sun_path` holds a NUL-terminated string.
    if bytes.len() >= addr.sun_path.len() {
        return Err(libc::ENAMETOOLONG);
    }
    // The cast is exact: AF_UNIX is 1.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    }
    for (slot, byte) in addr.sun_path.iter_mut().zip(bytes) {
        // The cast only changes the sign of a byte above 127.
        #[allow(clippy::cast_possible_wrap)]
        {
            *slot = *byte as libc::c_char;
        }
    }
    let len = std::mem::size_of::<libc::sockaddr_un>();
    let len = libc::socklen_t::try_from(len).map_err(|_| libc::EINVAL)?;
    Ok((addr, len))
}

/// The error number of the last failed system call, or `EIO`. It only
/// reads `errno`, so it is async-signal-safe: the graft helper calls it
/// between `fork` and `exec`.
pub(crate) fn errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// Make a Unix socket of the kind `kind`, without blocking and
/// close-on-exec.
pub(super) fn make_socket(kind: libc::c_int) -> Result<OwnedFd, i32> {
    // SAFETY: socket(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            kind | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(errno());
    }
    // SAFETY: `fd` is a new, open descriptor that nothing else owns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Set or clear `O_NONBLOCK` on `sock`.
pub(crate) fn set_nonblock(sock: &OwnedFd, want: bool) -> Result<(), i32> {
    // SAFETY: fcntl(2) reads the flags of an open descriptor.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let flags = unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(errno());
    }
    let next = if want {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    // SAFETY: fcntl(2) with integer arguments on an open descriptor.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    if unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_SETFL, next) } < 0 {
        return Err(errno());
    }
    Ok(())
}

/// Connect `sock` to `addr`. The socket has `O_NONBLOCK`, so the call
/// returns at once. `nonblock` tells whether the socket of the child also
/// has it: a blocking socket of the child gets a retry until `limit`, a
/// non-blocking socket gets `EAGAIN` back.
pub(super) fn connect_once(
    sock: &OwnedFd,
    addr: *const libc::sockaddr,
    len: libc::socklen_t,
    nonblock: bool,
    limit: Duration,
) -> Result<(), i32> {
    let deadline = Instant::now() + limit;
    loop {
        // SAFETY: `addr` points to `len` readable bytes of an address and
        // `sock` is an open socket.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe { libc::connect(sock.as_raw_fd(), addr, len) };
        if ret == 0 {
            return Ok(());
        }
        match errno() {
            libc::EINTR => {}
            // The queue of the server is full. The kernel gives the same
            // error to a non-blocking socket, and makes a blocking socket
            // wait.
            libc::EAGAIN | libc::EINPROGRESS if !nonblock => {
                if Instant::now() >= deadline {
                    return Err(libc::ETIMEDOUT);
                }
                std::thread::sleep(RETRY_PAUSE);
            }
            e => return Err(e),
        }
    }
}

/// Make a socket of the same kind as the socket `fd` of the process `tid`,
/// connect it to the socket `target`, and return it.
///
/// # Errors
/// Returns the error number for the child: `EACCES` if the kind of the
/// socket of the child is not known, `ETIMEDOUT` if the server does not
/// take the connection within `limit`, or the error of `socket(2)` or
/// `connect(2)`.
pub(crate) fn connect_for_child(
    tid: u32,
    fd: RawFd,
    kind: Option<libc::c_int>,
    target: &PinnedSocket,
    flags: FdFlags,
    limit: Duration,
) -> Result<OwnedFd, i32> {
    // Without the kind of the socket of the child, a new socket would have
    // the wrong semantics. Refuse instead of guessing.
    let kind = kind.or_else(|| socket_kind(tid, fd)).ok_or(libc::EACCES)?;
    let (addr, len) = sockaddr_un(&target.proc_path())?;
    let sock = make_socket(kind)?;
    connect_once(
        &sock,
        std::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
        len,
        flags.nonblock,
        limit,
    )?;
    set_nonblock(&sock, flags.nonblock)?;
    Ok(sock)
}

/// Connect the socket of the child itself to the address `addr`, as the
/// child wrote it.
///
/// The supervisor uses this for an address that it must not hand to the
/// kernel through `CONTINUE` and that it cannot reach with a socket of
/// its own: an abstract name, which belongs to the network namespace of
/// the socket, and an address of another family, which includes the
/// `AF_UNSPEC` address that breaks the association of a datagram socket.
///
/// The call sets `O_NONBLOCK` on the socket of the child while it runs,
/// so that the wait ends at `limit`, and it puts the flag back after.
///
/// # Errors
/// Returns the error number for the child: the error of `connect(2)`, or
/// `ETIMEDOUT` when the server does not take the connection within
/// `limit`.
pub(crate) fn connect_child_socket(
    sock: &ChildSocket,
    addr: &[u8],
    flags: FdFlags,
    limit: Duration,
) -> Result<(), i32> {
    let len = libc::socklen_t::try_from(addr.len()).map_err(|_| libc::EINVAL)?;
    if !flags.nonblock {
        set_nonblock(&sock.fd, true)?;
    }
    let done = connect_once(
        &sock.fd,
        addr.as_ptr().cast::<libc::sockaddr>(),
        len,
        flags.nonblock,
        limit,
    );
    if !flags.nonblock {
        // The socket of the child keeps the flags that it had.
        set_nonblock(&sock.fd, false)?;
    }
    done
}

/// Send `payload` on the socket of the child itself, with no address.
///
/// The supervisor uses this for a send on a connected datagram socket of
/// the `AF_UNIX` family: the kernel would read the address of the message
/// again after a `CONTINUE`, and another thread could put one there.
///
/// # Errors
/// Returns the error number for the child: the error of `sendto(2)`, or
/// `ETIMEDOUT` when the peer does not take the message within `limit`.
pub(crate) fn send_on_child_socket(
    sock: &ChildSocket,
    payload: &[u8],
    flags: libc::c_int,
    fd_flags: FdFlags,
    limit: Duration,
) -> Result<usize, i32> {
    let nonblock = fd_flags.nonblock || flags & libc::MSG_DONTWAIT != 0;
    if !fd_flags.nonblock {
        set_nonblock(&sock.fd, true)?;
    }
    let done = send_once(
        &sock.fd,
        std::ptr::null(),
        0,
        payload,
        flags,
        nonblock,
        limit,
    );
    if !fd_flags.nonblock {
        // The socket of the child keeps the flags that it had.
        set_nonblock(&sock.fd, false)?;
    }
    done
}

/// Send `payload` to the address `addr` on the socket of the child
/// itself.
///
/// The supervisor uses this for an abstract name: the name belongs to the
/// network namespace of the socket, which only the socket of the child
/// reaches.
///
/// # Errors
/// Returns the error number for the child: the error of `sendto(2)`, or
/// `ETIMEDOUT` when the receiver does not take the message within
/// `limit`.
pub(crate) fn send_to_name_on_child_socket(
    sock: &ChildSocket,
    addr: &[u8],
    payload: &[u8],
    flags: libc::c_int,
    fd_flags: FdFlags,
    limit: Duration,
) -> Result<usize, i32> {
    let len = libc::socklen_t::try_from(addr.len()).map_err(|_| libc::EINVAL)?;
    let nonblock = fd_flags.nonblock || flags & libc::MSG_DONTWAIT != 0;
    if !fd_flags.nonblock {
        set_nonblock(&sock.fd, true)?;
    }
    let done = send_once(
        &sock.fd,
        addr.as_ptr().cast::<libc::sockaddr>(),
        len,
        payload,
        flags,
        nonblock,
        limit,
    );
    if !fd_flags.nonblock {
        // The socket of the child keeps the flags that it had.
        set_nonblock(&sock.fd, false)?;
    }
    done
}

/// Send `payload` to `path` from a socket of the same kind as the socket
/// `fd` of the process `tid`.
///
/// `flags` are the flags of the call of the child. The supervisor adds
/// `MSG_NOSIGNAL`: a closed socket must give an error, not a signal in
/// pent.
///
/// # Errors
/// Returns the error number for the child: `EACCES` if the kind of the
/// socket of the child is not known, `ETIMEDOUT` if the server does not
/// take the message within `limit`, or the error of `socket(2)` or
/// `sendto(2)`.
pub(crate) fn send_for_child(
    tid: u32,
    fd: RawFd,
    kind: Option<libc::c_int>,
    path: &Path,
    payload: &[u8],
    flags: libc::c_int,
    limit: Duration,
) -> Result<usize, i32> {
    // Without the kind of the socket of the child, a new socket would have
    // the wrong semantics. Refuse instead of guessing.
    let kind = kind.or_else(|| socket_kind(tid, fd)).ok_or(libc::EACCES)?;
    let (addr, len) = sockaddr_un(path)?;
    let sock = make_socket(kind)?;
    let nonblock = flags & libc::MSG_DONTWAIT != 0;
    send_once(
        &sock,
        std::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
        len,
        payload,
        flags,
        nonblock,
        limit,
    )
}

/// Send `payload` on `sock`. The socket has `O_NONBLOCK`, so the call
/// returns at once. `nonblock` tells whether the call of the child also
/// asked for it: a blocking call gets a retry until `limit`, a
/// non-blocking call gets `EAGAIN` back.
pub(super) fn send_once(
    sock: &OwnedFd,
    addr: *const libc::sockaddr,
    len: libc::socklen_t,
    payload: &[u8],
    flags: libc::c_int,
    nonblock: bool,
    limit: Duration,
) -> Result<usize, i32> {
    let deadline = Instant::now() + limit;
    loop {
        // SAFETY: `payload` has `payload.len()` readable bytes, and `addr`
        // is either null with `len` 0 or an address of `len` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let sent = unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                payload.as_ptr().cast::<libc::c_void>(),
                payload.len(),
                flags | libc::MSG_NOSIGNAL,
                addr,
                len,
            )
        };
        if sent >= 0 {
            return usize::try_from(sent).map_err(|_| libc::EIO);
        }
        match errno() {
            libc::EINTR => {}
            // The queue of the server is full. The kernel gives the same
            // error to a non-blocking call, and makes a blocking call
            // wait.
            libc::EAGAIN if !nonblock => {
                if Instant::now() >= deadline {
                    return Err(libc::ETIMEDOUT);
                }
                std::thread::sleep(RETRY_PAUSE);
            }
            e => return Err(e),
        }
    }
}
