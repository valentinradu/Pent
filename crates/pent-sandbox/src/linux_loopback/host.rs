//! The connection that the supervisor makes on the network of the host,
//! and its hand-over with the flags of the socket of the child.

use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::linux_unixconn::{errno, set_nonblock, FdFlags};

/// A connection that the supervisor made on the network of the host.
pub(crate) struct HostConnection {
    /// The socket of the supervisor.
    pub(crate) fd: OwnedFd,
    /// The connection is not complete yet: the child gets `EINPROGRESS`, as
    /// the kernel gives it for a non-blocking socket.
    pub(crate) in_progress: bool,
}

/// Start a TCP connection to `addr` on the network of the host, with a new
/// non-blocking socket. The call does not wait: a connection that does not
/// complete at once comes back with `in_progress`.
///
/// # Errors
/// Returns the error number for the child: the error of `socket(2)` or of
/// `connect(2)` (for example `ECONNREFUSED`).
pub(crate) fn start_on_host(addr: SocketAddr) -> Result<HostConnection, i32> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    // SAFETY: socket(2) with integer arguments only.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let raw = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(errno());
    }
    // SAFETY: `raw` is a new, open descriptor that nothing else owns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let (storage, len) = sockaddr_of(addr)?;
    // SAFETY: `storage` holds an address of `len` bytes, and `fd` is an
    // open socket.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            std::ptr::from_ref(&storage).cast::<libc::sockaddr>(),
            len,
        )
    };
    let in_progress = if ret == 0 {
        false
    } else {
        match errno() {
            // A signal does not stop a connection of a non-blocking socket:
            // the kernel goes on with it.
            libc::EINPROGRESS | libc::EINTR => true,
            e => return Err(e),
        }
    };
    Ok(HostConnection { fd, in_progress })
}

/// Give a connection from [`start_on_host`] the flags of the socket of the
/// child.
///
/// A non-blocking socket of the child gets the socket at once, also when
/// the connection is still in progress. For a blocking socket of the child
/// the function waits until the connection completes, or until `limit`.
/// This wait can be long, so the supervisor runs it on a thread of its own
/// (see `Supervisor::give_host_connection` in
/// `linux_watch/host_loopback.rs`).
///
/// # Errors
/// Returns the error number for the child: the error of the connection, or
/// `ETIMEDOUT` when it does not complete within `limit`.
pub(crate) fn finish_on_host(
    conn: HostConnection,
    flags: FdFlags,
    limit: Duration,
) -> Result<HostConnection, i32> {
    if conn.in_progress && !flags.nonblock {
        wait_connected(&conn.fd, limit)?;
    }
    set_nonblock(&conn.fd, flags.nonblock)?;
    Ok(HostConnection {
        fd: conn.fd,
        in_progress: conn.in_progress && flags.nonblock,
    })
}

/// Connect a new TCP socket to `addr` on the network of the host, with the
/// flags of the socket of the child ([`start_on_host`], then
/// [`finish_on_host`]).
#[cfg(test)]
pub(super) fn connect_on_host(
    addr: SocketAddr,
    flags: FdFlags,
    limit: Duration,
) -> Result<HostConnection, i32> {
    finish_on_host(start_on_host(addr)?, flags, limit)
}

/// Build the `sockaddr` of `addr`.
pub(super) fn sockaddr_of(
    addr: SocketAddr,
) -> Result<(libc::sockaddr_storage, libc::socklen_t), i32> {
    // SAFETY: a zeroed `sockaddr_storage` is a valid, empty address.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: a zeroed `sockaddr_in` is a valid, empty address.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            // The cast is exact: AF_INET is 2.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                sin.sin_family = libc::AF_INET as libc::sa_family_t;
            }
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            // SAFETY: `sockaddr_storage` is larger than `sockaddr_in` and
            // has a stricter alignment.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                std::ptr::write(
                    std::ptr::from_mut(&mut storage).cast::<libc::sockaddr_in>(),
                    sin,
                );
            };
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v6) => {
            // SAFETY: a zeroed `sockaddr_in6` is a valid, empty address.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            // The cast is exact: AF_INET6 is 10.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            }
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            // SAFETY: `sockaddr_storage` is larger than `sockaddr_in6` and
            // has a stricter alignment.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe {
                std::ptr::write(
                    std::ptr::from_mut(&mut storage).cast::<libc::sockaddr_in6>(),
                    sin6,
                );
            };
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    let len = libc::socklen_t::try_from(len).map_err(|_| libc::EINVAL)?;
    Ok((storage, len))
}

/// Wait until the connection of `fd` completes, and return its result.
///
/// # Errors
/// Returns `ETIMEDOUT` after `limit`, or the error of the connection
/// (`SO_ERROR`).
pub(super) fn wait_connected(fd: &OwnedFd, limit: Duration) -> Result<(), i32> {
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(libc::ETIMEDOUT);
        }
        let timeout = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(libc::c_int::MAX);
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `pfd` is one valid pollfd.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe { libc::poll(&raw mut pfd, 1, timeout) };
        if ret < 0 {
            match errno() {
                libc::EINTR => continue,
                e => return Err(e),
            }
        }
        if ret > 0 {
            break;
        }
    }
    let mut error: libc::c_int = 0;
    let mut len =
        libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).map_err(|_| libc::EINVAL)?;
    // SAFETY: the kernel writes one `c_int` into `error` and the length into
    // `len`; both live until the call returns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            std::ptr::from_mut(&mut error).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if ret != 0 {
        return Err(errno());
    }
    if error != 0 {
        return Err(error);
    }
    Ok(())
}
