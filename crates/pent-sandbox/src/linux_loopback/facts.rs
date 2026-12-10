//! What the supervisor reads of a `connect(2)` before it acts: the facts
//! of the socket of the child, and the address of the call.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::AsRawFd;

/// The longest address that the supervisor reads: `struct sockaddr_in6`.
pub(crate) const SOCKADDR_INET_LEN: usize = std::mem::size_of::<libc::sockaddr_in6>();

/// The shortest `sockaddr_in6` that the kernel takes (`SIN6_LEN_RFC2133`:
/// no `sin6_scope_id`).
pub(super) const SOCKADDR_IN6_MIN_LEN: usize = 24;

/// The TCP state `TCP_CLOSE` of `struct tcp_info`: a socket that is not
/// connecting and not connected.
pub(super) const TCP_CLOSE: u8 = 7;

/// What the supervisor reads from the socket of the child before it acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SocketFacts {
    /// The protocol is `IPPROTO_TCP` (not MPTCP, not SCTP).
    pub(crate) tcp: bool,
    /// The socket is new: its TCP state is `TCP_CLOSE`.
    pub(crate) fresh: bool,
    /// The socket has `IPV6_V6ONLY`.
    pub(crate) v6only: bool,
}

impl SocketFacts {
    /// Read the facts of the socket `fd` of the family `domain`. Return
    /// `None` when a read fails; the supervisor then lets the call run.
    pub(crate) fn of(fd: std::os::fd::BorrowedFd<'_>, domain: libc::c_int) -> Option<Self> {
        let protocol = int_opt(fd, libc::SOL_SOCKET, libc::SO_PROTOCOL)?;
        // The first byte of `struct tcp_info` is the state. The kernel
        // copies as many bytes as the buffer holds.
        let mut info = [0u8; 8];
        let mut len = libc::socklen_t::try_from(info.len()).ok()?;
        // SAFETY: the kernel writes at most `len` bytes into `info` and the
        // length into `len`; both live until the call returns.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let ret = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr().cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        let state = if ret == 0 {
            info.first().copied()
        } else {
            None
        };
        let v6only = domain == libc::AF_INET6
            && int_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY).is_some_and(|v| v != 0);
        Some(Self {
            tcp: protocol == libc::IPPROTO_TCP,
            fresh: state? == TCP_CLOSE,
            v6only,
        })
    }

    /// Return true if the supervisor may make the connection to `dest`
    /// itself. Else the kernel gives its own answer.
    pub(crate) fn takes(self, dest: SocketAddr) -> bool {
        let mapped = matches!(dest, SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some());
        self.tcp && self.fresh && !(self.v6only && mapped)
    }
}

/// Read the integer socket option `name` at `level`.
pub(super) fn int_opt(
    fd: std::os::fd::BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).ok()?;
    // SAFETY: the kernel writes one `c_int` into `value` and the length into
    // `len`; both live until the call returns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            name,
            std::ptr::from_mut(&mut value).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    (ret == 0).then_some(value)
}

/// Parse the bytes of an address for a socket of the family `domain`.
///
/// Returns `None` for an address of another family and for an address that
/// is too short. The kernel gives its own error for these, so the
/// supervisor lets the call run.
pub(crate) fn parse_inet(bytes: &[u8], domain: libc::c_int) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes(bytes.get(..2)?.try_into().ok()?);
    if libc::c_int::from(family) != domain {
        return None;
    }
    let port = u16::from_be_bytes(bytes.get(2..4)?.try_into().ok()?);
    match domain {
        libc::AF_INET => {
            if bytes.len() < std::mem::size_of::<libc::sockaddr_in>() {
                return None;
            }
            let octets: [u8; 4] = bytes.get(4..8)?.try_into().ok()?;
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        libc::AF_INET6 => {
            if bytes.len() < SOCKADDR_IN6_MIN_LEN {
                return None;
            }
            let flowinfo = u32::from_ne_bytes(bytes.get(4..8)?.try_into().ok()?);
            let octets: [u8; 16] = bytes.get(8..24)?.try_into().ok()?;
            let scope = bytes
                .get(24..28)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map_or(0, u32::from_ne_bytes);
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                flowinfo,
                scope,
            )))
        }
        _ => None,
    }
}
