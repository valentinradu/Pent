//! The loopback of the host on Linux.
//!
//! With its own network namespace, the child has its own loopback. A
//! `connect(2)` to `127.0.0.1:5432` in the child reaches the loopback of the
//! sandbox, not a database on the loopback of the host. The profile opens
//! such a port with `[network] localhost = [5432]`
//! ([`crate::SandboxConfig::localhost`]).
//!
//! The supervisor already traps each `connect(2)` for the control of the
//! Unix sockets ([`crate::linux_unixconn`]). For a TCP socket of the child
//! (`AF_INET` or `AF_INET6`, `SOCK_STREAM`) with a loopback address, it
//! decides in this order:
//!
//! 1. The child listens on the port in its own namespace: the call runs as
//!    it is, and the connection stays in the sandbox. A program that starts
//!    its own server and connects to it needs no rule. The supervisor reads
//!    the listening sockets from `/proc/<tid>/net/tcp` and `tcp6`, which
//!    show the namespace of the child.
//! 2. The policy opens the port: the supervisor connects a socket of its
//!    own on the network of the host, and gives it to the child with
//!    `SECCOMP_IOCTL_NOTIF_ADDFD` at the descriptor number of the child.
//! 3. Else the call runs as it is, in the namespace of the child. Nothing
//!    listens there on the port, so the child gets `ECONNREFUSED`. In the
//!    blocked network mode the namespace has no loopback at all (pent
//!    brings up `lo` only for the proxy and localhost modes), so the child
//!    gets `ENETUNREACH`, and a server that the program itself starts does
//!    not work either. Step 2 still works there.
//!
//! Before step 1 the supervisor reads the socket of the child itself. It
//! acts only on a new TCP socket (`IPPROTO_TCP`, state `TCP_CLOSE`): a
//! second `connect(2)` on a socket that is connecting or connected must get
//! the answer of the kernel (`EALREADY`, `EISCONN`), and a socket of
//! another stream protocol (MPTCP) must keep its protocol. A socket with
//! `IPV6_V6ONLY` that connects to an IPv4-mapped address also keeps the
//! answer of the kernel. The connections to the listeners of pent in the
//! namespace of the child (the proxy and the DNS server) stay there with no
//! look at the tables.
//!
//! The supervisor reads the address one time and connects to that copy, so
//! another thread of the child cannot change the target of a connection to
//! the host. A `CONTINUE` lets the kernel read the address again, but the
//! kernel then connects in the namespace of the child, which reaches
//! nothing outside the sandbox.
//!
//! # What the new descriptor cannot keep
//!
//! The same limits as for a Unix socket apply (see
//! [`crate::linux_unixconn`]): the socket options and a `bind(2)` that the
//! child made before the `connect(2)` are lost, and a blocking connection
//! stops after [`crate::linux_unixconn::CONNECT_LIMIT`] with `ETIMEDOUT`. A
//! non-blocking socket keeps its timing: the child gets `EINPROGRESS` and
//! the socket of the supervisor, which finishes the connection.
//!
//! # What stays open
//!
//! - The check of step 1 and the `connect(2)` of the child are two steps. A
//!   program that connects to its own server before the server listens
//!   reaches the port of the host instead, when the policy opens the port.
//!   Without a rule for the port, it gets the answer of step 3 as before.
//! - Only TCP goes to the host. A UDP socket stays in the namespace of the
//!   child.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use pent_rules::Outcome;

use crate::linux_unixconn::{errno, set_nonblock, FdFlags};
use pent_rules::LocalhostPorts;

/// The longest address that the supervisor reads: `struct sockaddr_in6`.
pub(crate) const SOCKADDR_INET_LEN: usize = std::mem::size_of::<libc::sockaddr_in6>();

/// The shortest `sockaddr_in6` that the kernel takes (`SIN6_LEN_RFC2133`:
/// no `sin6_scope_id`).
const SOCKADDR_IN6_MIN_LEN: usize = 24;

/// The state `TCP_LISTEN` in `/proc/<pid>/net/tcp`.
const TCP_LISTEN: &str = "0A";

/// Where the loopback of the child is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoopbackControl {
    /// The child uses the network namespace of the host
    /// (`--network unrestricted`), so its loopback is the loopback of the
    /// host. The supervisor does nothing.
    Shared,
    /// The child has its own network namespace.
    Private {
        /// The ports of the host that are open.
        ports: LocalhostPorts,
        /// The listeners that pent makes in the namespace of the child (the
        /// proxy and the DNS server). A connection to one of them stays in
        /// the namespace, and the supervisor reads no table for it.
        pent: Vec<SocketAddr>,
    },
}

impl LoopbackControl {
    /// Return true if the control can change a call: the child has its own
    /// namespace and the policy opens at least one port.
    pub(crate) fn is_active(&self) -> bool {
        matches!(self, Self::Private { ports, .. } if !ports.is_empty())
    }
}

/// The TCP state `TCP_CLOSE` of `struct tcp_info`: a socket that is not
/// connecting and not connected.
const TCP_CLOSE: u8 = 7;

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
fn int_opt(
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

/// What the policy says about one port of the host, before the supervisor
/// looks at the sockets of the child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortPolicy {
    /// The policy opens the port.
    Open,
    /// The policy does not open the port.
    Closed,
}

impl PortPolicy {
    /// The policy of `port` under `ports`.
    pub(crate) fn of(ports: &LocalhostPorts, port: u16) -> Self {
        if ports.permits(port) {
            Self::Open
        } else {
            Self::Closed
        }
    }
}

/// What the supervisor does with a TCP connection to the loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopbackDecision {
    /// The child listens on the port: the call runs in its namespace, and
    /// the supervisor makes no event.
    Child,
    /// The supervisor connects to the port of the host.
    Host,
    /// The policy does not open the port: the call runs in the namespace of
    /// the child, where nothing listens.
    Refuse,
}

impl LoopbackDecision {
    /// The outcome of the decision for the event, or `None` when
    /// the decision makes no event.
    pub(crate) const fn outcome(self) -> Option<Outcome> {
        match self {
            Self::Child => None,
            Self::Host => Some(Outcome::Allowed),
            Self::Refuse => Some(Outcome::Denied),
        }
    }
}

/// Decide a TCP connection to a loopback port with the policy `policy`.
///
/// `child_listens` reads the listening sockets of the child. The function
/// calls it first, because a server of the child has priority over a port
/// of the host.
pub(crate) fn decide(policy: PortPolicy, child_listens: impl FnOnce() -> bool) -> LoopbackDecision {
    if child_listens() {
        return LoopbackDecision::Child;
    }
    match policy {
        PortPolicy::Open => LoopbackDecision::Host,
        PortPolicy::Closed => LoopbackDecision::Refuse,
    }
}

pub(crate) use pent_rules::is_loopback;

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

/// Return true if a socket of the task `tid` listens on an address that
/// takes a connection to `dest`.
///
/// `/proc/<tid>/net/tcp` and `tcp6` show the sockets of the network
/// namespace of the task, so the answer is about the namespace of the
/// child.
pub(crate) fn child_listens(tid: u32, dest: SocketAddr) -> bool {
    ["tcp", "tcp6"].iter().any(|table| {
        std::fs::read_to_string(format!("/proc/{tid}/net/{table}"))
            .is_ok_and(|text| table_listens(&text, dest))
    })
}

/// How long [`HostTables`] keeps one read of the tables of the host for a
/// port that a socket of the host serves.
const HOST_TABLE_AGE: Duration = Duration::from_secs(1);

/// How long [`HostTables`] keeps one read for a port that no socket of the
/// host served at the read. A server that a script starts just before the
/// program must not stay hidden for the full [`HOST_TABLE_AGE`].
const HOST_TABLE_MISS_AGE: Duration = Duration::from_millis(100);

/// The listening sockets of the network of the host, from
/// `/proc/self/net/tcp` and `tcp6` of the process of pent. The supervisor
/// reads them at most one time in [`HOST_TABLE_AGE`] for a served port, so
/// a program that connects many times pays one read in that time. For a
/// port that the last read did not show, it reads again after
/// [`HOST_TABLE_MISS_AGE`].
#[derive(Debug, Default)]
pub(crate) struct HostTables {
    read_at: Option<Instant>,
    text: String,
}

impl HostTables {
    /// Return true if a socket of the host listens on an address that takes
    /// a connection to `dest`. A server that started less than
    /// [`HOST_TABLE_MISS_AGE`] ago can be missing.
    pub(crate) fn listens(&mut self, dest: SocketAddr) -> bool {
        let age = self.read_at.map(|at| at.elapsed());
        if age.is_some_and(|age| age < HOST_TABLE_AGE) && table_listens(&self.text, dest) {
            return true;
        }
        if age.is_some_and(|age| age < HOST_TABLE_MISS_AGE) {
            return false;
        }
        self.text = ["tcp", "tcp6"]
            .iter()
            .filter_map(|t| std::fs::read_to_string(format!("/proc/self/net/{t}")).ok())
            .collect::<Vec<_>>()
            .join("\n");
        self.read_at = Some(Instant::now());
        table_listens(&self.text, dest)
    }
}

/// Return true if the text of `/proc/<pid>/net/tcp` or `tcp6` has a
/// listening socket that takes a connection to `dest`. The columns are
/// `sl local_address rem_address st ...`; `local_address` is
/// `<address>:<port>` in hexadecimal.
fn table_listens(text: &str, dest: SocketAddr) -> bool {
    text.lines().skip(1).any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(local), Some(state)) = (fields.get(1), fields.get(3)) else {
            return false;
        };
        let Some((addr, port)) = local.rsplit_once(':') else {
            return false;
        };
        *state == TCP_LISTEN
            && u16::from_str_radix(port, 16).ok() == Some(dest.port())
            && parse_proc_addr(addr).is_some_and(|listener| takes(listener, dest.ip()))
    })
}

/// Parse an address of `/proc/<pid>/net/tcp` (8 hexadecimal digits) or
/// `tcp6` (32 digits). The kernel prints each 32-bit word of the address as
/// it is in memory, in the byte order of the machine.
fn parse_proc_addr(hex: &str) -> Option<IpAddr> {
    let mut bytes = Vec::with_capacity(16);
    for start in (0..hex.len()).step_by(8) {
        let word = u32::from_str_radix(hex.get(start..start.checked_add(8)?)?, 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes.as_slice())
            .ok()
            .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
        16 => <[u8; 16]>::try_from(bytes.as_slice())
            .ok()
            .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
        _ => None,
    }
}

/// Return true if a socket that listens on `listener` takes a connection to
/// `dest`: the same address, or an unspecified address of a family that
/// reaches `dest`.
///
/// A socket on `::` takes IPv4 too, unless it has `IPV6_V6ONLY`, which the
/// table does not show. The function then answers yes, and the connection
/// stays in the namespace of the child.
fn takes(listener: IpAddr, dest: IpAddr) -> bool {
    let dest_v4 = match dest {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    match listener {
        IpAddr::V4(v4) => dest_v4.is_some_and(|d| v4.is_unspecified() || v4 == d),
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || listener == dest
                || (dest_v4.is_some() && v6.to_ipv4_mapped() == dest_v4)
        }
    }
}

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
/// (see `Supervisor::control_loopback` in `linux_watch.rs`).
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
fn connect_on_host(
    addr: SocketAddr,
    flags: FdFlags,
    limit: Duration,
) -> Result<HostConnection, i32> {
    finish_on_host(start_on_host(addr)?, flags, limit)
}

/// Build the `sockaddr` of `addr`.
fn sockaddr_of(addr: SocketAddr) -> Result<(libc::sockaddr_storage, libc::socklen_t), i32> {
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
fn wait_connected(fd: &OwnedFd, limit: Duration) -> Result<(), i32> {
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

#[cfg(test)]
mod tests;
