//! The socket of the child that a trapped call names: its family, its
//! type and the flags of its descriptor.

use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// The flags of the socket descriptor of the child that the new descriptor
/// must keep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FdFlags {
    /// The descriptor has `O_NONBLOCK`.
    pub(crate) nonblock: bool,
    /// The descriptor has `FD_CLOEXEC`.
    pub(crate) cloexec: bool,
}

/// Read the flags of the descriptor `fd` of the process `tid` from
/// `/proc/<tid>/fdinfo/<fd>`. The `flags` line holds the status flags and
/// `O_CLOEXEC` when the descriptor is close-on-exec.
pub(crate) fn fd_flags(tid: u32, fd: RawFd) -> FdFlags {
    let text = std::fs::read_to_string(format!("/proc/{tid}/fdinfo/{fd}")).unwrap_or_default();
    let flags = parse_fdinfo_flags(&text).unwrap_or(0);
    FdFlags {
        nonblock: flags & libc::O_NONBLOCK != 0,
        cloexec: flags & libc::O_CLOEXEC != 0,
    }
}

/// Return the `flags` field of the text of `/proc/<pid>/fdinfo/<fd>`. The
/// value is octal.
pub(super) fn parse_fdinfo_flags(text: &str) -> Option<libc::c_int> {
    let value = text
        .lines()
        .find_map(|l| l.strip_prefix("flags:"))?
        .trim()
        .trim_start_matches('0');
    if value.is_empty() {
        return Some(0);
    }
    libc::c_int::from_str_radix(value, 8).ok()
}

/// The socket of the child that a trapped call names.
///
/// The supervisor takes a copy of the descriptor with `pidfd_getfd(2)`
/// and reads the domain and the type of the socket from it. Both are
/// properties of the socket, which no thread of the child can change,
/// unlike the family in the `sockaddr` (finding CT-1 in
/// `docs/security/containment.md`).
pub(crate) struct ChildSocket {
    /// The copy of the descriptor of the child. The two descriptors name
    /// the same socket, so a call on this one changes the socket of the
    /// child.
    pub(super) fd: OwnedFd,
    /// `SO_DOMAIN`: the address family of the socket.
    domain: libc::c_int,
    /// `SO_TYPE`: `SOCK_STREAM`, `SOCK_DGRAM` or `SOCK_SEQPACKET`.
    kind: libc::c_int,
}

impl ChildSocket {
    /// True when the socket belongs to the `AF_UNIX` family.
    pub(crate) fn is_unix(&self) -> bool {
        self.domain == libc::AF_UNIX
    }

    /// True when the kernel uses the address of a send on this socket.
    ///
    /// Only a datagram socket does. A stream socket refuses a send that
    /// carries an address (`EISCONN` or `ENOTCONN`), and a sequential
    /// packet socket drops the address and sends to its peer. Thus a send
    /// on either of them cannot reach another socket, whatever another
    /// thread writes in the address.
    pub(crate) fn send_uses_the_address(&self) -> bool {
        self.kind == libc::SOCK_DGRAM
    }

    /// The type of the socket.
    pub(crate) fn kind(&self) -> libc::c_int {
        self.kind
    }

    /// The address family of the socket (`SO_DOMAIN`).
    pub(crate) fn domain(&self) -> libc::c_int {
        self.domain
    }

    /// The copy of the descriptor of the child.
    pub(crate) fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd as _;
        self.fd.as_fd()
    }
}

/// Take a copy of the socket `fd` of the process `pid` and read its
/// domain and its type.
///
/// Returns `None` when the copy fails (the task died, or the kernel has
/// no `pidfd_getfd(2)`) or when the descriptor is not a socket.
pub(crate) fn child_socket(pid: u32, fd: RawFd) -> Option<ChildSocket> {
    let pidfd = crate::linux_fdpass::open_pidfd(pid).ok()?;
    let fd = crate::linux_fdpass::take_remote_fd(&pidfd, fd).ok()?;
    let domain = sock_opt(&fd, libc::SO_DOMAIN)?;
    let kind = sock_opt(&fd, libc::SO_TYPE)?;
    Some(ChildSocket { fd, domain, kind })
}

/// Read the integer socket option `name` at the level `SOL_SOCKET`.
pub(super) fn sock_opt(sock: &OwnedFd, name: libc::c_int) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).ok()?;
    // SAFETY: the kernel writes one `c_int` into `value` and the length
    // into `len`; both live until the call returns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let ret = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            std::ptr::from_mut(&mut value).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    (ret == 0).then_some(value)
}

/// True when the descriptor `fd` of the task `tid` is a Unix socket.
///
/// This is the answer for a kernel without `pidfd_getfd(2)`. It costs a
/// read of `/proc/<tid>/net/unix`, so [`child_socket`] comes first.
pub(crate) fn is_unix_socket(tid: u32, fd: RawFd) -> bool {
    socket_kind(tid, fd).is_some()
}

/// Return the kind of the Unix socket `fd` of the process `tid`
/// (`SOCK_STREAM`, `SOCK_DGRAM` or `SOCK_SEQPACKET`).
///
/// `getsockopt(SO_TYPE)` needs the descriptor, and a socket cannot be
/// opened again through `/proc/<tid>/fd/<fd>`. Thus the supervisor reads
/// the inode number of the socket from that symbolic link and finds the
/// line of the inode in `/proc/<tid>/net/unix`, which holds the type. The
/// file belongs to the network namespace of the child, so it stays short.
pub(super) fn socket_kind(tid: u32, fd: RawFd) -> Option<libc::c_int> {
    let link = std::fs::read_link(format!("/proc/{tid}/fd/{fd}")).ok()?;
    let inode = parse_socket_inode(link.to_str()?)?;
    let table = std::fs::read_to_string(format!("/proc/{tid}/net/unix")).ok()?;
    parse_unix_table(&table, inode)
}

/// Return the inode number of the target of `/proc/<pid>/fd/<fd>` when the
/// descriptor is a socket (`socket:[12345]`).
pub(super) fn parse_socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Return the socket type of the line of `inode` in the text of
/// `/proc/<pid>/net/unix`. The columns are `Num RefCount Protocol Flags
/// Type St Inode [Path]`; `Type` is hexadecimal.
pub(super) fn parse_unix_table(text: &str, inode: u64) -> Option<libc::c_int> {
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(kind), Some(ino)) = (fields.get(4), fields.get(6)) else {
            continue;
        };
        if ino.parse::<u64>() != Ok(inode) {
            continue;
        }
        return libc::c_int::from_str_radix(kind, 16).ok();
    }
    None
}
