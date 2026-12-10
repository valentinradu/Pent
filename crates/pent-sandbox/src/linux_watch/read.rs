//! What the supervisor reads of a trapped call: the memory of the child,
//! the address of the call, and the socket that the call names.

use std::os::fd::RawFd;
use std::path::PathBuf;

use super::notif::SOCKADDR_UN_LEN;
use super::parse::{
    parse_iovecs, parse_msghdr, remote_ranges, resolve_path, unix_target, MsgHdr, IOVEC_LEN,
    MSGHDR_LEN, UIO_MAXIOV,
};
use super::supervisor::Supervisor;
use crate::linux_unixconn::UnixAddr;

/// The address that the supervisor read from the memory of the child.
pub(super) struct SeenAddr {
    /// The bytes of the address, as the child wrote them.
    pub(super) raw: [u8; SOCKADDR_UN_LEN],
    /// The number of bytes that the supervisor read.
    pub(super) len: usize,
    /// What the bytes name.
    pub(super) kind: AddrKind,
}

impl SeenAddr {
    /// The bytes that the supervisor read.
    pub(super) fn bytes(&self) -> &[u8] {
        self.raw.get(..self.len).unwrap_or_default()
    }
}

/// What the bytes of an address name.
pub(super) enum AddrKind {
    /// An `AF_UNIX` address with a name.
    Unix(UnixAddr),
    /// An address of another family, or an `AF_UNIX` address with no
    /// name. The policy reads nothing from it; the kernel gives its own
    /// answer.
    Raw,
    /// The memory of the address is not readable. The kernel gives
    /// `EFAULT`.
    Unreadable,
}

/// The socket that a trapped call names.
pub(super) enum SocketOfCall {
    /// A socket of another family, with a copy of the descriptor when the
    /// supervisor could take one. It reaches no Unix socket, so the control
    /// of the Unix sockets lets the call through.
    Other(Option<crate::linux_unixconn::ChildSocket>),
    /// A socket of the `AF_UNIX` family, with a copy of the descriptor.
    Unix(crate::linux_unixconn::ChildSocket),
    /// A socket of the `AF_UNIX` family that the supervisor could not
    /// copy. It refuses each call that it cannot make itself.
    UnixOpaque,
}

impl SocketOfCall {
    /// True when the socket belongs to the `AF_UNIX` family.
    pub(super) fn is_unix(&self) -> bool {
        !matches!(self, Self::Other(_))
    }

    /// True when the kernel uses the address of a send on this socket.
    /// Only a datagram socket of the `AF_UNIX` family does.
    pub(super) fn uses_the_send_address(&self) -> bool {
        match self {
            Self::Other(_) => false,
            Self::Unix(sock) => sock.send_uses_the_address(),
            // Without the type of the socket the supervisor takes the
            // careful answer.
            Self::UnixOpaque => true,
        }
    }

    /// The type of the socket (`SOCK_DGRAM`, ...), when it is known.
    pub(super) fn kind(&self) -> Option<libc::c_int> {
        match self {
            Self::Unix(sock) => Some(sock.kind()),
            Self::Other(_) | Self::UnixOpaque => None,
        }
    }
}

impl Supervisor {
    /// Read `buf.len()` bytes (at most one page) at `addr` in the memory of
    /// `pid`. Returns the number of bytes read.
    pub(super) fn read_remote(&self, pid: u32, addr: u64, buf: &mut [u8]) -> usize {
        let len = buf.len().min(self.page);
        let (ranges, count) = remote_ranges(addr, len, self.page);
        let remote = ranges.map(|(a, l)| libc::iovec {
            iov_base: a as usize as *mut libc::c_void,
            iov_len: l,
        });
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: len,
        };
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return 0;
        };
        // SAFETY: `local` points to `len` writable bytes of `buf`; the
        // remote ranges are only read in the other process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n = unsafe {
            libc::process_vm_readv(
                pid,
                &raw const local,
                1,
                remote.as_ptr(),
                count as libc::c_ulong,
                0,
            )
        };
        usize::try_from(n).unwrap_or(0)
    }

    /// Return the working directory of `pid`: the directory for a relative
    /// path.
    fn cwd_of(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }

    /// Read the address at `addr` in the memory of `tid`.
    ///
    /// The supervisor reads the address one time. It never reads it again
    /// and never lets the kernel read it again after a decision, so no
    /// other thread can change the target (see
    /// [`crate::linux_unixconn`]).
    pub(super) fn read_unix_addr(&mut self, tid: u32, addr: u64, len: u64) -> SeenAddr {
        let len = usize::try_from(len).unwrap_or(0).min(SOCKADDR_UN_LEN);
        let mut seen = SeenAddr {
            raw: [0u8; SOCKADDR_UN_LEN],
            len: 0,
            kind: AddrKind::Unreadable,
        };
        let Some(buf) = seen.raw.get_mut(..len) else {
            return seen;
        };
        let n = self.read_remote(tid, addr, buf);
        seen.len = n;
        let Some(family) = seen
            .raw
            .get(..n.min(2))
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_ne_bytes)
        else {
            // The address is shorter than a family or its memory is not
            // readable.
            return seen;
        };
        // AF_UNIX is 1.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        if family != libc::AF_UNIX as u16 {
            seen.kind = AddrKind::Raw;
            return seen;
        }
        let sun_path = seen.raw.get(2..n).unwrap_or_default().to_vec();
        seen.kind = unix_target(&sun_path, |raw| resolve_path(raw, || Self::cwd_of(tid)))
            .map_or(AddrKind::Raw, AddrKind::Unix);
        seen
    }

    /// The socket that a trapped call names.
    ///
    /// The supervisor takes the family from the socket, never from the
    /// `sockaddr`: a second thread can change the memory of the child
    /// after the check, the domain of a socket never (finding CT-1 in
    /// `docs/security/containment.md`).
    pub(super) fn socket_of_call(&mut self, tid: u32, fd: RawFd) -> SocketOfCall {
        let pid = self.procs.get(tid).pid;
        match crate::linux_unixconn::child_socket(pid, fd) {
            Some(sock) if sock.is_unix() => SocketOfCall::Unix(sock),
            Some(sock) => SocketOfCall::Other(Some(sock)),
            // Without a copy of the descriptor the supervisor asks the
            // table of the Unix sockets of the task. It then knows the
            // family, but it cannot make a call on the socket itself.
            None if crate::linux_unixconn::is_unix_socket(tid, fd) => SocketOfCall::UnixOpaque,
            None => SocketOfCall::Other(None),
        }
    }

    /// Read a `struct msghdr` at `addr` in the memory of `tid`.
    pub(super) fn read_msghdr(&mut self, tid: u32, addr: u64) -> Option<MsgHdr> {
        let mut bytes = [0u8; MSGHDR_LEN];
        if self.read_remote(tid, addr, &mut bytes) < MSGHDR_LEN {
            return None;
        }
        parse_msghdr(&bytes)
    }

    /// Read the payload ranges of a `struct msghdr` from the `iovec` array
    /// at `addr`. An empty list is a message with no payload; `None` means
    /// that the supervisor cannot read the array, and the call then fails
    /// with `EFAULT`, as it would in the kernel.
    pub(super) fn read_iovecs(
        &mut self,
        tid: u32,
        addr: u64,
        count: u64,
    ) -> Option<Vec<(u64, usize)>> {
        let count = usize::try_from(count).unwrap_or(0).min(UIO_MAXIOV);
        if count == 0 || addr == 0 {
            return Some(Vec::new());
        }
        let mut bytes = vec![0u8; count.saturating_mul(IOVEC_LEN)];
        let n = self.read_ranges(tid, &[(addr, bytes.len())], &mut bytes);
        if n < bytes.len() {
            return None;
        }
        Some(parse_iovecs(&bytes, count))
    }

    /// Copy the payload of `ranges` into the buffer of the supervisor and
    /// return its length.
    ///
    /// # Errors
    /// Returns `EMSGSIZE` for a payload above
    /// [`crate::linux_unixconn::SEND_PAYLOAD_LIMIT`], and `EFAULT` when the
    /// memory of the child is not readable.
    pub(super) fn read_payload(&mut self, tid: u32, ranges: &[(u64, usize)]) -> Result<usize, i32> {
        let mut total: usize = 0;
        for (_, len) in ranges {
            total = total.checked_add(*len).ok_or(libc::EMSGSIZE)?;
        }
        if total > crate::linux_unixconn::SEND_PAYLOAD_LIMIT {
            return Err(libc::EMSGSIZE);
        }
        if ranges.is_empty() && total == 0 {
            // A message with no payload. `sendto` with a null pointer and
            // the length 0 is one of them.
            self.send_buf.clear();
            return Ok(0);
        }
        let mut buf = std::mem::take(&mut self.send_buf);
        buf.clear();
        buf.resize(total, 0);
        let n = self.read_ranges(tid, ranges, &mut buf);
        self.send_buf = buf;
        if n < total {
            return Err(libc::EFAULT);
        }
        Ok(total)
    }

    /// Read the memory ranges `ranges` of the process `pid` into `buf`.
    /// Returns the number of bytes that the call read.
    fn read_ranges(&self, pid: u32, ranges: &[(u64, usize)], buf: &mut [u8]) -> usize {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return 0;
        };
        let remote: Vec<libc::iovec> = ranges
            .iter()
            .map(|(addr, len)| libc::iovec {
                iov_base: *addr as usize as *mut libc::c_void,
                iov_len: *len,
            })
            .collect();
        let Ok(count) = libc::c_ulong::try_from(remote.len()) else {
            return 0;
        };
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: `local` points to `buf.len()` writable bytes; the remote
        // ranges are only read in the other process.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let n =
            unsafe { libc::process_vm_readv(pid, &raw const local, 1, remote.as_ptr(), count, 0) };
        usize::try_from(n).unwrap_or(0)
    }
}
