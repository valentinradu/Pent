//! The control of a send that carries an address: `sendto(2)`,
//! `sendmsg(2)` and `sendmmsg(2)`.

use std::os::fd::RawFd;
use std::path::Path;

use super::filter::SendCall;
use super::notif::Answer;
use super::parse::{MMSGHDR_LEN, UIO_MAXIOV};
use super::read::{AddrKind, SeenAddr, SocketOfCall};
use super::supervisor::Supervisor;
use crate::linux_unixconn::UnixDecision;

/// One send that carries an address, as the supervisor read it.
pub(super) struct SeenSend<'a> {
    /// The thread that made the call.
    pub(super) tid: u32,
    /// The socket of the child.
    pub(super) sockfd: RawFd,
    /// The flags of the call.
    pub(super) flags: u64,
    /// The payload of the message, in the memory of the child.
    pub(super) ranges: &'a [(u64, usize)],
    /// Whether the message carries ancillary data.
    pub(super) control: Control,
}

/// Whether a message carries ancillary data (`msg_control`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Control {
    /// The message carries ancillary data.
    Yes,
    /// The message carries none.
    No,
}

impl Supervisor {
    /// Control a send that carries an address.
    pub(super) fn record_send(&mut self, notif: &libc::seccomp_notif, kind: SendCall) {
        match kind {
            SendCall::To => self.record_send_to(notif),
            SendCall::Msg => self.record_send_msg(notif),
            SendCall::Many => self.record_send_many(notif),
        }
    }

    /// `sendto(fd, buf, len, flags, addr, addrlen)`.
    ///
    /// The filter traps the call only with an address: the pointer is an
    /// argument, so a null one needs no notification and no thread can
    /// change it.
    fn record_send_to(&mut self, notif: &libc::seccomp_notif) {
        let tid = notif.pid;
        let args = notif.data.args;
        let (Some(&sockfd), Some(&buf), Some(&buflen), Some(&flags)) =
            (args.first(), args.get(1), args.get(2), args.get(3))
        else {
            return;
        };
        let (Some(&addr), Some(&addrlen)) = (args.get(4), args.get(5)) else {
            return;
        };
        if addr == 0 || addrlen == 0 {
            // A connected socket: the call carries no address.
            return;
        }
        // The kernel uses the low 32 bits of a descriptor argument.
        #[allow(clippy::cast_possible_truncation)]
        let sockfd = sockfd as RawFd;
        let socket = self.socket_of_call(tid, sockfd);
        if !socket.uses_the_send_address() {
            return;
        }
        let seen = self.read_unix_addr(tid, addr, addrlen);
        let ranges = [(buf, usize::try_from(buflen).unwrap_or(0))];
        let send = SeenSend {
            tid,
            sockfd,
            flags,
            ranges: &ranges,
            control: Control::No,
        };
        self.decide_send(notif, &socket, &seen, &send);
    }

    /// `sendmsg(fd, msghdr, flags)`.
    fn record_send_msg(&mut self, notif: &libc::seccomp_notif) {
        let tid = notif.pid;
        let args = notif.data.args;
        let (Some(&sockfd), Some(&hdr), Some(&flags)) = (args.first(), args.get(1), args.get(2))
        else {
            return;
        };
        // The kernel uses the low 32 bits of a descriptor argument.
        #[allow(clippy::cast_possible_truncation)]
        let sockfd = sockfd as RawFd;
        let socket = self.socket_of_call(tid, sockfd);
        if !socket.uses_the_send_address() {
            // A stream socket refuses an address and a sequential packet
            // socket drops it, so the message reaches only the peer of
            // the socket. The call keeps its way, with its ancillary
            // data.
            return;
        }
        let Some(msg) = self.read_msghdr(tid, hdr) else {
            return self.fail_if_enforced(libc::EFAULT);
        };
        let Some(ranges) = self.read_iovecs(tid, msg.iov, msg.iovlen) else {
            return self.fail_if_enforced(libc::EFAULT);
        };
        let control = if msg.controllen == 0 {
            Control::No
        } else {
            Control::Yes
        };
        let send = SeenSend {
            tid,
            sockfd,
            flags,
            ranges: &ranges,
            control,
        };
        if msg.name == 0 || msg.namelen == 0 {
            // A connected datagram socket. The address of the message
            // lives in memory, so another thread can put a path there
            // after the check; the supervisor sends on the socket of the
            // child itself instead of answering `CONTINUE`.
            if self.unix.enforces() {
                if !self.id_valid(notif.id) {
                    return;
                }
                self.answer = self.send_on_child(&socket, &send);
            }
            return;
        }
        let seen = self.read_unix_addr(tid, msg.name, msg.namelen);
        self.decide_send(notif, &socket, &seen, &send);
    }

    /// `sendmmsg(fd, mmsghdr[], vlen, flags)`.
    ///
    /// One call carries several messages, so the supervisor does not
    /// perform it. A message with an `AF_UNIX` path fails the whole call
    /// with `EACCES`, also for a path that the profile names (see
    /// [`crate::linux_unixconn`]).
    fn record_send_many(&mut self, notif: &libc::seccomp_notif) {
        let tid = notif.pid;
        let args = notif.data.args;
        let (Some(&sockfd), Some(&base), Some(&vlen)) = (args.first(), args.get(1), args.get(2))
        else {
            return;
        };
        // The kernel uses the low 32 bits of a descriptor argument.
        #[allow(clippy::cast_possible_truncation)]
        let sockfd = sockfd as RawFd;
        if !self.socket_of_call(tid, sockfd).uses_the_send_address() {
            return;
        }
        let count = usize::try_from(vlen).unwrap_or(0).min(UIO_MAXIOV);
        let mut refuse = false;
        for i in 0..count {
            let Some(at) = u64::try_from(i.saturating_mul(MMSGHDR_LEN))
                .ok()
                .and_then(|off| base.checked_add(off))
            else {
                break;
            };
            let Some(msg) = self.read_msghdr(tid, at) else {
                return self.fail_if_enforced(libc::EFAULT);
            };
            if msg.name == 0 || msg.namelen == 0 {
                // A message with no address reaches only the peer of the
                // socket.
                continue;
            }
            let target = match self.read_unix_addr(tid, msg.name, msg.namelen).kind {
                AddrKind::Raw => continue,
                AddrKind::Unreadable => return self.fail_if_enforced(libc::EFAULT),
                AddrKind::Unix(target) => target.seen_from(tid),
            };
            let decision = self.unix.policy().decide_many(&target);
            refuse = refuse || decision == UnixDecision::Refuse;
        }
        if refuse {
            self.fail_if_enforced(libc::EACCES);
        }
    }

    /// Apply the policy to one send on a socket of the `AF_UNIX` family,
    /// and record the decision.
    fn decide_send(
        &mut self,
        notif: &libc::seccomp_notif,
        socket: &SocketOfCall,
        seen: &SeenAddr,
        send: &SeenSend,
    ) {
        let target = match &seen.kind {
            AddrKind::Unreadable => return self.fail_if_enforced(libc::EFAULT),
            // The kernel takes only an `AF_UNIX` address with a name on a
            // Unix socket; every other form gives `EINVAL`.
            AddrKind::Raw => return self.fail_if_enforced(libc::EINVAL),
            AddrKind::Unix(target) => target.clone(),
        };
        if let Some(pinned) = self.private_socket(send.tid, &target) {
            // A socket that the sandbox made in its private directories.
            if self.unix.enforces() {
                if !self.id_valid(notif.id) {
                    return;
                }
                let path = pinned.proc_path();
                self.answer = self.perform_send(&path, socket, send);
            }
            return;
        }
        let target = target.seen_from(send.tid);
        let decision = self.unix.policy().decide(&target);
        if self.unix.enforces() {
            // The call must belong to a task that still runs: its
            // identifier can belong to another process now.
            if !self.id_valid(notif.id) {
                return;
            }
            self.answer = match &decision {
                UnixDecision::Perform(path) => {
                    let path = path.clone();
                    self.perform_send(&path, socket, send)
                }
                // An abstract name: only the socket of the child reaches
                // the names of its own network namespace.
                UnixDecision::Child => self.send_to_name_on_child(socket, seen, send),
                UnixDecision::Refuse => Answer::Fail(libc::EACCES),
            };
        }
    }

    /// Send the payload of the child to `path` from a socket of the
    /// supervisor, and return the answer for the call.
    fn perform_send(&mut self, path: &Path, socket: &SocketOfCall, send: &SeenSend) -> Answer {
        let len = match self.payload_of(send) {
            Ok(len) => len,
            Err(err) => return Answer::Fail(err),
        };
        // The kernel uses the low 32 bits of the flags argument.
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let flags = send.flags as libc::c_int;
        let payload = self.send_buf.get(..len).unwrap_or_default();
        match crate::linux_unixconn::send_for_child(
            send.tid,
            send.sockfd,
            socket.kind(),
            path,
            payload,
            flags,
            crate::linux_unixconn::CONNECT_LIMIT,
        ) {
            Ok(sent) => i64::try_from(sent).map_or(Answer::Fail(libc::EIO), Answer::Return),
            Err(err) => Answer::Fail(err),
        }
    }

    /// Send the payload of the child on the socket of the child itself,
    /// to the peer of that socket.
    fn send_on_child(&mut self, socket: &SocketOfCall, send: &SeenSend) -> Answer {
        let SocketOfCall::Unix(sock) = socket else {
            return Answer::Fail(libc::EACCES);
        };
        let len = match self.payload_of(send) {
            Ok(len) => len,
            Err(err) => return Answer::Fail(err),
        };
        // The kernel uses the low 32 bits of the flags argument.
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let flags = send.flags as libc::c_int;
        let fd_flags = crate::linux_unixconn::fd_flags(send.tid, send.sockfd);
        let payload = self.send_buf.get(..len).unwrap_or_default();
        match crate::linux_unixconn::send_on_child_socket(
            sock,
            payload,
            flags,
            fd_flags,
            crate::linux_unixconn::CONNECT_LIMIT,
        ) {
            Ok(sent) => i64::try_from(sent).map_or(Answer::Fail(libc::EIO), Answer::Return),
            Err(err) => Answer::Fail(err),
        }
    }

    /// Send the payload of the child to an abstract name, on the socket
    /// of the child itself.
    fn send_to_name_on_child(
        &mut self,
        socket: &SocketOfCall,
        seen: &SeenAddr,
        send: &SeenSend,
    ) -> Answer {
        let SocketOfCall::Unix(sock) = socket else {
            return Answer::Fail(libc::EACCES);
        };
        let len = match self.payload_of(send) {
            Ok(len) => len,
            Err(err) => return Answer::Fail(err),
        };
        // The kernel uses the low 32 bits of the flags argument.
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let flags = send.flags as libc::c_int;
        let fd_flags = crate::linux_unixconn::fd_flags(send.tid, send.sockfd);
        let payload = self.send_buf.get(..len).unwrap_or_default();
        match crate::linux_unixconn::send_to_name_on_child_socket(
            sock,
            seen.bytes(),
            payload,
            flags,
            fd_flags,
            crate::linux_unixconn::CONNECT_LIMIT,
        ) {
            Ok(sent) => i64::try_from(sent).map_or(Answer::Fail(libc::EIO), Answer::Return),
            Err(err) => Answer::Fail(err),
        }
    }

    /// Put the payload of `send` in the buffer of the supervisor and
    /// return its length.
    ///
    /// # Errors
    /// Returns `EOPNOTSUPP` when the message carries ancillary data,
    /// which the supervisor cannot pass on, and the errors of
    /// [`Self::read_payload`].
    fn payload_of(&mut self, send: &SeenSend) -> Result<usize, i32> {
        if send.control == Control::Yes {
            // The supervisor cannot pass the descriptors or the
            // credentials of the child.
            return Err(libc::EOPNOTSUPP);
        }
        self.read_payload(send.tid, send.ranges)
    }
}
