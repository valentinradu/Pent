//! The control of `connect(2)` and of an addressed send to a Unix socket
//! on Linux.
//!
//! Landlock up to ABI v6 does not control a connection to a Unix socket
//! that has a path, and the kernel needs no file right to walk through a
//! directory. The private `/tmp` and `/run` of the sandbox remove the
//! sockets that they cover, but a socket in another directory stays
//! reachable (finding LS-1 in `docs/security/linux-sandbox.md`).
//!
//! A check in the supervisor that answers `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
//! does not close the hole: the kernel reads the address again after the
//! answer, so another thread of the child can change it (a time-of-check to
//! time-of-use race). Thus the supervisor **makes the call itself**:
//!
//! 1. It reads the address one time from the memory of the child.
//! 2. It compares the path with the allowlist
//!    ([`crate::SandboxConfig::unix_sockets`]). The compare uses the
//!    canonical form of both paths. A path that does not canonicalize is
//!    refused.
//! 3. For a path on the list it makes its own socket of the same kind.
//!    `connect(2)` gives that socket to the child with
//!    `SECCOMP_IOCTL_NOTIF_ADDFD` at the descriptor number of the child,
//!    and the child sees the value 0. A send writes the payload of the
//!    child on that socket and gives the byte count back.
//! 4. For every other `AF_UNIX` path the child gets `EACCES`.
//!
//! The supervisor never answers `CONTINUE` after it reads an `AF_UNIX`
//! path, so the race above cannot change the result.
//!
//! # The four calls
//!
//! A datagram socket reaches a path with no `connect(2)`, so the control
//! covers each call that carries an address. The supervisor has two
//! answers for a permitted path — it performs the call, or it refuses it —
//! and never a third, because `CONTINUE` would let the kernel read the
//! address a second time.
//!
//! | Call | A path on the list | Why |
//! |------|--------------------|-----|
//! | `connect(2)` | performed | The supervisor connects its own socket and gives it to the child, so the child keeps a working connection. |
//! | `sendto(2)` | performed | One message with one address. The supervisor copies the payload and sends it. |
//! | `sendmsg(2)` | performed | One message too. The supervisor reads the payload from the `iovec` array of the message. A message with ancillary data gets `EOPNOTSUPP`: the supervisor cannot pass the descriptors or the credentials of the child. |
//! | `sendmmsg(2)` | refused with `EACCES` | One call carries several messages, and a partial failure has no clean form. A program that must reach a named socket uses `sendto(2)`, `sendmsg(2)`, or a `connect(2)` and then a send with no address. |
//!
//! A call with no address (a connected socket) and a call with an address
//! of another family keep the behaviour that they have without the
//! control: the kernel runs them. The filter tests the address argument of
//! `sendto(2)` in the BPF program, so a `send(2)` costs no notification.
//!
//! # The abstract names
//!
//! An abstract name (the first byte of `sun_path` is zero) belongs to the
//! network namespace of the socket, not to the filesystem. With its own
//! network namespace the child reaches only the abstract names of the
//! sandbox, so the policy permits them ([`AbstractNames::Private`]) and
//! the kernel runs the call. With `--network unrestricted` the child shares
//! the names of the host, so the policy refuses each abstract address
//! ([`AbstractNames::Shared`]).
//!
//! # What the new descriptor cannot keep
//!
//! The socket of the child goes away and the socket of the supervisor takes
//! its number, so a few properties of the original socket do not survive:
//!
//! - `SO_PEERCRED` on the other side names pent, not the child. The user
//!   and the group are the same; the process identifier is not.
//! - Socket options and a `bind(2)` that the child made before the
//!   `connect(2)` are lost. A datagram client that bound its own path gets
//!   no answer.
//! - A blocking `connect(2)` in the supervisor stops after
//!   [`CONNECT_LIMIT`] and gives `ETIMEDOUT`, where the kernel would wait.
//!   The limit also stops one notification from holding the supervisor
//!   forever.
//! - A refused call gives `EACCES`, also for a path that does not exist,
//!   where the kernel would give `ENOENT`.
//!
//! A non-blocking socket keeps its timing: the supervisor connects without
//! blocking and gives `EAGAIN` back, as the kernel does when the queue of
//! the server is full. The new descriptor keeps `O_NONBLOCK` and
//! `FD_CLOEXEC` of the descriptor of the child.
//!
//! # What a performed send cannot keep
//!
//! The supervisor sends the payload from a socket of its own, so the
//! socket of the child keeps its state and only the message changes hands:
//!
//! - The sender address of the message is the socket of the supervisor,
//!   which has no name. An answer of the server reaches nobody. A datagram
//!   protocol that waits for an answer does not work; a notification
//!   protocol (`NOTIFY_SOCKET`, the log socket of the system) does.
//! - `SO_PASSCRED` on the other side names pent, not the child.
//! - A payload longer than [`SEND_PAYLOAD_LIMIT`] gets `EMSGSIZE`.
//!
//! # What stays open
//!
//! - The supervisor answers `CONTINUE` for an address family that is not
//!   `AF_UNIX`, so the family itself is a time-of-check value. A program
//!   with two threads can show `AF_INET` to the supervisor and `AF_UNIX` to
//!   the kernel.
//! - A descriptor that the child inherited (its standard streams) can be a
//!   Unix socket. The control covers `connect(2)` and an addressed send on
//!   it, not the data that the child already can send on a connected
//!   socket.

use std::time::Duration;

mod call;
mod pin;
mod policy;
mod socket;

pub(crate) use call::{
    connect_child_socket, connect_for_child, errno, send_for_child, send_on_child_socket,
    send_to_name_on_child_socket, set_nonblock,
};
pub(crate) use pin::{private_socket, PinnedSocket};
pub(crate) use policy::{AbstractNames, UnixAddr, UnixControl, UnixDecision, UnixPolicy};
pub(crate) use socket::{child_socket, fd_flags, is_unix_socket, ChildSocket, FdFlags};

/// The longest time that the supervisor waits for one connection. A
/// notification holds the thread of the child and the supervisor loop, so
/// the wait must end.
pub(crate) const CONNECT_LIMIT: Duration = Duration::from_secs(5);

/// The longest payload that the supervisor sends for the child. The
/// kernel takes at most the send buffer of the socket for one datagram,
/// which is of the same order. A longer payload gets `EMSGSIZE`.
pub(crate) const SEND_PAYLOAD_LIMIT: usize = 256 * 1024;

#[cfg(test)]
mod tests;
