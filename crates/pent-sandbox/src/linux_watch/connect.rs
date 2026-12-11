//! The control of `connect(2)` on a socket of the `AF_UNIX` family, and
//! the question for a Unix socket that the list does not hold.

use std::os::fd::RawFd;

use pent_rules::{Outcome, WatchEvent};

use super::notif::{fail_resp, give_resp, notif_id_valid, Answer};
use super::read::{AddrKind, SeenAddr, SocketOfCall};
use super::supervisor::Supervisor;
use super::workers::Pool;
use crate::linux_unixconn::{UnixAddr, UnixDecision};

/// The outcome of an event for the decision `decision`.
pub(super) const fn outcome_of(decision: pent_rules::Decision) -> Outcome {
    match decision {
        pent_rules::Decision::Allow => Outcome::Allowed,
        pent_rules::Decision::Deny => Outcome::Denied,
    }
}

impl Supervisor {
    /// Control a `connect()` on a socket of the `AF_UNIX` family.
    ///
    /// The supervisor answers `CONTINUE` only for a socket of another
    /// family. For an `AF_UNIX` socket it makes the connection itself or
    /// fails the call, whatever the address says: the kernel reads the
    /// address again after a `CONTINUE` (see [`crate::linux_unixconn`]).
    pub(super) fn record_connect(&mut self, notif: &libc::seccomp_notif) {
        let tid = notif.pid;
        let args = notif.data.args;
        let (Some(&sockfd), Some(&addr), Some(&len)) = (args.first(), args.get(1), args.get(2))
        else {
            return;
        };
        // The kernel uses the low 32 bits of a descriptor argument.
        #[allow(clippy::cast_possible_truncation)]
        let sockfd = sockfd as RawFd;
        let socket = self.socket_of_call(tid, sockfd);
        if let SocketOfCall::Other(Some(sock)) = &socket {
            return self.control_loopback(notif, sock, sockfd, addr, len);
        }
        if !socket.is_unix() {
            // A socket of another family reaches no Unix socket, whatever
            // another thread writes in the address.
            return;
        }
        let seen = self.read_unix_addr(tid, addr, len);
        let flags = crate::linux_unixconn::fd_flags(tid, sockfd);
        let target = match &seen.kind {
            // A `CONTINUE` here would trust memory that the supervisor
            // could not read. The kernel gives the same error.
            AddrKind::Unreadable => return self.fail_if_enforced(libc::EFAULT),
            // An address of another family, or one with no name. Only the
            // kernel knows the right answer (`AF_UNSPEC` breaks the
            // association of a datagram socket, every other form gives an
            // error), so the supervisor makes the call on the socket of
            // the child. There is no Unix target, thus no event.
            AddrKind::Raw => {
                if self.unix.enforces() {
                    if !self.id_valid(notif.id) {
                        return;
                    }
                    self.answer = Self::connect_on_child(&socket, &seen, flags);
                }
                return;
            }
            AddrKind::Unix(target) => target.clone(),
        };
        if let Some(pinned) = self.private_socket(tid, &target) {
            // A socket that the sandbox made in its private directories:
            // the child reaches its own socket, as the kernel would let it.
            if self.unix.enforces() {
                if !self.id_valid(notif.id) {
                    return;
                }
                self.answer = Answer::connected(
                    crate::linux_unixconn::connect_for_child(
                        tid,
                        sockfd,
                        socket.kind(),
                        &pinned,
                        flags,
                        crate::linux_unixconn::CONNECT_LIMIT,
                    ),
                    sockfd,
                    flags.cloexec,
                );
            }
            return;
        }
        let target = target.seen_from(tid);
        let decision = self.unix.policy().decide(&target);
        if self.unix.enforces() {
            // The address must belong to a task that still runs: a dead
            // task must get no descriptor, and its identifier can belong
            // to another process now.
            if !self.id_valid(notif.id) {
                return;
            }
            self.answer = match &decision {
                UnixDecision::Perform(path) => Answer::connected(
                    crate::linux_unixconn::PinnedSocket::open(path).and_then(|pinned| {
                        crate::linux_unixconn::connect_for_child(
                            tid,
                            sockfd,
                            socket.kind(),
                            &pinned,
                            flags,
                            crate::linux_unixconn::CONNECT_LIMIT,
                        )
                    }),
                    sockfd,
                    flags.cloexec,
                ),
                // An abstract name: the supervisor cannot reach it with a
                // socket of its own, because the name belongs to the
                // network namespace of the socket of the child.
                UnixDecision::Child => Self::connect_on_child(&socket, &seen, flags),
                UnixDecision::Refuse => {
                    if self.ask_unix(notif.id, tid, sockfd, socket.kind(), &target, flags) {
                        // A worker thread asks, answers and sends the event.
                        return;
                    }
                    Answer::Fail(libc::EACCES)
                }
            };
        }
    }

    /// The socket at the path `target` that the sandbox made in one of its
    /// private directories, seen from the task `tid` (see
    /// [`crate::linux_unixconn::private_socket`]).
    pub(super) fn private_socket(
        &self,
        tid: u32,
        target: &crate::linux_unixconn::UnixAddr,
    ) -> Option<crate::linux_unixconn::PinnedSocket> {
        let crate::linux_unixconn::UnixAddr::Path(path) = target else {
            return None;
        };
        crate::linux_unixconn::private_socket(tid, path, crate::linux::private_dir_paths())
    }

    /// Decide a Unix socket that the list does not hold, with the decider.
    ///
    /// A rule, a flag or an answer of this run decides at once, in this
    /// thread: an "allow" makes the connection, and a "deny" gives
    /// `EACCES`. The chain sees the canonical path and the path as the
    /// program wrote it. A deny of either form wins, but only the canonical
    /// form can allow: the program controls the link that it wrote, and a
    /// rule for the link must not open the socket that the link reaches
    /// now. Else a worker thread asks, with the canonical path, and answers
    /// after the decision; it checks the notification again before it
    /// connects. The event names the canonical path.
    ///
    /// The supervisor pins the socket before the decision (see
    /// [`crate::linux_unixconn::PinnedSocket`]), so the connection goes to
    /// the socket that the question named, also when the program changes
    /// the path while the question waits.
    ///
    /// Return false, and do nothing, when no decider is set, the path may
    /// not be asked about (see [`crate::linux_unixconn::UnixPolicy::askable`]),
    /// the socket cannot be pinned, or no worker can start: the refusal
    /// then stays.
    fn ask_unix(
        &mut self,
        id: u64,
        tid: u32,
        sockfd: RawFd,
        kind: Option<libc::c_int>,
        target: &UnixAddr,
        flags: crate::linux_unixconn::FdFlags,
    ) -> bool {
        use pent_rules::{Decision, Request, RulePath};

        let Some(decider) = self.decider.clone() else {
            return false;
        };
        let Some(path) = self.unix.policy().askable(target) else {
            return false;
        };
        let Ok(canonical) = RulePath::new(path.clone()) else {
            return false;
        };
        let mut forms = vec![canonical.clone()];
        if let UnixAddr::Path(written) = target {
            if let Ok(written) = RulePath::new(written.clone()) {
                if written != canonical {
                    forms.push(written);
                }
            }
        }
        // A deny of either form wins. The event names the form that
        // decided, so the chain finds the same rule again for its cause.
        let known: Vec<(&RulePath, Decision)> = forms
            .iter()
            .filter_map(|p| {
                decider
                    .known(&Request::UnixSocket(p.clone()))
                    .map(|d| (p, d))
            })
            .collect();
        let known = known
            .iter()
            .find(|(_, d)| *d == Decision::Deny)
            .or_else(|| known.iter().find(|(p, _)| **p == canonical))
            .map(|(p, d)| (p.as_path().to_string_lossy().into_owned(), *d));
        let Ok(pinned) = crate::linux_unixconn::PinnedSocket::open(&path) else {
            return false;
        };
        let process = self.procs.get(tid);
        let display = path.to_string_lossy().into_owned();
        let connect = move || {
            crate::linux_unixconn::connect_for_child(
                tid,
                sockfd,
                kind,
                &pinned,
                flags,
                crate::linux_unixconn::CONNECT_LIMIT,
            )
        };
        match known {
            Some((form, decision)) => {
                self.answer = match decision {
                    Decision::Allow => Answer::connected(connect(), sockfd, flags.cloexec),
                    Decision::Deny => Answer::Fail(libc::EACCES),
                };
                self.out.push(WatchEvent::UnixConnect {
                    target: form,
                    process,
                    outcome: outcome_of(decision),
                });
                true
            }
            None => self.defer_job(Pool::Question, move |listener| {
                let caller = crate::Caller::in_proc(
                    process.name.clone(),
                    crate::linux_procfacts::ProcRoot::Host,
                    process.pid,
                );
                // The question waits until the answer, or until the call
                // ends: a signal or the end of the task makes the
                // notification invalid.
                let gone = || !notif_id_valid(listener, id);
                let decided = decider.decide(
                    &caller,
                    Request::UnixSocket(canonical),
                    &crate::Waiter::new(&gone),
                );
                // The task can be gone after the wait: then no connection
                // goes to the service of the host.
                let Some(decision) = decided.filter(|_| notif_id_valid(listener, id)) else {
                    return (fail_resp(id, libc::EACCES), None);
                };
                let resp = match decision {
                    Decision::Allow => match connect() {
                        Ok(fd) => give_resp(listener, id, &fd, sockfd, flags.cloexec, 0),
                        Err(err) => fail_resp(id, err),
                    },
                    Decision::Deny => fail_resp(id, libc::EACCES),
                };
                let event = WatchEvent::UnixConnect {
                    target: display,
                    process,
                    outcome: outcome_of(decision),
                };
                (resp, Some(event))
            }),
        }
    }

    /// Connect the socket of the child itself to the address that the
    /// supervisor read.
    fn connect_on_child(
        socket: &SocketOfCall,
        seen: &SeenAddr,
        flags: crate::linux_unixconn::FdFlags,
    ) -> Answer {
        let SocketOfCall::Unix(sock) = socket else {
            // Without a copy of the descriptor the supervisor cannot make
            // the call, and it must not give the address to the kernel.
            return Answer::Fail(libc::EACCES);
        };
        match crate::linux_unixconn::connect_child_socket(
            sock,
            seen.bytes(),
            flags,
            crate::linux_unixconn::CONNECT_LIMIT,
        ) {
            Ok(()) => Answer::Return(0),
            Err(err) => Answer::Fail(err),
        }
    }
}
