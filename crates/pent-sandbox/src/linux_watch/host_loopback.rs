//! The control of a TCP connection to the loopback: the supervisor
//! connects to a port of the host that the policy opens, or asks the
//! decider about it.

use std::net::SocketAddr;
use std::os::fd::RawFd;

use pent_rules::{Outcome, WatchEvent};

use super::notif::{fail_resp, give_resp, notif_id_valid, Answer};
use super::supervisor::Supervisor;
use super::workers::Pool;
use crate::linux_loopback::{self as loopback, LoopbackControl, LoopbackDecision, PortPolicy};

impl Supervisor {
    /// Control a `connect()` on a socket of another family: a TCP
    /// connection to the loopback goes to the host when the policy opens
    /// the port. See [`crate::linux_loopback`].
    ///
    /// The supervisor reads the address one time. It connects to the host
    /// with that copy, so another thread cannot change the target. Every
    /// other call keeps `CONTINUE` and runs in the namespace of the child.
    pub(super) fn control_loopback(
        &mut self,
        notif: &libc::seccomp_notif,
        sock: &crate::linux_unixconn::ChildSocket,
        sockfd: RawFd,
        addr: u64,
        len: u64,
    ) {
        let tid = notif.pid;
        match &self.loopback {
            // The loopback of the child is the loopback of the host.
            LoopbackControl::Shared => return,
            // No port opens and no decider asks: the call stays in the
            // namespace of the child at no cost.
            LoopbackControl::Private { ports, .. }
                if ports.is_empty() && self.decider.is_none() =>
            {
                return
            }
            LoopbackControl::Private { .. } => {}
        }
        let Some(dest) = self.loopback_dest(tid, sock, addr, len) else {
            return;
        };
        let port = dest.port();
        let LoopbackControl::Private { ports, pent } = &self.loopback else {
            return;
        };
        // A listener of pent in the namespace of the child (the proxy, the
        // DNS server): the connection stays there, with no event and no
        // look at the tables.
        if pent.contains(&dest) {
            return;
        }
        let policy = PortPolicy::of(ports, port);
        // A closed port stays in the namespace of the child whatever it
        // listens on. Without a decider, the supervisor needs no look at
        // the sockets of the child: the proxy port and the DNS port pay
        // nothing.
        if policy != PortPolicy::Open && self.decider.is_none() {
            return;
        }
        // A closed port asks only when the host serves it. Nothing serves
        // it: the call stays in the namespace of the child, with no
        // question and no look at the sockets of the child. A port that an
        // answer or a rule allows already needs no look at the tables,
        // which can miss a server that started a moment ago.
        let allowed = policy == PortPolicy::Closed
            && std::num::NonZeroU16::new(port).is_some_and(|p| {
                self.decider.as_ref().is_some_and(|d| {
                    d.known(&pent_rules::Request::Localhost(p)) == Some(pent_rules::Decision::Allow)
                })
            });
        let host_serves = self.decider.is_some()
            && policy == PortPolicy::Closed
            && (allowed || self.host_tables.listens(dest));
        if policy == PortPolicy::Closed && !host_serves {
            return;
        }
        let mut decision = loopback::decide(policy, || loopback::child_listens(tid, dest));
        let mut decided = false;
        if decision == LoopbackDecision::Refuse && host_serves {
            let Some(served) = self.decide_served_port(notif.id, tid, sockfd, dest) else {
                return;
            };
            decided = served == LoopbackDecision::Host;
            decision = served;
        }
        let event =
            decision
                .outcome()
                .filter(|_| decided)
                .map(|outcome| WatchEvent::LocalhostConnect {
                    port,
                    process: self.procs.get(tid),
                    outcome,
                });
        if decision == LoopbackDecision::Host
            && !self.give_host_connection(notif.id, tid, sockfd, dest, &event)
        {
            return;
        }
        self.out.extend(event);
    }

    /// Read the destination of a `connect()` on the socket `sock` from the
    /// address at `addr` in the memory of `tid`.
    ///
    /// Return `None` when the kernel must answer: the socket is not a new
    /// TCP socket, or the address is not a loopback address that the
    /// socket takes. The call then stays in the namespace of the child.
    fn loopback_dest(
        &self,
        tid: u32,
        sock: &crate::linux_unixconn::ChildSocket,
        addr: u64,
        len: u64,
    ) -> Option<SocketAddr> {
        let domain = sock.domain();
        if sock.kind() != libc::SOCK_STREAM || !matches!(domain, libc::AF_INET | libc::AF_INET6) {
            return None;
        }
        let facts = loopback::SocketFacts::of(sock.fd(), domain)?;
        let mut raw = [0u8; loopback::SOCKADDR_INET_LEN];
        let want = usize::try_from(len)
            .unwrap_or(0)
            .min(loopback::SOCKADDR_INET_LEN);
        let buf = raw.get_mut(..want)?;
        let n = self.read_remote(tid, addr, buf);
        let dest = raw
            .get(..n)
            .and_then(|bytes| loopback::parse_inet(bytes, domain))?;
        // A socket that is connecting or connected, another protocol, or an
        // address that the kernel refuses for this socket: the kernel
        // answers. The call stays in the namespace of the child.
        if dest.port() == 0 || !loopback::is_loopback(dest.ip()) || !facts.takes(dest) {
            return None;
        }
        Some(dest)
    }

    /// Decide a port of the host that the policy does not open and that the
    /// host serves: with a known decision of the decider, or with a
    /// question in a worker thread.
    ///
    /// Return `Host` for a known "allow", and `Refuse` when no question can
    /// start. Return `None` when the supervisor has its answer: a known
    /// "deny" (with its event), or a worker that asks, answers and sends
    /// the event.
    fn decide_served_port(
        &mut self,
        id: u64,
        tid: u32,
        sockfd: RawFd,
        dest: SocketAddr,
    ) -> Option<LoopbackDecision> {
        let port = dest.port();
        let known = std::num::NonZeroU16::new(port).and_then(|p| {
            self.decider
                .as_ref()
                .and_then(|d| d.known(&pent_rules::Request::Localhost(p)))
        });
        match known {
            Some(pent_rules::Decision::Allow) => Some(LoopbackDecision::Host),
            Some(pent_rules::Decision::Deny) => {
                self.answer = Answer::Fail(libc::ECONNREFUSED);
                self.out.push(WatchEvent::LocalhostConnect {
                    port,
                    process: self.procs.get(tid),
                    outcome: Outcome::Denied,
                });
                None
            }
            None => {
                if self.ask_port(id, tid, sockfd, dest) {
                    // A worker thread asks, answers and sends the event.
                    return None;
                }
                Some(LoopbackDecision::Refuse)
            }
        }
    }

    /// Connect to the port `dest` of the host and give the socket to the
    /// socket `sockfd` of the child, for the notification `id`.
    ///
    /// Return true when the supervisor answers with the socket and the
    /// caller records `event`. Return false when the call has its answer
    /// without the event: the task died, the connection failed, or a
    /// worker thread now owns the answer and the event.
    fn give_host_connection(
        &mut self,
        id: u64,
        tid: u32,
        sockfd: RawFd,
        dest: SocketAddr,
        event: &Option<WatchEvent>,
    ) -> bool {
        // A dead task must get no descriptor, and its identifier can
        // belong to another process now.
        if !self.id_valid(id) {
            return false;
        }
        let flags = crate::linux_unixconn::fd_flags(tid, sockfd);
        let conn = match loopback::start_on_host(dest) {
            Ok(conn) => conn,
            Err(err) => {
                // Nothing serves the port on the host either, so the
                // run needs no rule for it.
                self.answer = Answer::Fail(err);
                return false;
            }
        };
        if conn.in_progress
            && !flags.nonblock
            && self.defer_connect(id, sockfd, flags, &conn, event.clone())
        {
            // The worker thread now owns the answer and the event. The
            // supervisor goes on with the next notification.
            drop(conn);
            return false;
        }
        match loopback::finish_on_host(conn, flags, crate::linux_unixconn::CONNECT_LIMIT) {
            Ok(conn) => {
                self.answer = Answer::Give {
                    fd: conn.fd,
                    at: sockfd,
                    cloexec: flags.cloexec,
                    error: if conn.in_progress {
                        libc::EINPROGRESS
                    } else {
                        0
                    },
                };
                true
            }
            Err(err) => {
                self.answer = Answer::Fail(err);
                false
            }
        }
    }

    /// Ask the decider about a port of the host that the policy does not
    /// open and that the host serves, in a worker thread. After an "allow"
    /// the worker checks the notification again, connects on the host and
    /// gives the socket to the child; after a "deny" the
    /// child gets `ECONNREFUSED`. The worker sends the event of the
    /// decision.
    ///
    /// Return false, and do nothing, when no decider is set or no worker
    /// can start: the call then stays in the namespace of the child.
    fn ask_port(&mut self, id: u64, tid: u32, sockfd: RawFd, dest: std::net::SocketAddr) -> bool {
        let Some(decider) = self.decider.clone() else {
            return false;
        };
        let Some(port) = std::num::NonZeroU16::new(dest.port()) else {
            return false;
        };
        if !self.id_valid(id) {
            return false;
        }
        let process = self.procs.get(tid);
        let flags = crate::linux_unixconn::fd_flags(tid, sockfd);
        self.defer_job(Pool::Question, move |listener| {
            let caller = crate::Caller::in_proc(
                process.name.clone(),
                crate::linux_procfacts::ProcRoot::Host,
                process.pid,
            );
            // The question waits until the answer, or until the call ends:
            // a signal or the end of the task makes the notification
            // invalid.
            let gone = || !notif_id_valid(listener, id);
            let decided = decider.decide(
                &caller,
                pent_rules::Request::Localhost(port),
                &crate::Waiter::new(&gone),
            );
            // The task can be gone after the wait: then no connection goes
            // to the service of the host.
            let Some(decision) = decided.filter(|_| notif_id_valid(listener, id)) else {
                return (fail_resp(id, libc::ECONNREFUSED), None);
            };
            let (resp, outcome) = match decision {
                pent_rules::Decision::Allow => {
                    let connected = crate::linux_loopback::start_on_host(dest).and_then(|conn| {
                        crate::linux_loopback::finish_on_host(
                            conn,
                            flags,
                            crate::linux_unixconn::CONNECT_LIMIT,
                        )
                    });
                    match connected {
                        Ok(conn) => {
                            let error = if conn.in_progress {
                                libc::EINPROGRESS
                            } else {
                                0
                            };
                            (
                                give_resp(listener, id, &conn.fd, sockfd, flags.cloexec, error),
                                Outcome::Allowed,
                            )
                        }
                        Err(err) => (fail_resp(id, err), Outcome::Allowed),
                    }
                }
                pent_rules::Decision::Deny => (fail_resp(id, libc::ECONNREFUSED), Outcome::Denied),
            };
            let event = WatchEvent::LocalhostConnect {
                port: port.get(),
                process,
                outcome,
            };
            (resp, Some(event))
        })
    }

    /// Let a worker thread wait for the blocking connection `conn` and then
    /// answer the notification `id`, so that one slow service of the host
    /// does not stop the other processes of the sandbox.
    ///
    /// The worker takes a copy of the socket and of the listener. It sends
    /// `event` when the connection completes. Return false, and do nothing,
    /// when the pool of connections is full or a copy fails:
    /// the supervisor then waits itself.
    fn defer_connect(
        &mut self,
        id: u64,
        at: RawFd,
        flags: crate::linux_unixconn::FdFlags,
        conn: &crate::linux_loopback::HostConnection,
        event: Option<WatchEvent>,
    ) -> bool {
        let Ok(fd) = conn.fd.try_clone() else {
            return false;
        };
        self.defer_job(Pool::Connect, move |listener| {
            let conn = crate::linux_loopback::HostConnection {
                fd,
                in_progress: true,
            };
            match crate::linux_loopback::finish_on_host(
                conn,
                flags,
                crate::linux_unixconn::CONNECT_LIMIT,
            ) {
                // The event goes only with a connection that completes.
                Ok(conn) => (
                    give_resp(listener, id, &conn.fd, at, flags.cloexec, 0),
                    event,
                ),
                Err(err) => (fail_resp(id, err), None),
            }
        })
    }
}
