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

use std::net::SocketAddr;

use pent_rules::LocalhostPorts;

mod facts;
mod host;
mod policy;
mod tables;

pub(crate) use facts::{parse_inet, SocketFacts, SOCKADDR_INET_LEN};
pub(crate) use host::{finish_on_host, start_on_host, HostConnection};
pub(crate) use pent_rules::is_loopback;
pub(crate) use policy::{decide, LoopbackDecision, PortPolicy};
pub(crate) use tables::{child_listens, HostTables};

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

#[cfg(test)]
mod tests;
