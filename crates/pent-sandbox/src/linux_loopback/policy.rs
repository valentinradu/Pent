//! The decision for a TCP connection to a loopback port: the policy of
//! the port, and a server of the child.

use pent_rules::{LocalhostPorts, Outcome};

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
