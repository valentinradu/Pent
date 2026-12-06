//! The loopback of the host: what counts as the loopback, the ports that a
//! run opens there, and the control ports.
//!
//! The proxy, the recorders and the summary all decide what "the loopback"
//! is. They use the functions of this module, so the three always agree.

use std::net::IpAddr;
use std::num::NonZeroU16;

/// The TCP ports on the loopback of the host that a run opens.
///
/// The child has its own network namespace, so it cannot reach a service on
/// the loopback of the host (`127.0.0.1`, `::1`). This value opens such
/// ports, for the supervisor of the sandbox and for the proxy. A server that
/// the child itself runs on its own loopback needs no port here.
///
/// The list is sorted and holds each port one time. The default opens no
/// port. A control port of [`CONTROL_PORTS`] has no special rule here: a
/// rule or a flag that names it opens it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalhostPorts(Vec<NonZeroU16>);

impl LocalhostPorts {
    /// Make the value from `ports`. The order does not matter, and a port
    /// that occurs more than one time counts one time.
    #[must_use]
    pub fn new(ports: impl IntoIterator<Item = NonZeroU16>) -> Self {
        let mut ports: Vec<NonZeroU16> = ports.into_iter().collect();
        ports.sort_unstable();
        ports.dedup();
        Self(ports)
    }

    /// Return true if the run opens `port`. Port 0 is never open.
    #[must_use]
    pub fn permits(&self, port: u16) -> bool {
        NonZeroU16::new(port).is_some_and(|port| self.0.binary_search(&port).is_ok())
    }

    /// Return true if the value opens no port.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The number of open ports.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The open ports, in increasing order.
    #[must_use]
    pub fn as_slice(&self) -> &[NonZeroU16] {
        &self.0
    }
}

impl FromIterator<NonZeroU16> for LocalhostPorts {
    fn from_iter<I: IntoIterator<Item = NonZeroU16>>(ports: I) -> Self {
        Self::new(ports)
    }
}

/// The well-known control ports on the loopback. A program that reaches one
/// of them can run code on the host, outside every rule of pent. The watch
/// guard blocks them ([`crate::GuardClass::ControlPort`]); a profile can
/// still name one, and then `pent run` opens it.
///
/// Keep this list as data in one place: a user setting can extend it later.
pub const CONTROL_PORTS: &[(u16, &str)] = &[
    (2375, "Docker API"),
    (2376, "Docker API"),
    (9222, "browser debug port"),
    (9229, "Node.js inspector"),
];

/// Return the name of the service of a control port, or `None` for another
/// port. See [`CONTROL_PORTS`].
#[must_use]
pub fn control_port(port: u16) -> Option<&'static str> {
    CONTROL_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, name)| *name)
}

/// Return true for an address that reaches the loopback: `127.0.0.0/8`,
/// `::1` and the IPv4-mapped form `::ffff:127.0.0.0/104`.
///
/// A NAT64 form of a loopback address (`64:ff9b::7f00:1`) goes to the NAT64
/// gateway, not to the loopback, so it does not count.
#[must_use]
pub fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Return true for the name `localhost` or a name below it, in any case and
/// with or without the trailing dot. The resolver answers these names with
/// a loopback address (RFC 6761).
#[must_use]
pub fn is_localhost_name(name: &str) -> bool {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    name == "localhost" || name.ends_with(".localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_addresses_are_the_loopback() {
        for text in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"] {
            assert!(text.parse().is_ok_and(is_loopback), "{text}");
        }
        for text in [
            "10.0.0.1",
            "0.0.0.0",
            "::",
            "64:ff9b::7f00:1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!text.parse().is_ok_and(is_loopback), "{text}");
        }
    }

    #[test]
    fn localhost_names() {
        for name in ["localhost", "LocalHost.", "api.localhost"] {
            assert!(is_localhost_name(name), "{name}");
        }
        for name in ["localhost.example", "notlocalhost", "local", ""] {
            assert!(!is_localhost_name(name), "{name}");
        }
    }

    #[test]
    fn localhost_ports_are_sorted_and_permit_only_their_ports() {
        let port = |n: u16| NonZeroU16::new(n).unwrap_or(NonZeroU16::MIN);
        let none = LocalhostPorts::default();
        assert!(none.is_empty());
        assert!(!none.permits(5432));
        assert!(!none.permits(0));
        let ports = LocalhostPorts::new([port(6379), port(5432), port(6379)]);
        assert_eq!(ports.as_slice(), &[port(5432), port(6379)]);
        assert_eq!(ports.len(), 2);
        assert!(ports.permits(5432));
        assert!(ports.permits(6379));
        assert!(!ports.permits(5433));
        assert!(!ports.permits(0));
        assert_eq!(ports, [port(5432), port(6379)].into_iter().collect());
        // A rule can name a control port, and then the port is open.
        let docker = LocalhostPorts::new([port(2375)]);
        assert!(docker.permits(2375));
        assert!(!docker.permits(2376));
    }

    #[test]
    fn control_ports_have_a_name() {
        assert_eq!(control_port(2375), Some("Docker API"));
        assert_eq!(control_port(9222), Some("browser debug port"));
        assert_eq!(control_port(5432), None);
    }
}
