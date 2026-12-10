//! The watch event of one connection attempt.

use super::handshake::{Protocol, Target};
use crate::{DomainName, SharedState};
use pent_rules::{Outcome, WatchEvent};
use std::net::IpAddr;

/// The data for the watch event of one connection attempt.
///
/// The proxy sends exactly one [`WatchEvent::Connect`] for each connection
/// attempt. It sends the event when it knows the outcome. If the task ends
/// before that (for example on an I/O error), the drop sends the event with
/// [`Outcome::Allowed`], because the policy did not reject the connection.
pub(super) struct ConnectRecord<'a> {
    state: &'a SharedState,
    protocol: Protocol,
    port: u16,
    /// The domain that the client asked for (SOCKS5 ATYP=3 or a CONNECT
    /// host), normalized.
    requested: Option<String>,
    /// The name in the TLS SNI or in the HTTP `Host` header, normalized.
    pub(super) peeked: Option<String>,
    /// A domain from the DNS cache for the destination IP address.
    pub(super) cached: Option<String>,
    /// The destination IP address that the client asked for.
    ip: Option<IpAddr>,
    /// True after the proxy sent the event.
    sent: bool,
}

impl<'a> ConnectRecord<'a> {
    pub(super) fn new(state: &'a SharedState, protocol: Protocol, target: &Target) -> Self {
        let (requested, ip) = match target {
            Target::Ip(addr) => (None, Some(addr.ip())),
            Target::Domain { host, .. } => {
                // A name that is not valid has no normalized form. The event
                // then uses the lowercase name without the trailing dot.
                let name = host.parse::<DomainName>().map_or_else(
                    |_| host.trim_end_matches('.').to_ascii_lowercase(),
                    String::from,
                );
                (Some(name), None)
            }
        };
        Self {
            state,
            protocol,
            port: target.port(),
            requested,
            peeked: None,
            cached: None,
            ip,
            sent: false,
        }
    }

    /// The best name that the proxy knows for the destination: the requested
    /// domain, else the SNI or `Host` name, else the cached domain, else the
    /// IP address as text.
    ///
    /// A name below `localhost` that the client did not request (an SNI, a
    /// `Host` header, a cached name) never names a destination that is not
    /// a loopback address: the event then names the address. Else a
    /// connection to a public address with the SNI `x.localhost` would read
    /// as the request of a port on localhost, and an answer to it would
    /// open the loopback of the host.
    pub(super) fn host(&self) -> String {
        if let Some(requested) = &self.requested {
            return requested.clone();
        }
        let remote = self.ip.filter(|ip| !pent_rules::is_loopback(*ip));
        // Each name gets the filter on its own: a localhost name that the
        // program sent must not hide the name of the cache.
        let fits = |name: &&String| !(remote.is_some() && pent_rules::is_localhost_name(name));
        self.peeked
            .as_ref()
            .filter(fits)
            .or(self.cached.as_ref().filter(fits))
            .cloned()
            .or_else(|| self.ip.map(|ip| ip.to_string()))
            .unwrap_or_default()
    }

    /// Send no event for this attempt.
    pub(super) fn discard(&mut self) {
        self.sent = true;
    }

    /// Send the event with `outcome`, if the proxy did not send it before.
    pub(super) fn finish(&mut self, outcome: Outcome) {
        if self.sent {
            return;
        }
        self.sent = true;
        self.state.emit(WatchEvent::Connect {
            host: self.host(),
            port: self.port,
            protocol: self.protocol.net_protocol(),
            outcome,
        });
    }
}

impl Drop for ConnectRecord<'_> {
    fn drop(&mut self) {
        self.finish(Outcome::Allowed);
    }
}
