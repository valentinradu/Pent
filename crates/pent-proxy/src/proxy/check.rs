//! This module checks a target against the policy. It checks the loopback
//! of the host, the allowlist, the DNS cache and the type of address. It
//! also checks the host name in the first client data.

use super::handshake::Target;
use super::record::ConnectRecord;
use super::TcpProxy;
use crate::inspect::Inspect;
use crate::netaddr::{self, PrivateDestinations};
use crate::{DomainName, ProxyError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The answer of the policy for a target on the loopback of the host.
pub(super) enum LocalTarget {
    /// The target is not on the loopback, or the settings decide it (an
    /// allowlisted `localhost` with `private_destinations = "allow"`). The
    /// other checks decide.
    Other,
    /// The policy opens the port. The proxy connects to these addresses.
    Open(Vec<SocketAddr>),
    /// The policy closes the port.
    Refused(ProxyError),
    /// The target is a listener of pent itself. The proxy sends no watch
    /// event for it: no rule can open the port, so no question must
    /// propose it.
    Own(ProxyError),
}

impl TcpProxy {
    /// Decide a target on the loopback of the host.
    ///
    /// The target must name the loopback itself: `localhost`, a name below
    /// it, or a loopback address. The proxy does not resolve the name, so
    /// the resolver cannot give another address for it.
    ///
    /// The proxy never connects to its own listener: a client could chain
    /// requests through the proxy and use up its connections. The policy
    /// opens the ports of
    /// [`TcpProxyConfig::localhost_ports`](super::TcpProxyConfig::localhost_ports).
    pub(super) fn local_grant(&self, target: &Target) -> LocalTarget {
        let port = target.port();
        let addrs = match target {
            Target::Ip(addr) if pent_rules::is_loopback(addr.ip()) => vec![*addr],
            Target::Domain { host, .. } if pent_rules::is_localhost_name(host) => vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            ],
            Target::Ip(_) | Target::Domain { .. } => return LocalTarget::Other,
        };
        let error = || {
            let addr = addrs
                .first()
                .copied()
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
            ProxyError::NonPublicDestination {
                addr,
                reason: "loopback".to_string(),
            }
        };
        let own = self.config.bind_addr.port();
        if (own != 0 && port == own) || self.config.own_ports.contains(&port) {
            return LocalTarget::Own(error());
        }
        if !self.config.localhost_ports.permits(port) {
            if self.config.private_destinations == PrivateDestinations::Allow {
                // The settings can still permit an allowlisted
                // `localhost`, as before the port rules.
                return LocalTarget::Other;
            }
            return LocalTarget::Refused(error());
        }
        LocalTarget::Open(addrs)
    }

    /// Check a target against the policy, and return the addresses that the
    /// proxy can connect to.
    ///
    /// The function puts the names that it finds in `record`. A wait for a
    /// question ends when `gone` ends (the client closed the connection):
    /// then [`ProxyError::ClientGone`].
    pub(super) async fn check_target(
        &self,
        target: &Target,
        record: &mut ConnectRecord<'_>,
        gone: impl std::future::Future<Output = ()>,
    ) -> Result<Vec<SocketAddr>> {
        match target {
            Target::Ip(addr) => {
                record.cached = self.state.lookup_resolved(&addr.ip());
                self.verify_destination(addr)?;
                Ok(vec![*addr])
            }
            Target::Domain { host, port } => {
                let checked = host.parse::<DomainName>()?;
                let verdict = self.state.decide_domain_until(&checked, gone).await;
                let Some(verdict) = verdict else {
                    return Err(ProxyError::ClientGone);
                };
                if verdict != crate::DomainVerdict::Allow {
                    return Err(ProxyError::DomainBlocked {
                        domain: checked.into(),
                    });
                }
                let name = String::from(checked);

                // Resolve the exact normalized name that the allowlist check used.
                let resolved: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), *port))
                    .await
                    .map_err(|e| ProxyError::DnsResolution {
                        domain: name.clone(),
                        message: e.to_string(),
                    })?
                    .collect();
                if resolved.is_empty() {
                    return Err(ProxyError::DnsResolution {
                        domain: name,
                        message: "no addresses returned".to_string(),
                    });
                }

                let mut rejected = None;
                let permitted: Vec<SocketAddr> = resolved
                    .into_iter()
                    .filter(|addr| match self.non_public_reason(addr.ip()) {
                        Some(reason) => {
                            rejected = Some((*addr, reason));
                            false
                        }
                        None => true,
                    })
                    .collect();
                if permitted.is_empty() {
                    if let Some((addr, reason)) = rejected {
                        return Err(ProxyError::NonPublicDestination {
                            addr,
                            reason: reason.to_string(),
                        });
                    }
                }
                Ok(permitted)
            }
        }
    }

    /// Return the reason why the policy rejects `ip` as a non-public address.
    fn non_public_reason(&self, ip: IpAddr) -> Option<netaddr::NonPublic> {
        match self.config.private_destinations {
            PrivateDestinations::Allow => None,
            PrivateDestinations::Deny => netaddr::classify(ip),
        }
    }

    /// Verify that the destination is allowed: it must be a public address
    /// (unless the configuration permits private destinations), and the DNS
    /// server must have resolved it from an allowed domain.
    ///
    /// # Arguments
    /// * `dest` - Destination address
    ///
    /// # Returns
    /// * `Ok(domain)` - The domain this IP was resolved from
    /// * `Err(ProxyError::NonPublicDestination)` - The address is not public
    /// * `Err(ProxyError::DomainBlocked)` - IP not in resolution cache
    pub(super) fn verify_destination(&self, dest: &SocketAddr) -> Result<String> {
        self.check_public(dest)?;
        self.state
            .lookup_resolved(&dest.ip())
            .ok_or_else(|| ProxyError::DomainBlocked {
                domain: format!(
                    "{} port {}: the proxy DNS did not resolve this IP address",
                    dest.ip(),
                    dest.port()
                ),
            })
    }

    /// Reject a destination that is not a public address, unless the
    /// configuration permits private destinations.
    fn check_public(&self, dest: &SocketAddr) -> Result<()> {
        if let Some(reason) = self.non_public_reason(dest.ip()) {
            return Err(ProxyError::NonPublicDestination {
                addr: *dest,
                reason: reason.to_string(),
            });
        }
        Ok(())
    }

    /// Check the host name in the TLS SNI or the HTTP `Host` header.
    ///
    /// If the client data contains a host name, the policy must permit it.
    /// A name equal to the domain of the request, or one that the DNS
    /// server resolved to its address, has its decision already. Another
    /// name needs the allowlist or a decision that the decider knows; it
    /// asks no question. If the
    /// data contains no name (for example with ECH, or for a protocol that
    /// the proxy cannot read), the checks before the connect are the only
    /// checks.
    ///
    /// Returns the normalized host name, if the data contains a valid name.
    pub(super) async fn check_requested_host(
        &self,
        target: &Target,
        kind: Inspect,
        data: &[u8],
    ) -> Result<Option<String>> {
        let Some(raw) = kind.host_name(data) else {
            return Ok(None);
        };
        let name = raw.parse::<DomainName>().ok();
        // The name of the request, or a name that the DNS server resolved
        // to the address of the request, has its decision already.
        let decided = match (&name, target) {
            (Some(n), Target::Domain { host, .. }) => {
                host.parse::<DomainName>().ok().as_ref() == Some(n)
            }
            (Some(n), Target::Ip(addr)) => self
                .state
                .lookup_resolved_all(&addr.ip())
                .iter()
                .any(|resolved| resolved == n.as_str()),
            (None, _) => false,
        };
        // Another name (domain fronting) asks no question: the tunnel is
        // open already, and the TLS client would wait for the answer. Only
        // the allowlist or a decision that the chain knows permits it.
        let allowed = decided || name.as_ref().is_some_and(|n| self.state.permits_now(n));
        if allowed {
            return Ok(name.map(String::from));
        }
        Err(ProxyError::DomainBlocked { domain: raw })
    }
}
