//! The configuration of the combined proxy server, and its conversion from
//! the settings of `pent.toml`.

use crate::{DnsServerConfig, PrivateDestinations, TcpProxyConfig};
use pent_rules::LocalhostPorts;
use std::net::SocketAddr;
use std::sync::Arc;

/// Configuration for the combined proxy server.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// DNS server bind address.
    /// Default: `127.0.0.1:0` (loopback, OS-assigned port)
    pub dns_bind_addr: SocketAddr,

    /// TCP proxy bind address.
    /// Default: `127.0.0.1:0` (loopback, OS-assigned port)
    pub proxy_bind_addr: SocketAddr,

    /// Upstream DNS servers.
    /// Default: `None` (use system resolvers from `/etc/resolv.conf`)
    ///
    /// If `None`, reads system DNS configuration at startup.
    /// This respects VPNs, corporate DNS, and user preferences.
    pub upstream_dns: Option<Vec<SocketAddr>>,

    /// Domain allowlist.
    /// Supports exact matches and wildcards (`*.github.com`).
    pub domain_allowlist: Vec<String>,

    /// Maximum DNS TTL.
    ///
    /// The proxy uses the upstream TTL, but not more than this value, for
    /// the TTL in the DNS response and for the expiry of the IP-to-domain
    /// cache.
    /// Default: 5 minutes
    pub dns_ttl: std::time::Duration,

    /// Minimum DNS TTL.
    ///
    /// The proxy increases a shorter upstream TTL to this value, so that the
    /// cache does not change too frequently. `dns_ttl` has priority if it is
    /// smaller.
    /// Default: 30 seconds
    pub dns_min_ttl: std::time::Duration,

    /// TCP connection timeout.
    /// Default: 30 seconds
    pub tcp_connect_timeout: std::time::Duration,

    /// TCP idle timeout (connection closed if no data flows).
    /// Default: 5 minutes
    pub tcp_idle_timeout: std::time::Duration,

    /// Time limit for the SOCKS5 or HTTP CONNECT handshake of a client.
    /// Default: 10 seconds
    pub handshake_timeout: std::time::Duration,

    /// Policy for destinations that are not public addresses (loopback,
    /// private, link-local and similar ranges).
    /// Default: [`PrivateDestinations::Deny`]
    pub private_destinations: PrivateDestinations,

    /// The TCP ports on the loopback of the host that a client can reach
    /// through the proxy, as `localhost` or as a loopback address.
    /// Default: no port
    pub localhost_ports: LocalhostPorts,

    /// Optional channel for structured events (one for each DNS query and
    /// each connection, allowed or denied). `pent run` uses it to record
    /// the denials.
    pub event_tx: Option<tokio::sync::mpsc::UnboundedSender<pent_rules::WatchEvent>>,

    /// The decider of a connection to a domain that the allowlist does not
    /// hold (`pent run`). Default: none.
    pub decider: Option<Arc<dyn crate::DomainDecider>>,

    /// The ports where the proxy reads the host name of the client (the
    /// SNI of TLS, the `Host` header of HTTP).
    /// Default: 443 for TLS and 80 for HTTP
    pub inspect_ports: crate::InspectPorts,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        const LOCALHOST_ANY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Self {
            dns_bind_addr: LOCALHOST_ANY,
            proxy_bind_addr: LOCALHOST_ANY,
            upstream_dns: None,       // Use system resolvers
            domain_allowlist: vec![], // Populated from settings per-assistant
            event_tx: None,
            decider: None,
            dns_ttl: std::time::Duration::from_secs(300),
            dns_min_ttl: std::time::Duration::from_secs(30),
            tcp_connect_timeout: std::time::Duration::from_secs(30),
            tcp_idle_timeout: std::time::Duration::from_secs(300),
            handshake_timeout: std::time::Duration::from_secs(10),
            private_destinations: PrivateDestinations::Deny,
            localhost_ports: LocalhostPorts::default(),
            inspect_ports: crate::InspectPorts::default(),
        }
    }
}

impl ProxyConfig {
    /// Create a new config with the given domain allowlist.
    ///
    /// The domain allowlist is agent-specific and should be obtained from
    /// `AgoConfig::get_domain_allowlist(assistant_name)` which combines:
    /// - Global `containment.domain_allowlist`
    /// - Per-assistant `assistant.{name}.domain_allowlist`
    ///
    /// Example domains per use case:
    /// - Claude: `api.anthropic.com`, `*.anthropic.com`
    /// - Aider: `api.openai.com`, `api.anthropic.com`, `*.aider.chat`
    /// - Common: `*.github.com`, `*.githubusercontent.com`, `pypi.org`, `npmjs.org`
    #[cfg(test)]
    #[must_use]
    pub fn with_allowlist(domains: Vec<String>) -> Self {
        Self {
            domain_allowlist: domains,
            ..Default::default()
        }
    }

    /// Make the DNS server configuration for the bind address `bind_addr`.
    pub(super) fn dns_config(&self, bind_addr: SocketAddr) -> DnsServerConfig {
        DnsServerConfig {
            bind_addr,
            upstream: self.upstream_dns.clone(),
            ttl: self.dns_ttl,
            min_ttl: self.dns_min_ttl,
            ..Default::default()
        }
    }

    /// Make the TCP proxy configuration for the bind address `bind_addr`.
    pub(super) fn tcp_config(&self, bind_addr: SocketAddr) -> TcpProxyConfig {
        TcpProxyConfig {
            bind_addr,
            connect_timeout: self.tcp_connect_timeout,
            idle_timeout: self.tcp_idle_timeout,
            handshake_timeout: self.handshake_timeout,
            private_destinations: self.private_destinations,
            localhost_ports: self.localhost_ports.clone(),
            inspect_ports: self.inspect_ports,
            ..Default::default()
        }
    }
}

/// An error in the conversion of `ProxySettings` into a [`ProxyConfig`].
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// An `upstream_dns` entry is not a valid socket address.
    #[error("Invalid upstream_dns entry {entry:?}: {source}")]
    InvalidUpstreamDns {
        /// The entry from the settings.
        entry: String,
        /// The parse error.
        #[source]
        source: std::net::AddrParseError,
    },
    /// The most accesses that wait for questions is not below the limit of
    /// the slots of a server, so the waits could hold each slot.
    #[error(
        "the most accesses that wait for questions ({questions}) must be below the limit of the {server} ({slots})"
    )]
    QuestionLimit {
        /// The most waits: the limit of the names that wait (see
        /// `SharedState::question_limit`) times the waits of one name.
        questions: usize,
        /// The server: "DNS queries" or "proxy connections".
        server: &'static str,
        /// The limit of the slots of the server.
        slots: usize,
    },
}

/// Convert a `ProxySettings` fragment (from `pent-settings`) into a `ProxyConfig`.
///
/// Returns [`ConfigError::InvalidUpstreamDns`] if any `upstream_dns` entry
/// cannot be parsed as a `SocketAddr`.  All other fields have infallible
/// defaults.
impl TryFrom<&pent_settings::ProxySettings> for ProxyConfig {
    type Error = ConfigError;

    fn try_from(settings: &pent_settings::ProxySettings) -> std::result::Result<Self, ConfigError> {
        // The domains come from the profile, not from the settings. The
        // caller sets `domain_allowlist`.
        let mut config = Self::default();
        if let Some(ttl) = settings.dns_ttl_seconds {
            config.dns_ttl = std::time::Duration::from_secs(u64::from(ttl));
        }
        if let Some(t) = settings.tcp_connect_timeout_secs {
            config.tcp_connect_timeout = std::time::Duration::from_secs(t);
        }
        if let Some(t) = settings.tcp_idle_timeout_secs {
            config.tcp_idle_timeout = std::time::Duration::from_secs(t);
        }
        if let Some(policy) = settings.private_destinations {
            config.private_destinations = policy;
        }
        if let Some(upstream) = &settings.upstream_dns {
            let addrs = upstream
                .iter()
                .map(|entry| {
                    entry
                        .parse::<SocketAddr>()
                        .map_err(|source| ConfigError::InvalidUpstreamDns {
                            entry: entry.clone(),
                            source,
                        })
                })
                .collect::<std::result::Result<Vec<_>, _>>()?;
            config.upstream_dns = Some(addrs);
        }
        Ok(config)
    }
}
