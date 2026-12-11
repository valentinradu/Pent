//! Domain-filtered proxy for sandbox network isolation.
//!
//! `pent-proxy` provides DNS + TCP proxying with domain allowlist enforcement.
//! Sandboxed processes can only reach the internet through this proxy,
//! which enforces domain-level access control.
//!
//! # Architecture
//!
//! ```text
//! Sandboxed Process
//!       |
//!       | (only allowed outbound)
//!       v
//! pent-proxy (127.0.0.1:PROXY_PORT)
//!       |
//!       +-- DNS Server (intercepts queries)
//!       |      |
//!       |      +-- allowed domain? --> resolve via upstream
//!       |      +-- blocked domain? --> return NXDOMAIN
//!       |
//!       +-- TCP Proxy (forwards connections)
//!              |
//!              +-- destination in resolved set? --> forward
//!              +-- unknown destination? --> reject
//! ```
//!
//! # Components
//!
//! - `DnsServer`: Intercepts DNS queries, resolves only allowed domains
//! - `TcpProxy`: Forwards TCP connections to resolved (allowed) destinations
//! - [`DomainFilter`]: Matches domains against allowlist (supports wildcards)
//! - [`ProxyServer`]: Combined DNS + TCP proxy server
//!
//! # Usage
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use pent_proxy::{ProxyConfig, ProxyServer};
//!
//! let config = ProxyConfig {
//!     domain_allowlist: vec![
//!         "api.anthropic.com".to_string(),
//!         "*.github.com".to_string(),
//!     ],
//!     ..ProxyConfig::default()
//! };
//!
//! let handle = ProxyServer::new(config)?.start().await?;
//! println!("the proxy listens on {:?}", handle.proxy_addr());
//! handle.shutdown().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Security Model
//!
//! - Binds to `127.0.0.1` only (not reachable from network)
//! - Sandboxed processes forced to use this proxy via network namespace
//! - On Linux, the proxy has no host listener: it serves on listeners that
//!   the child made in its own network namespace
//!   ([`ProxyHandle::attach_listeners`])
//! - No authentication needed (localhost-only binding is the security boundary)
//! - The TCP proxy rejects destinations that are not public addresses
//!   (loopback, private, link-local and similar ranges), unless
//!   [`ProxyConfig::private_destinations`] permits them. This also stops DNS
//!   rebinding to the host.
//! - On ports 443 and 80 the TCP proxy reads the TLS SNI or the HTTP `Host`
//!   header and checks it against the allowlist. ECH and an encrypted inner
//!   `Host` header can hide the real host; the proxy cannot see them.
//!

mod cache;
mod decider;
mod dns;
mod error;
mod filter;
mod inspect;
mod netaddr;
mod peer;
mod proxy;
mod server;
mod state;
#[cfg(test)]
mod test_support;

pub(crate) use cache::{ResolutionCache, ResolvedAddress};
pub use decider::{DecisionFuture, DomainDecider, DomainVerdict};
pub(crate) use dns::{DnsServer, DnsServerConfig};
pub use error::ProxyError;
pub use filter::{DomainFilter, DomainMatch};
pub use inspect::InspectPorts;
pub use netaddr::PrivateDestinations;
pub(crate) use pent_rules::{DomainName, DomainNameError};
pub(crate) use proxy::{TcpProxy, TcpProxyConfig};
pub use server::{ConfigError, ExternalListeners, ProxyConfig, ProxyHandle, ProxyServer};
pub(crate) use state::SharedState;

/// Result type for proxy operations.
pub type Result<T> = std::result::Result<T, ProxyError>;

// ── Lock helpers ─────────────────────────────────────────────────────────────
//
// These centralise the `unwrap_or_else(|e| e.into_inner())` poisoning-recovery
// pattern so it isn't repeated at every lock site.

fn read_lock<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_lock<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
