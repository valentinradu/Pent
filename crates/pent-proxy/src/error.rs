//! The errors of the proxy.

use crate::{ConfigError, DomainNameError};
use std::net::SocketAddr;

/// Errors that can occur in proxy operations.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// Failed to bind to address.
    #[error("Failed to bind to {addr}: {source}")]
    Bind {
        /// The address that the proxy tried to bind.
        addr: SocketAddr,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },

    /// DNS resolution failed.
    #[error("DNS resolution failed for {domain}: {message}")]
    DnsResolution {
        /// The name that the proxy tried to resolve.
        domain: String,
        /// The reason.
        message: String,
    },

    /// Domain blocked by allowlist.
    #[error("Domain blocked: {domain}")]
    DomainBlocked {
        /// The blocked domain, or a description of the blocked destination.
        domain: String,
    },

    /// The destination address is not a public address.
    #[error("Destination {addr} blocked: the address is {reason}")]
    NonPublicDestination {
        /// The destination.
        addr: SocketAddr,
        /// The address range of the destination (for example `loopback`).
        reason: String,
    },

    /// A domain name or an allowlist pattern is not valid.
    #[error("Invalid domain name: {0}")]
    InvalidDomain(#[from] DomainNameError),

    /// The proxy configuration is not valid.
    #[error("Invalid proxy configuration: {0}")]
    Config(#[from] ConfigError),

    /// The client did not complete the proxy handshake in time.
    #[error("The client did not complete the proxy handshake in time")]
    HandshakeTimeout,

    /// The client closed the connection while its question waited.
    #[error("The client closed the connection before the answer")]
    ClientGone,

    /// TCP connection failed.
    #[error("TCP connection to {addr} failed: {source}")]
    TcpConnection {
        /// The destination.
        addr: SocketAddr,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Server shutdown error.
    #[error("Server shutdown error: {0}")]
    Shutdown(String),

    /// A listener from another process cannot be used.
    #[error("Cannot use the listener: {0}")]
    Listener(#[source] std::io::Error),

    /// Internal error.
    #[error("Internal error: {0}")]
    Internal(String),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;
