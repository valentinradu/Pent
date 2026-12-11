//! TCP proxy for forwarding allowed connections.
//!
//! Forwards TCP connections only to allowed destinations: a domain on the
//! allowlist, or an IP address that the DNS server resolved from an allowed
//! domain.
//!
//! # Connection Flow
//!
//! ```text
//! Client connects to proxy
//!         |
//!         v
//! Read the SOCKS5 or HTTP CONNECT handshake (with a time limit)
//!         |
//!         +-- domain target --> allowlist check, resolve, drop non-public IPs
//!         |
//!         +-- IP target -----> non-public check, ResolutionCache.lookup(ip)
//!         |
//!         v
//! Connect, reply success
//!         |
//!         v
//! Port 443/80: read the TLS SNI or the HTTP Host header, check the allowlist
//!         |
//!         v
//! Relay data (idle timeout resets on each transfer)
//! ```
//!
//! # The loopback of the host
//!
//! A request for `localhost` (or a name below it) or for a loopback address
//! asks for a port on the loopback of the host. The proxy connects to such a
//! port when the port is in [`TcpProxyConfig::localhost_ports`]. The
//! allowlist, the DNS cache and the TLS SNI do not apply to it: the port is
//! the rule. A domain that resolves to a loopback address does not count, so
//! a rebound name still gets the rule for destinations that are not public.
//!
//! # Watch events
//!
//! The proxy sends one
//! [`WatchEvent::Connect`](pent_rules::WatchEvent::Connect) for each
//! connection attempt, if the configuration has an event channel. A domain
//! that does not resolve gets the outcome `Allowed`, because the policy
//! permitted it.
//!
//! # Proxy Protocol
//!
//! - **SOCKS5**: Standard SOCKS5 proxy protocol (CONNECT command only)
//! - **HTTP CONNECT**: `CONNECT host:port HTTP/1.1`
//! - **Plain HTTP**: `GET http://host/path HTTP/1.1`, the absolute form
//!   that a client sends for an `http://` URL when `HTTP_PROXY` names the
//!   proxy. The proxy forwards the request and sends no reply of its own,
//!   so the destination reaches the same checks as a tunnel and each
//!   refusal becomes a watch event. The new head of the
//!   request asks the server to close the connection after its answer
//!   ([`forward_head`](http::forward_head)), because the proxy checks the
//!   destination one time: a connection must carry one request only.
//!

mod check;
mod handshake;
mod http;
mod record;
mod relay;
mod socks5;

use crate::inspect::{self, Inspect, InspectPorts};
use crate::netaddr::PrivateDestinations;
use crate::{DomainName, ProxyError, Result, SharedState};
use check::LocalTarget;
use handshake::{negotiate, send_failure, send_success, Failure, Negotiated};
use pent_rules::{LocalhostPorts, Outcome};
use record::ConnectRecord;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::{debug, warn};

/// Configuration for the TCP proxy.
#[derive(Debug, Clone)]
pub struct TcpProxyConfig {
    /// Address to bind the proxy to.
    /// Default: `127.0.0.1:9300`
    pub bind_addr: SocketAddr,

    /// Connection timeout.
    /// Default: 30 seconds
    pub connect_timeout: Duration,

    /// Idle timeout. The proxy closes a connection when no data flows in
    /// either direction for this time. Each transfer resets the timer.
    /// Default: 5 minutes
    pub idle_timeout: Duration,

    /// Maximum concurrent connections.
    /// Default: 1000
    pub max_connections: usize,

    /// Time limit for the SOCKS5 or HTTP CONNECT handshake of a client. The
    /// same limit applies to the read of the TLS ClientHello or HTTP request
    /// head that the proxy inspects.
    /// Default: 10 seconds
    pub handshake_timeout: Duration,

    /// Policy for destinations that are not public addresses.
    /// Default: [`PrivateDestinations::Deny`]
    pub private_destinations: PrivateDestinations,

    /// The TCP ports on the loopback of the host that a client can reach.
    /// See the module documentation.
    /// Default: no port
    pub localhost_ports: LocalhostPorts,

    /// The ports of the other listeners of pent on the loopback of the host
    /// (the DNS server). The proxy never connects to them, as it never
    /// connects to `bind_addr`.
    /// Default: no port
    pub own_ports: Vec<u16>,

    /// The ports where the proxy reads the host name of the client (the
    /// SNI of TLS, the `Host` header of HTTP).
    /// Default: 443 for TLS and 80 for HTTP
    pub inspect_ports: InspectPorts,
}

impl Default for TcpProxyConfig {
    fn default() -> Self {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        const DEFAULT_BIND: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9300);
        Self {
            bind_addr: DEFAULT_BIND,
            connect_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(300),
            max_connections: 1000,
            handshake_timeout: Duration::from_secs(10),
            private_destinations: PrivateDestinations::Deny,
            localhost_ports: LocalhostPorts::default(),
            own_ports: Vec::new(),
            inspect_ports: InspectPorts::default(),
        }
    }
}

/// Decrements the connection count when a connection task ends, also if the
/// task is aborted.
struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// TCP proxy that forwards connections to resolved (allowed) destinations.
///
/// Only allows connections to IP addresses that were previously resolved
/// through the DNS server (and thus are on the domain allowlist), or to
/// domains on the allowlist.
pub struct TcpProxy {
    /// Proxy configuration.
    config: TcpProxyConfig,

    /// Shared state with resolution cache.
    state: Arc<SharedState>,

    /// Current connection count (Arc-wrapped to safely share with spawned tasks).
    connection_count: Arc<AtomicUsize>,
}

impl TcpProxy {
    /// Create a new TCP proxy.
    ///
    /// # Arguments
    /// * `config` - Proxy configuration
    /// * `state` - Shared state containing resolution cache
    ///
    /// # Errors
    /// `ProxyError::Config` when the question limit of `state` is not below
    /// `max_connections` (see [`SharedState::question_limit`]).
    pub fn new(config: TcpProxyConfig, state: Arc<SharedState>) -> Result<Self> {
        state.check_question_limit("proxy connections", config.max_connections)?;
        Ok(Self {
            config,
            state,
            connection_count: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Get current connection count.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn connection_count(&self) -> usize {
        self.connection_count.load(Ordering::Relaxed)
    }

    /// Start the TCP proxy.
    ///
    /// Binds to the configured address and starts accepting connections.
    /// This method runs until the proxy is shut down.
    ///
    /// # Errors
    /// * `ProxyError::Bind` - If binding to `config.bind_addr` fails.
    /// * `ProxyError::Internal` - Fatal proxy error during operation.
    #[cfg(test)]
    pub async fn run(&self) -> Result<()> {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(self.config.bind_addr)
            .await
            .map_err(|e| ProxyError::Bind {
                addr: self.config.bind_addr,
                source: e,
            })?;

        self.run_on(listener).await
    }

    /// Run the TCP proxy on a pre-bound listener.
    ///
    /// Used by [`crate::ProxyServer::start`] which pre-binds the listener to
    /// obtain the actual OS-assigned port before spawning the server task.
    ///
    /// The connection tasks belong to this future. When the caller drops the
    /// future (for example at shutdown), all the connection tasks stop and
    /// the proxy closes their connections.
    ///
    /// # Errors
    /// * `ProxyError::Internal` - Fatal proxy error during operation.
    pub async fn run_on(&self, listener: tokio::net::TcpListener) -> Result<()> {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let (client, client_addr) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(result) => result,
                    Err(e) => {
                        warn!(error = %e, "TCP accept error");
                        continue;
                    }
                },
                Some(finished) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(e) = finished {
                        if e.is_panic() {
                            warn!(error = %e, "TCP connection task panicked");
                        }
                    }
                    continue;
                }
            };

            // Check connection limit
            let current = self.connection_count.load(Ordering::Relaxed);
            if current >= self.config.max_connections {
                warn!(client = %client_addr, "Connection limit reached, rejecting");
                drop(client);
                continue;
            }

            // Increment connection count. The guard decrements it when the
            // task ends or is aborted.
            self.connection_count.fetch_add(1, Ordering::Relaxed);
            let guard = ConnectionGuard(Arc::clone(&self.connection_count));

            // Handle connection in background task
            let proxy = Self {
                config: self.config.clone(),
                state: Arc::clone(&self.state),
                connection_count: Arc::clone(&self.connection_count),
            };

            tasks.spawn(async move {
                let _guard = guard;
                if let Err(e) = proxy.handle_connection(client, client_addr).await {
                    debug!(client = %client_addr, error = %e, "Connection error");
                }
            });
        }
    }

    /// Handle a single client connection.
    ///
    /// Supports both SOCKS5 and HTTP CONNECT so that the proxy works regardless
    /// of which proxy scheme the sandboxed application uses
    /// (`ALL_PROXY=socks5://…` or `HTTP_PROXY=http://…`).
    async fn handle_connection(
        &self,
        mut client: TcpStream,
        client_addr: SocketAddr,
    ) -> Result<()> {
        let limit = self.config.handshake_timeout;
        let negotiated = match tokio::time::timeout(limit, negotiate(&mut client)).await {
            Ok(Ok(negotiated)) => negotiated,
            Ok(Err(e)) => {
                if let Some(failure) = e.failure {
                    send_failure(&mut client, e.protocol, failure).await;
                }
                return Err(e.error);
            }
            Err(_) => {
                debug!(client = %client_addr, "client did not complete the handshake in time");
                return Err(ProxyError::HandshakeTimeout);
            }
        };
        self.serve(client, negotiated).await
    }

    /// Check the target, connect to it, inspect the first client data, and
    /// relay.
    async fn serve(&self, mut client: TcpStream, negotiated: Negotiated) -> Result<()> {
        let Negotiated {
            protocol,
            target,
            mut initial,
        } = negotiated;

        let mut record = ConnectRecord::new(&self.state, protocol, &target);
        let local = self.local_grant(&target);
        let is_local = matches!(local, LocalTarget::Open(_));
        let checked = match local {
            LocalTarget::Open(addrs) => Ok(addrs),
            LocalTarget::Refused(e) => Err(e),
            LocalTarget::Own(e) => {
                record.discard();
                Err(e)
            }
            // A question waits with no deadline: the wait ends when the
            // client closes the connection. Only the wait for the question
            // races with the close, so a client that half-closes still gets
            // an allowed name.
            LocalTarget::Other => {
                let checked = self
                    .check_target(&target, &mut record, crate::peer::closed(&client))
                    .await;
                if matches!(checked, Err(ProxyError::ClientGone)) {
                    // The question stays open; the connection makes no
                    // event.
                    record.discard();
                    return Err(ProxyError::ClientGone);
                }
                checked
            }
        };
        let candidates = match checked {
            Ok(c) => c,
            Err(e) => {
                // A name that does not resolve is not a policy decision: the
                // policy permitted the name, thus the event has the outcome
                // `Allowed`. The summary needs only the name.
                let outcome = match &e {
                    ProxyError::DnsResolution { .. } => Outcome::Allowed,
                    _ => Outcome::Denied,
                };
                record.finish(outcome);
                send_failure(&mut client, protocol, Failure::NotAllowed).await;
                return Err(e);
            }
        };

        let destination = match self.connect_any(&candidates).await {
            Ok(d) => d,
            Err(e) => {
                let failure = match &e {
                    ProxyError::TcpConnection { .. } => Failure::Refused,
                    _ => Failure::General,
                };
                send_failure(&mut client, protocol, failure).await;
                return Err(e);
            }
        };

        send_success(&mut client, protocol, &destination).await?;

        // A port on the loopback has no name to check: the port is the rule.
        if let Some(kind) =
            Inspect::for_port_in(target.port(), self.config.inspect_ports).filter(|_| !is_local)
        {
            initial =
                inspect::read_initial(&mut client, initial, kind, self.config.handshake_timeout)
                    .await
                    .map_err(|e| {
                        ProxyError::Internal(format!("failed to read client data: {e}"))
                    })?;
            match self.check_requested_host(&target, kind, &initial).await {
                Ok(peeked) => record.peeked = peeked,
                Err(e) => {
                    if let ProxyError::DomainBlocked { domain } = &e {
                        record.peeked = domain.parse::<DomainName>().ok().map(String::from);
                    }
                    record.finish(Outcome::Denied);
                    return Err(e);
                }
            }
        }
        record.finish(Outcome::Allowed);

        let mut destination = destination;
        if !initial.is_empty() {
            destination.write_all(&initial).await.map_err(|e| {
                ProxyError::Internal(format!("failed to forward initial client data: {e}"))
            })?;
        }

        self.relay(client, destination).await
    }

    /// Connect to the first address that accepts the connection.
    async fn connect_any(&self, candidates: &[SocketAddr]) -> Result<TcpStream> {
        let mut last_error = None;
        for dest in candidates {
            match self.connect_to_destination(*dest).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error
            .unwrap_or_else(|| ProxyError::Internal("no destination address".to_string())))
    }

    /// Connect to the destination with timeout.
    ///
    /// # Arguments
    /// * `dest` - Destination address
    ///
    /// # Returns
    /// * `Ok(TcpStream)` - Connection to destination
    /// * `Err(ProxyError::TcpConnection)` - Connection failed
    async fn connect_to_destination(&self, dest: SocketAddr) -> Result<TcpStream> {
        let timeout = self.config.connect_timeout;

        match tokio::time::timeout(timeout, TcpStream::connect(dest)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(e)) => Err(ProxyError::TcpConnection {
                addr: dest,
                source: e,
            }),
            Err(_) => Err(ProxyError::TcpConnection {
                addr: dest,
                source: std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out"),
            }),
        }
    }
}

#[cfg(test)]
#[allow(clippy::items_after_statements)] // use statements in test fns after let bindings
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // the generator uses only literals
mod handshake_properties;
