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
//! The proxy sends one [`WatchEvent::Connect`] for each connection attempt,
//! if the configuration has an event channel. A domain that does not
//! resolve gets the outcome `Allowed`, because the policy permitted it.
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
//!   ([`forward_head`]), because the proxy checks the destination one
//!   time: a connection must carry one request only.
//!

use crate::inspect::{self, Inspect};
use crate::netaddr::{self, PrivateDestinations};
use crate::{DomainName, ProxyError, Result, SharedState};
use pent_rules::{AuthorityHost, LocalhostPorts, NetProtocol, Outcome, WatchEvent};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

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
        }
    }
}

/// The answer of the policy for a target on the loopback of the host.
enum LocalTarget {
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

/// The proxy protocol of a client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    /// SOCKS5 with the `CONNECT` command.
    Socks5,
    /// HTTP `CONNECT`: the proxy makes a tunnel and answers `200`.
    HttpConnect,
    /// A plain HTTP proxy request in the absolute form
    /// (`GET http://host/path HTTP/1.1`). The proxy forwards the request
    /// and sends no reply of its own.
    Http,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Socks5 => "SOCKS5",
            Self::HttpConnect => "CONNECT",
            Self::Http => "HTTP",
        })
    }
}

impl Protocol {
    /// The protocol as it appears in a watch event.
    ///
    /// A plain HTTP request takes the label of HTTP `CONNECT`: the event
    /// names the transport of the destination, and the summary groups the
    /// two the same way.
    const fn net_protocol(self) -> NetProtocol {
        match self {
            Self::Socks5 => NetProtocol::Socks5,
            Self::HttpConnect | Self::Http => NetProtocol::HttpConnect,
        }
    }

    /// True when the proxy sends its own reply before it relays. A plain
    /// HTTP request carries the answer of the server, so the proxy adds
    /// nothing to it.
    const fn sends_own_reply(self) -> bool {
        !matches!(self, Self::Http)
    }
}

/// The data for the watch event of one connection attempt.
///
/// The proxy sends exactly one [`WatchEvent::Connect`] for each connection
/// attempt. It sends the event when it knows the outcome. If the task ends
/// before that (for example on an I/O error), the drop sends the event with
/// [`Outcome::Allowed`], because the policy did not reject the connection.
struct ConnectRecord<'a> {
    state: &'a SharedState,
    protocol: Protocol,
    port: u16,
    /// The domain that the client asked for (SOCKS5 ATYP=3 or a CONNECT
    /// host), normalized.
    requested: Option<String>,
    /// The name in the TLS SNI or in the HTTP `Host` header, normalized.
    peeked: Option<String>,
    /// A domain from the DNS cache for the destination IP address.
    cached: Option<String>,
    /// The destination IP address that the client asked for.
    ip: Option<IpAddr>,
    /// True after the proxy sent the event.
    sent: bool,
}

impl<'a> ConnectRecord<'a> {
    fn new(state: &'a SharedState, protocol: Protocol, target: &Target) -> Self {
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
    fn host(&self) -> String {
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
    fn discard(&mut self) {
        self.sent = true;
    }

    /// Send the event with `outcome`, if the proxy did not send it before.
    fn finish(&mut self, outcome: Outcome) {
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

/// The destination that a client asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// An IP address and a port.
    Ip(SocketAddr),
    /// A host name, as the client sent it, and a port.
    Domain { host: String, port: u16 },
}

impl Target {
    const fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain { port, .. } => *port,
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{} port {}", addr.ip(), addr.port()),
            Self::Domain { host, port } => write!(f, "{host:?} port {port}"),
        }
    }
}

/// A parsed SOCKS5 request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Socks5Request {
    /// The command (`0x01` CONNECT, `0x02` BIND, `0x03` UDP ASSOCIATE).
    cmd: u8,
    /// The destination.
    target: Target,
}

/// A failure that the proxy reports to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    General,
    NotAllowed,
    Refused,
    CommandNotSupported,
    AddressTypeNotSupported,
}

impl Failure {
    const fn socks5_code(self) -> u8 {
        match self {
            Self::General => socks5::GENERAL_FAILURE,
            Self::NotAllowed => socks5::CONNECTION_NOT_ALLOWED,
            Self::Refused => socks5::CONNECTION_REFUSED,
            Self::CommandNotSupported => socks5::COMMAND_NOT_SUPPORTED,
            Self::AddressTypeNotSupported => socks5::ADDRESS_TYPE_NOT_SUPPORTED,
        }
    }

    const fn http_response(self) -> &'static [u8] {
        match self {
            Self::NotAllowed => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            Self::Refused => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
            Self::General | Self::CommandNotSupported | Self::AddressTypeNotSupported => {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
            }
        }
    }
}

/// The result of a successful handshake.
#[derive(Debug)]
struct Negotiated {
    protocol: Protocol,
    target: Target,
    /// Bytes that the client sent after the handshake (for example after the
    /// end of the HTTP CONNECT headers). The proxy forwards them.
    initial: Vec<u8>,
}

/// A handshake error, with the failure to report to the client.
struct HandshakeError {
    protocol: Protocol,
    failure: Option<Failure>,
    error: ProxyError,
}

impl HandshakeError {
    fn new(protocol: Protocol, failure: Option<Failure>, error: ProxyError) -> Self {
        Self {
            protocol,
            failure,
            error,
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
    pub fn connection_count(&self) -> usize {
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

            // Count every accepted connection so callers can detect whether the
            // sandboxed process is routing traffic through the proxy at all.
            self.state
                .connections_accepted
                .fetch_add(1, Ordering::Relaxed);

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
            LocalTarget::Other => self.check_target(&target, &mut record).await,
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
        if let Some(kind) = Inspect::for_port(target.port()).filter(|_| !is_local) {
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

    /// Decide a target on the loopback of the host.
    ///
    /// The target must name the loopback itself: `localhost`, a name below
    /// it, or a loopback address. The proxy does not resolve the name, so
    /// the resolver cannot give another address for it.
    ///
    /// The proxy never connects to its own listener: a client could chain
    /// requests through the proxy and use up its connections. The policy
    /// opens the ports of [`TcpProxyConfig::localhost_ports`].
    fn local_grant(&self, target: &Target) -> LocalTarget {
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
    /// The function puts the names that it finds in `record`.
    async fn check_target(
        &self,
        target: &Target,
        record: &mut ConnectRecord<'_>,
    ) -> Result<Vec<SocketAddr>> {
        match target {
            Target::Ip(addr) => {
                record.cached = self.state.lookup_resolved(&addr.ip());
                self.verify_destination(addr)?;
                Ok(vec![*addr])
            }
            Target::Domain { host, port } => {
                let checked = host.parse::<DomainName>()?;
                if !self.state.permits_connection(&checked).await {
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
    fn verify_destination(&self, dest: &SocketAddr) -> Result<String> {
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
    async fn check_requested_host(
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

    /// Relay data between client and destination.
    ///
    /// Copies data bidirectionally until both sides close, an error occurs,
    /// or no data flows in either direction for `idle_timeout`. Each
    /// successful read or write in either direction resets the idle timer.
    /// When one direction reaches EOF, it shuts down the corresponding write
    /// half so the peer receives FIN and can finish sending its data.
    ///
    /// # Arguments
    /// * `client` - Client connection
    /// * `destination` - Destination connection
    async fn relay(&self, client: TcpStream, destination: TcpStream) -> Result<()> {
        let peer = destination.peer_addr().ok();
        let (client_read, client_write) = client.into_split();
        let (dest_read, dest_write) = destination.into_split();
        match relay_streams(
            client_read,
            client_write,
            dest_read,
            dest_write,
            self.config.idle_timeout,
        )
        .await
        {
            RelayEnd::Closed => Ok(()),
            RelayEnd::Idle => {
                info!(
                    destination = ?peer,
                    idle_timeout = ?self.config.idle_timeout,
                    "close the proxied connection: no data flowed for the idle timeout"
                );
                Ok(())
            }
            RelayEnd::Failed(e) => Err(ProxyError::Internal(format!("Relay error: {e}"))),
        }
    }
}

/// How a relay ended.
#[derive(Debug)]
enum RelayEnd {
    /// Both directions reached EOF, or a peer reset the connection.
    Closed,
    /// No data flowed for the idle timeout.
    Idle,
    /// An I/O error occurred.
    Failed(std::io::Error),
}

/// The time of the most recent transfer, shared by the two directions.
struct Activity {
    start: tokio::time::Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(elapsed, Ordering::Relaxed);
    }

    /// Complete when no transfer occurs for `idle`.
    async fn idle_for(&self, idle: Duration) {
        loop {
            let last = Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let Some(deadline) = self
                .start
                .checked_add(last)
                .and_then(|t| t.checked_add(idle))
            else {
                // The deadline is too far in the future to represent.
                std::future::pending::<()>().await;
                return;
            };
            if tokio::time::Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// Copy data from `reader` to `writer` until EOF, and record each transfer.
async fn pump<R, W>(mut reader: R, mut writer: W, activity: &Activity) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        activity.touch();
        writer.write_all(buf.get(..n).unwrap_or_default()).await?;
        activity.touch();
    }
    // Best-effort half-close; if shutdown fails the peer will see a connection reset.
    let _ = writer.shutdown().await;
    Ok(())
}

/// Relay two connections in both directions with a real idle timeout.
async fn relay_streams<CR, CW, DR, DW>(
    client_read: CR,
    client_write: CW,
    dest_read: DR,
    dest_write: DW,
    idle: Duration,
) -> RelayEnd
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    DR: AsyncRead + Unpin,
    DW: AsyncWrite + Unpin,
{
    let activity = Activity::new();
    let transfer = async {
        tokio::try_join!(
            pump(client_read, dest_write, &activity),
            pump(dest_read, client_write, &activity),
        )
    };
    tokio::select! {
        result = transfer => match result {
            Ok(((), ())) => RelayEnd::Closed,
            Err(e) if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) => RelayEnd::Closed,
            Err(e) => RelayEnd::Failed(e),
        },
        () = activity.idle_for(idle) => RelayEnd::Idle,
    }
}

/// Send a failure reply to the client.
async fn send_failure(client: &mut TcpStream, protocol: Protocol, failure: Failure) {
    let result = match protocol {
        Protocol::Socks5 => {
            client
                .write_all(&build_socks5_error(failure.socks5_code()))
                .await
        }
        Protocol::HttpConnect | Protocol::Http => client.write_all(failure.http_response()).await,
    };
    // The proxy closes the connection after a failure. If the client does not
    // get the reply, it sees the close, thus the write error is not important.
    if let Err(e) = result {
        debug!(error = %e, "failed to send the failure reply to the client");
    }
}

/// Send the success reply to the client.
///
/// A plain HTTP proxy request gets no reply from the proxy: the answer of
/// the server is the answer of the request.
async fn send_success(client: &mut TcpStream, protocol: Protocol, dest: &TcpStream) -> Result<()> {
    if !protocol.sends_own_reply() {
        return Ok(());
    }
    let reply = match protocol {
        Protocol::Socks5 => {
            let local_addr = dest.local_addr().unwrap_or_else(|_| {
                use std::net::{IpAddr, Ipv4Addr, SocketAddr};
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            });
            build_socks5_response(local_addr)
        }
        Protocol::HttpConnect | Protocol::Http => {
            b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec()
        }
    };
    client
        .write_all(&reply)
        .await
        .map_err(|e| ProxyError::Internal(format!("Failed to send {protocol} success: {e}")))
}

/// Read the proxy handshake of a client.
async fn negotiate<S>(client: &mut S) -> std::result::Result<Negotiated, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Peek at the first byte to determine the protocol.
    let first = client.read_u8().await.map_err(|e| {
        HandshakeError::new(
            Protocol::HttpConnect,
            None,
            ProxyError::Internal(format!("Failed to read protocol byte: {e}")),
        )
    })?;

    if first == socks5::VERSION {
        negotiate_socks5(client).await
    } else {
        negotiate_http_connect(client, first).await
    }
}

/// Read the SOCKS5 greeting and request (the version byte was already read).
async fn negotiate_socks5<S>(client: &mut S) -> std::result::Result<Negotiated, HandshakeError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let io_error = |what: &str, e: std::io::Error| {
        HandshakeError::new(
            Protocol::Socks5,
            None,
            ProxyError::Internal(format!("Failed to {what}: {e}")),
        )
    };

    // Read NMETHODS and the METHODS list with read_exact. A plain read()
    // can consume the CONNECT request too when the greeting and the request
    // arrive in the same TCP segment.
    let nmethods = client
        .read_u8()
        .await
        .map_err(|e| io_error("read SOCKS5 nmethods", e))?;
    let mut methods = vec![0u8; usize::from(nmethods)];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| io_error("read SOCKS5 methods", e))?;

    if !methods.contains(&socks5::METHOD_NO_AUTH) {
        // The write result is not important: the proxy closes the connection.
        if let Err(e) = client
            .write_all(&[socks5::VERSION, socks5::METHOD_NONE_ACCEPTABLE])
            .await
        {
            debug!(error = %e, "failed to send the SOCKS5 method rejection");
        }
        return Err(HandshakeError::new(
            Protocol::Socks5,
            None,
            ProxyError::Internal("SOCKS5 client does not offer the no-auth method".to_string()),
        ));
    }

    client
        .write_all(&[socks5::VERSION, socks5::METHOD_NO_AUTH])
        .await
        .map_err(|e| io_error("send SOCKS5 greeting response", e))?;

    let request = read_socks5_request(client).await?;
    if request.cmd != socks5::CMD_CONNECT {
        return Err(HandshakeError::new(
            Protocol::Socks5,
            Some(Failure::CommandNotSupported),
            ProxyError::Internal(format!(
                "Unsupported SOCKS5 command: {} (only CONNECT supported)",
                request.cmd
            )),
        ));
    }

    Ok(Negotiated {
        protocol: Protocol::Socks5,
        target: request.target,
        initial: Vec::new(),
    })
}

/// Read one SOCKS5 request with exact reads: first the fixed header, then
/// the address fields that the address type requires.
///
/// ```text
/// +----+-----+-------+------+----------+----------+
/// |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
/// +----+-----+-------+------+----------+----------+
/// | 1  |  1  | X'00' |  1   | Variable |    2     |
/// +----+-----+-------+------+----------+----------+
/// ```
async fn read_socks5_request<R>(
    reader: &mut R,
) -> std::result::Result<Socks5Request, HandshakeError>
where
    R: AsyncRead + Unpin,
{
    let short = |e: std::io::Error| {
        HandshakeError::new(
            Protocol::Socks5,
            Some(Failure::General),
            ProxyError::Internal(format!("Failed to read SOCKS5 request: {e}")),
        )
    };

    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await.map_err(short)?;
    let [version, cmd, _reserved, atyp] = header;
    if version != socks5::VERSION {
        return Err(HandshakeError::new(
            Protocol::Socks5,
            Some(Failure::General),
            ProxyError::Internal(format!("Invalid SOCKS5 version: {version}")),
        ));
    }

    let target = match atyp {
        socks5::ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            reader.read_exact(&mut addr).await.map_err(short)?;
            let port = reader.read_u16().await.map_err(short)?;
            Target::Ip(SocketAddr::new(IpAddr::from(addr), port))
        }
        socks5::ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            reader.read_exact(&mut addr).await.map_err(short)?;
            let port = reader.read_u16().await.map_err(short)?;
            Target::Ip(SocketAddr::new(IpAddr::from(addr), port))
        }
        socks5::ATYP_DOMAIN => {
            let len = reader.read_u8().await.map_err(short)?;
            let mut name = vec![0u8; usize::from(len)];
            reader.read_exact(&mut name).await.map_err(short)?;
            let port = reader.read_u16().await.map_err(short)?;
            let host = String::from_utf8(name).map_err(|_| {
                HandshakeError::new(
                    Protocol::Socks5,
                    Some(Failure::NotAllowed),
                    ProxyError::Internal("Invalid domain encoding".to_string()),
                )
            })?;
            Target::Domain { host, port }
        }
        other => {
            return Err(HandshakeError::new(
                Protocol::Socks5,
                Some(Failure::AddressTypeNotSupported),
                ProxyError::Internal(format!("Unknown address type: {other}")),
            ));
        }
    };

    Ok(Socks5Request { cmd, target })
}

/// Read an HTTP request of a client (the first byte was already read).
///
/// Two forms arrive here. `CONNECT host:port HTTP/1.1` asks for a tunnel;
/// the bytes after the end of the headers go into
/// [`Negotiated::initial`]. Every other request line is a plain proxy
/// request in the absolute form (`GET http://host/path HTTP/1.1`), which a
/// client sends for an `http://` URL when `HTTP_PROXY` names the proxy.
/// The proxy then forwards the whole request, so the destination reaches
/// the same checks and each refusal becomes a recorded event.
async fn negotiate_http_connect<S>(
    client: &mut S,
    first_byte: u8,
) -> std::result::Result<Negotiated, HandshakeError>
where
    S: AsyncRead + Unpin,
{
    let fail = |failure, message: String| {
        HandshakeError::new(
            Protocol::HttpConnect,
            Some(failure),
            ProxyError::Internal(message),
        )
    };

    let mut buf = vec![first_byte];
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos.saturating_add(4);
        }
        if buf.len() > inspect::MAX_HTTP_HEAD_LEN {
            return Err(fail(
                Failure::General,
                "HTTP CONNECT request head is too long".to_string(),
            ));
        }
        let n = client
            .read(&mut tmp)
            .await
            .map_err(|e| fail(Failure::General, format!("HTTP CONNECT read error: {e}")))?;
        if n == 0 {
            return Err(HandshakeError::new(
                Protocol::HttpConnect,
                None,
                ProxyError::Internal("HTTP CONNECT: the client closed the connection".to_string()),
            ));
        }
        buf.extend_from_slice(tmp.get(..n).unwrap_or_default());
    };

    let initial = buf.split_off(head_end.min(buf.len()));
    let header = std::str::from_utf8(&buf).map_err(|_| {
        fail(
            Failure::General,
            "HTTP CONNECT: non-UTF8 request".to_string(),
        )
    })?;
    let first_line = header.lines().next().unwrap_or("");
    let connect_error = match parse_http_connect_target(first_line) {
        Ok(target) => {
            return Ok(Negotiated {
                protocol: Protocol::HttpConnect,
                target,
                initial,
            })
        }
        Err(e) => e,
    };
    // Not a CONNECT: try the absolute form of a plain proxy request.
    let target = parse_http_forward_target(first_line).map_err(|_| HandshakeError {
        protocol: Protocol::HttpConnect,
        failure: Some(Failure::General),
        error: connect_error,
    })?;
    let mut forward = forward_head(header).into_bytes();
    forward.extend_from_slice(&initial);
    Ok(Negotiated {
        protocol: Protocol::Http,
        target,
        initial: forward,
    })
}

/// Parse "CONNECT host:port HTTP/1.x" into a [`Target`].
///
/// An IP literal (`1.2.3.4:443` or `[2001:db8::1]:443`) gives an IP target.
/// The port is necessary. See [`pent_rules::parse_authority`] for the
/// form of the authority.
fn parse_http_connect_target(line: &str) -> Result<Target> {
    // Format: CONNECT <host>:<port> HTTP/1.x
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err(ProxyError::Internal(format!(
            "Expected CONNECT, got {method:?}"
        )));
    }

    let authority = pent_rules::parse_authority(target).map_err(|e| {
        ProxyError::Internal(format!("HTTP CONNECT target {target:?} is not valid: {e}"))
    })?;
    let port = authority.port().ok_or_else(|| {
        ProxyError::Internal(format!("HTTP CONNECT target missing port: {target:?}"))
    })?;
    Ok(target_of(authority.host(), port.get()))
}

/// The [`Target`] for the host of an authority and a port.
fn target_of(host: AuthorityHost<'_>, port: u16) -> Target {
    match host {
        AuthorityHost::Ip(ip) => Target::Ip(SocketAddr::new(ip, port)),
        AuthorityHost::Name(host) => Target::Domain {
            host: host.to_string(),
            port,
        },
    }
}

/// The default port of an `http` URL.
const HTTP_DEFAULT_PORT: u16 = 80;

/// Parse the request line of a plain HTTP proxy request into a [`Target`].
///
/// The form is `METHOD http://host[:port][/path] HTTP/1.x`, the
/// absolute form of RFC 9112. A client sends it for an `http://` URL when
/// `HTTP_PROXY` names the proxy. Without a port the target takes port 80.
///
/// # Errors
/// Returns `ProxyError::Internal` when the line is not an absolute-form
/// request for the `http` scheme, or when the authority is not valid (see
/// [`pent_rules::parse_authority`]).
fn parse_http_forward_target(line: &str) -> Result<Target> {
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
        return Err(ProxyError::Internal(format!(
            "not a plain HTTP proxy request: {method:?}"
        )));
    }
    let scheme = uri.get(..7).unwrap_or_default();
    if !scheme.eq_ignore_ascii_case("http://") {
        return Err(ProxyError::Internal(format!(
            "the proxy forwards only an absolute http:// request: {uri:?}"
        )));
    }
    let rest = uri.get(7..).unwrap_or_default();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // RFC 9110 permits userinfo in a URI; it is not part of the authority
    // that the proxy connects to.
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let parsed = pent_rules::parse_authority(authority).map_err(|e| {
        ProxyError::Internal(format!("the request names no valid host: {uri:?}: {e}"))
    })?;
    let port = parsed
        .port()
        .map_or(HTTP_DEFAULT_PORT, std::num::NonZeroU16::get);
    Ok(target_of(parsed.host(), port))
}

/// Rewrite the head of a plain HTTP proxy request for the destination.
///
/// The proxy checks the destination one time, when the connection starts,
/// so the connection must carry one request only. The new head drops each
/// `Connection` and `Proxy-Connection` header of the client and asks the
/// server to close the connection after its answer. A client that then
/// sends a request for another host on the same connection reaches no
/// second destination.
///
/// The request line keeps the absolute form. An HTTP/1.1 server must
/// accept it (RFC 9112, section 3.2.2).
fn forward_head(head: &str) -> String {
    /// The headers that the proxy replaces. The names are lowercase.
    const DROP: [&str; 2] = ["connection:", "proxy-connection:"];
    let mut out = String::with_capacity(head.len().saturating_add(19));
    let mut dropping = false;
    for (index, line) in head.split_inclusive("\r\n").enumerate() {
        let text = line.trim_end_matches(['\r', '\n']);
        if index > 0 && text.is_empty() {
            break; // The end of the head.
        }
        // A line that starts with a space belongs to the header above it.
        if index > 0 && text.starts_with([' ', '\t']) {
            if !dropping {
                out.push_str(line);
            }
            continue;
        }
        let lower = text.to_ascii_lowercase();
        dropping = index > 0 && DROP.iter().any(|name| lower.starts_with(name));
        if !dropping {
            out.push_str(line);
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

/// Build SOCKS5 success response.
///
/// # Arguments
/// * `bound_addr` - Local address bound for the connection
fn build_socks5_response(bound_addr: SocketAddr) -> Vec<u8> {
    // SOCKS5 reply format:
    // +----+-----+-------+------+----------+----------+
    // |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
    // +----+-----+-------+------+----------+----------+

    let mut response = Vec::with_capacity(22);
    response.push(socks5::VERSION); // Version
    response.push(socks5::SUCCEEDED); // Reply
    response.push(0x00); // Reserved

    match bound_addr {
        SocketAddr::V4(addr) => {
            response.push(socks5::ATYP_IPV4);
            response.extend_from_slice(&addr.ip().octets());
            response.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            response.push(socks5::ATYP_IPV6);
            response.extend_from_slice(&addr.ip().octets());
            response.extend_from_slice(&addr.port().to_be_bytes());
        }
    }

    response
}

/// Build SOCKS5 error response.
///
/// # Arguments
/// * `code` - SOCKS5 error code
fn build_socks5_error(code: u8) -> Vec<u8> {
    // Reply with error code and dummy address (0.0.0.0:0)
    vec![
        socks5::VERSION,
        code, // Reply code
        0x00, // Reserved
        socks5::ATYP_IPV4,
        0x00,
        0x00,
        0x00,
        0x00, // Address: 0.0.0.0
        0x00,
        0x00, // Port: 0
    ]
}

/// SOCKS5 protocol constants.
mod socks5 {
    pub(super) const VERSION: u8 = 0x05;
    pub(super) const METHOD_NO_AUTH: u8 = 0x00;
    pub(super) const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
    pub(super) const CMD_CONNECT: u8 = 0x01;
    pub(super) const ATYP_IPV4: u8 = 0x01;
    pub(super) const ATYP_DOMAIN: u8 = 0x03;
    pub(super) const ATYP_IPV6: u8 = 0x04;

    pub(super) const SUCCEEDED: u8 = 0x00;
    pub(super) const GENERAL_FAILURE: u8 = 0x01;
    pub(super) const CONNECTION_NOT_ALLOWED: u8 = 0x02;
    #[cfg(test)]
    pub(super) const NETWORK_UNREACHABLE: u8 = 0x03;
    #[cfg(test)]
    pub(super) const HOST_UNREACHABLE: u8 = 0x04;
    pub(super) const CONNECTION_REFUSED: u8 = 0x05;
    pub(super) const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    pub(super) const ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;
}

#[cfg(test)]
#[allow(clippy::items_after_statements)] // use statements in test fns after let bindings
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;

/// Property tests of the handshake readers.
///
/// The sandboxed program writes every byte of a SOCKS5 greeting, a SOCKS5
/// request and an HTTP CONNECT request. The properties here hold for each
/// of those byte strings. See `docs/testing/fuzzing-and-coverage.md`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // the generator uses only literals
mod handshake_properties {
    use super::*;
    use crate::test_support::{rounds, Rng};

    /// The number of inputs that each property test reads by default.
    const ROUNDS: usize = 100_000;

    /// Build a byte string that looks like a SOCKS5 request.
    fn gen_socks5_request(rng: &mut Rng) -> Vec<u8> {
        if rng.one_in(8) {
            let len = rng.below(40);
            return rng.bytes(len);
        }
        let atyp = match rng.below(8) {
            0 => rng.byte(),
            1 | 2 => socks5::ATYP_IPV6,
            3 | 4 => socks5::ATYP_DOMAIN,
            _ => socks5::ATYP_IPV4,
        };
        let version = if rng.one_in(8) {
            rng.byte()
        } else {
            socks5::VERSION
        };
        let cmd = if rng.one_in(4) {
            rng.byte()
        } else {
            socks5::CMD_CONNECT
        };
        let mut out = vec![version, cmd, rng.byte(), atyp];
        match atyp {
            socks5::ATYP_IPV4 => out.extend(rng.bytes(4)),
            socks5::ATYP_IPV6 => out.extend(rng.bytes(16)),
            socks5::ATYP_DOMAIN => {
                let len = rng.below(40);
                #[allow(clippy::cast_possible_truncation, reason = "len is below 40")]
                out.push(len as u8);
                out.extend(rng.bytes(len));
            }
            _ => {
                let len = rng.below(8);
                out.extend(rng.bytes(len));
            }
        }
        out.extend(rng.bytes(2)); // The port.
                                  // Cut the request short sometimes, and add trailing bytes sometimes.
        if rng.one_in(4) {
            let keep = rng.below(out.len().max(1));
            out.truncate(keep);
        } else if rng.one_in(4) {
            let len = rng.below(8);
            out.extend(rng.bytes(len));
        }
        out
    }

    /// Build a byte string that looks like an HTTP CONNECT request head.
    fn gen_http_connect(rng: &mut Rng) -> Vec<u8> {
        if rng.one_in(8) {
            let len = rng.below(60);
            return rng.bytes(len);
        }
        const HOSTS: [&str; 8] = [
            "example.com:443",
            "example.com",
            "[2001:db8::1]:443",
            "127.0.0.1:80",
            "::1:443",
            ":443",
            "a.b.c:0",
            "example.com:99999",
        ];
        let method = if rng.one_in(4) { "GET" } else { "CONNECT" };
        let host = HOSTS.get(rng.below(HOSTS.len())).copied().unwrap_or("");
        let mut text = format!("{method} {host} HTTP/1.1\r\n");
        for _ in 0..rng.below(4) {
            let len = rng.below(12);
            let value: String = (0..len)
                .map(|_| char::from(0x20 | rng.byte() & 0x3F))
                .collect();
            text.push_str(&format!("X-Fuzz: {value}\r\n"));
        }
        if !rng.one_in(8) {
            text.push_str("\r\n");
        }
        let mut out = text.into_bytes();
        if rng.one_in(6) {
            let at = rng.below(out.len().max(1));
            if let Some(byte) = out.get_mut(at) {
                *byte = rng.byte();
            }
        }
        out
    }

    /// `read_socks5_request` must never panic, and the request that it
    /// returns must hold exactly the bytes that the client sent.
    #[tokio::test]
    async fn socks5_request_returns_the_bytes_of_the_client() {
        let mut rng = Rng::new(0x5EED_0101);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let data = gen_socks5_request(&mut rng);
            let mut reader: &[u8] = &data;
            let Ok(request) = read_socks5_request(&mut reader).await else {
                continue;
            };
            checked = checked.saturating_add(1);
            let read = data.len().saturating_sub(reader.len());
            assert_eq!(
                data.first().copied(),
                Some(socks5::VERSION),
                "the reader accepted a request with the wrong version"
            );
            match &request.target {
                Target::Ip(addr) => {
                    let expected = match addr.ip() {
                        IpAddr::V4(_) => 10,
                        IpAddr::V6(_) => 22,
                    };
                    assert_eq!(read, expected, "the reader took the wrong number of bytes");
                    let port = u16::from_be_bytes([
                        *data.get(read.saturating_sub(2)).unwrap(),
                        *data.get(read.saturating_sub(1)).unwrap(),
                    ]);
                    assert_eq!(addr.port(), port, "the port is not the one of the client");
                }
                Target::Domain { host, port } => {
                    let len = usize::from(*data.get(4).unwrap());
                    assert_eq!(
                        host.len(),
                        len,
                        "the host is not the length that the client gave"
                    );
                    assert_eq!(
                        host.as_bytes(),
                        data.get(5..5usize.saturating_add(len)).unwrap(),
                        "the host is not the text that the client sent"
                    );
                    let at = 5usize.saturating_add(len);
                    let expected = u16::from_be_bytes([
                        *data.get(at).unwrap(),
                        *data.get(at.saturating_add(1)).unwrap(),
                    ]);
                    assert_eq!(*port, expected, "the port is not the one of the client");
                    assert_eq!(read, at.saturating_add(2), "the reader took extra bytes");
                }
            }
        }
        assert!(
            checked > total / 10,
            "only {checked} of {total} inputs were a request; the test proves little"
        );
    }

    /// An HTTP CONNECT target that the parser calls a domain must not be an
    /// IP address. The proxy checks a domain against the allowlist and
    /// resolves it; it checks an IP address against the DNS cache. A literal
    /// address that reaches the domain path would take the wrong check.
    #[tokio::test]
    async fn http_connect_never_calls_an_address_a_domain() {
        let mut rng = Rng::new(0x5EED_0102);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let data = gen_http_connect(&mut rng);
            let Some((&first, rest)) = data.split_first() else {
                continue;
            };
            let mut reader: &[u8] = rest;
            let Ok(negotiated) = negotiate_http_connect(&mut reader, first).await else {
                continue;
            };
            checked = checked.saturating_add(1);
            match &negotiated.target {
                Target::Domain { host, .. } => {
                    assert!(
                        host.parse::<IpAddr>().is_err(),
                        "the parser called the address {host:?} a domain"
                    );
                    let bare = host
                        .strip_prefix('[')
                        .and_then(|h| h.strip_suffix(']'))
                        .unwrap_or(host);
                    assert!(
                        bare.parse::<IpAddr>().is_err(),
                        "the parser called the bracketed address {host:?} a domain"
                    );
                }
                Target::Ip(_) => {}
            }
            // The head always ends with the empty line, and the bytes after
            // it go to the destination without a change.
            let head_len = data.len().saturating_sub(negotiated.initial.len());
            assert!(
                data.get(..head_len)
                    .is_some_and(|head| head.ends_with(b"\r\n\r\n")),
                "the reader did not stop at the end of the head"
            );
            assert!(
                head_len <= inspect::MAX_HTTP_HEAD_LEN.saturating_add(4096),
                "the reader kept a head of {head_len} bytes"
            );
        }
        assert!(
            checked > total / 10,
            "only {checked} of {total} inputs were a CONNECT request; the test proves little"
        );
    }

    /// `parse_http_connect_target` must never panic, and it must accept only
    /// a line whose first word is `CONNECT`.
    #[test]
    fn http_connect_target_needs_the_method() {
        let mut rng = Rng::new(0x5EED_0103);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let data = gen_http_connect(&mut rng);
            let Ok(text) = std::str::from_utf8(&data) else {
                continue;
            };
            let line = text.lines().next().unwrap_or("");
            let Ok(target) = parse_http_connect_target(line) else {
                continue;
            };
            checked = checked.saturating_add(1);
            let method = line.split_whitespace().next().unwrap_or("");
            assert!(
                method.eq_ignore_ascii_case("CONNECT"),
                "the parser accepted the method {method:?}"
            );
            // The parser refuses a port of 0, and it must not turn a port
            // into another port.
            let word = line.split_whitespace().nth(1).unwrap_or("");
            let port_text = word.rsplit_once(':').map(|(_, p)| p).unwrap_or("");
            assert_eq!(
                port_text.parse::<u16>().ok(),
                Some(target.port()),
                "the parser changed the port of {word:?}"
            );
        }
        assert!(
            checked > total / 10,
            "only {checked} of {total} lines were a target; the test proves little"
        );
    }
}
