//! Combined DNS + TCP proxy server.
//!
//! Manages the lifecycle of both the DNS server and TCP proxy,
//! running them concurrently and providing a unified control interface.
//!
//! # Lifecycle
//!
//! ```text
//! ProxyServer::new(config)
//!       |
//!       v
//! ProxyServer::start() --> ProxyHandle
//!       |                       |
//!       v                       |
//! Run DNS server + TCP proxy    |
//! concurrently                  |
//!       |                       v
//!       |               ProxyHandle::shutdown()
//!       |                       |
//!       v                       v
//! Graceful shutdown <-----------+
//! ```
//!

use crate::{
    DnsServer, DnsServerConfig, PrivateDestinations, ProxyError, Result, SharedState, TcpProxy,
    TcpProxyConfig,
};
use pent_rules::LocalhostPorts;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;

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
    ///
    ///
    #[must_use]
    pub fn with_allowlist(domains: Vec<String>) -> Self {
        Self {
            domain_allowlist: domains,
            ..Default::default()
        }
    }

    /// Make the DNS server configuration for the bind address `bind_addr`.
    fn dns_config(&self, bind_addr: SocketAddr) -> DnsServerConfig {
        DnsServerConfig {
            bind_addr,
            upstream: self.upstream_dns.clone(),
            ttl: self.dns_ttl,
            min_ttl: self.dns_min_ttl,
            ..Default::default()
        }
    }

    /// Make the TCP proxy configuration for the bind address `bind_addr`.
    fn tcp_config(&self, bind_addr: SocketAddr) -> TcpProxyConfig {
        TcpProxyConfig {
            bind_addr,
            connect_timeout: self.tcp_connect_timeout,
            idle_timeout: self.tcp_idle_timeout,
            handshake_timeout: self.handshake_timeout,
            private_destinations: self.private_destinations,
            localhost_ports: self.localhost_ports.clone(),
            ..Default::default()
        }
    }
}

/// Listeners that another process made, for example the sandboxed child in
/// its own network namespace.
///
/// A socket keeps the network namespace of its creation. Thus the proxy can
/// accept connections on these listeners and connect upstream from its own
/// network namespace. See [`ProxyHandle::attach_listeners`].
#[derive(Debug)]
pub struct ExternalListeners {
    /// The TCP listeners of the proxy (SOCKS5 and HTTP CONNECT on the same
    /// port).
    pub tcp: Vec<std::net::TcpListener>,
    /// The UDP socket of the DNS server.
    pub dns_udp: std::net::UdpSocket,
    /// The TCP listener of the DNS server, if there is one.
    pub dns_tcp: Option<std::net::TcpListener>,
}

/// The time that [`ProxyHandle::shutdown`] waits for the server tasks.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Handle for controlling a running proxy server.
///
/// Allows shutting down the server gracefully and modifying the domain allowlist at runtime.
/// When the handle drops without [`ProxyHandle::shutdown`], the server tasks
/// stop too.
pub struct ProxyHandle {
    /// The stop signal for all server tasks. The tasks also stop when the
    /// sender drops.
    stop_tx: watch::Sender<bool>,

    /// The server tasks: one task for each listener.
    tasks: std::sync::Mutex<Vec<JoinHandle<Result<()>>>>,

    /// The DNS server. All listeners share it.
    dns_server: Arc<DnsServer>,

    /// The TCP proxy. All listeners share it, and with it the connection
    /// limit.
    tcp_proxy: Arc<TcpProxy>,

    /// DNS server bind address (`None` without a host listener).
    dns_bind_addr: Option<SocketAddr>,

    /// TCP proxy bind address (`None` without a host listener).
    proxy_bind_addr: Option<SocketAddr>,

    /// Shared state for runtime domain management.
    state: Arc<SharedState>,
}

impl ProxyHandle {
    /// Check if the server is still running.
    ///
    /// Returns false after a server task stopped (for example on a fatal
    /// error).
    #[must_use]
    pub fn is_running(&self) -> bool {
        !*self.stop_tx.borrow() && lock(&self.tasks).iter().all(|task| !task.is_finished())
    }

    /// Shut down the proxy server gracefully.
    ///
    /// Signals the server tasks to stop. When a task stops, it cancels all
    /// its DNS query tasks and TCP connection tasks, and the proxy closes the
    /// open connections. The function aborts each task that does not stop in
    /// 2 seconds.
    ///
    /// # Errors
    /// Currently infallible; always returns `Ok`.
    pub async fn shutdown(self) -> Result<()> {
        self.stop_tx.send_replace(true);
        let tasks = std::mem::take(&mut *lock(&self.tasks));
        let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
        for mut task in tasks {
            // The result of the task is not important here: it completed,
            // was cancelled, or panicked, and the proxy stops in all cases.
            if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
                task.abort();
            }
        }
        Ok(())
    }

    /// Serve on listeners that another process made.
    ///
    /// The function sets each socket to nonblocking mode, converts it to a
    /// tokio type and starts the same accept loops as for the own listeners,
    /// with the same policy, event channel and limits. Call it in the tokio
    /// runtime of the proxy. Connections that arrive before the call wait in
    /// the queue of the listener.
    ///
    /// # Errors
    /// * [`ProxyError::Shutdown`] if the proxy is stopped.
    /// * [`ProxyError::Listener`] if a socket cannot change to nonblocking
    ///   mode or cannot register with the tokio runtime.
    pub fn attach_listeners(&self, listeners: ExternalListeners) -> Result<()> {
        if *self.stop_tx.borrow() {
            return Err(ProxyError::Shutdown("the proxy is stopped".to_string()));
        }
        let ExternalListeners {
            tcp,
            dns_udp,
            dns_tcp,
        } = listeners;
        // Convert all sockets first, so that an error starts no task.
        let tcp = tcp
            .into_iter()
            .map(to_tokio_listener)
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(ProxyError::Listener)?;
        dns_udp
            .set_nonblocking(true)
            .map_err(ProxyError::Listener)?;
        let dns_udp = tokio::net::UdpSocket::from_std(dns_udp).map_err(ProxyError::Listener)?;
        let dns_tcp = dns_tcp
            .map(to_tokio_listener)
            .transpose()
            .map_err(ProxyError::Listener)?;

        let mut tasks = lock(&self.tasks);
        for listener in tcp {
            let proxy = Arc::clone(&self.tcp_proxy);
            tasks.push(self.spawn_until_stop(async move { proxy.run_on(listener).await }));
        }
        let dns = Arc::clone(&self.dns_server);
        tasks.push(self.spawn_until_stop(async move { dns.run_on(dns_udp).await }));
        if let Some(listener) = dns_tcp {
            let dns = Arc::clone(&self.dns_server);
            tasks.push(self.spawn_until_stop(async move { dns.run_tcp_on(listener).await }));
        }
        Ok(())
    }

    /// Spawn `serve` as a task that ends at the stop signal. The drop of the
    /// future at the stop also drops the `JoinSet` of its connection tasks,
    /// and so aborts them.
    fn spawn_until_stop<F>(&self, serve: F) -> JoinHandle<Result<()>>
    where
        F: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        let mut stop_rx = self.stop_tx.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                result = serve => result,
                // An error means that the handle dropped; stop also then.
                _ = stop_rx.wait_for(|stop| *stop) => Ok(()),
            }
        })
    }

    /// Get the DNS server bind address.
    ///
    /// Returns `None` when the proxy has no host listener (see
    /// [`ProxyServer::start_unbound`]).
    #[must_use]
    pub const fn dns_addr(&self) -> Option<SocketAddr> {
        self.dns_bind_addr
    }

    /// Get the TCP proxy bind address.
    ///
    /// Returns `None` when the proxy has no host listener (see
    /// [`ProxyServer::start_unbound`]).
    #[must_use]
    pub const fn proxy_addr(&self) -> Option<SocketAddr> {
        self.proxy_bind_addr
    }

    /// Get the current domain allowlist.
    #[must_use]
    pub fn allowlist(&self) -> Vec<String> {
        self.state.allowlist()
    }

    /// Total number of TCP proxy connections accepted since the proxy started.
    ///
    /// Monotonically increasing. A value of zero after the sandboxed process
    /// has been running for several seconds suggests the process is not routing
    /// traffic through the proxy (i.e. it does not honour `HTTP_PROXY` /
    /// `ALL_PROXY`).
    #[must_use]
    pub fn connections_accepted(&self) -> u64 {
        self.state
            .connections_accepted
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Return a cloned Arc to the connections-accepted counter so callers can
    /// pass it into spawned tasks without keeping the full handle alive.
    #[must_use]
    pub fn connections_accepted_ref(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.state.connections_accepted)
    }

    /// The number of watch events that the proxy could not deliver,
    /// because the receiver of the channel was closed.
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.state.dropped_events()
    }

    /// Add a domain to the allowlist at runtime.
    ///
    /// The change takes effect immediately for new DNS queries.
    ///
    /// # Errors
    /// Returns [`ProxyError::InvalidDomain`] if the pattern is not valid.
    pub fn add_domain(&self, domain: String) -> Result<()> {
        self.state.add_domain(domain)
    }
}

/// Set `listener` to nonblocking mode and register it with tokio.
fn to_tokio_listener(listener: std::net::TcpListener) -> std::io::Result<tokio::net::TcpListener> {
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}

/// Lock the task list. A poisoned lock still holds a valid list.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Combined DNS + TCP proxy server.
///
/// Manages the lifecycle of both servers and provides unified configuration.
pub struct ProxyServer {
    /// Server configuration.
    config: ProxyConfig,

    /// Shared state between DNS and TCP proxy.
    state: Arc<SharedState>,
}

impl ProxyServer {
    /// Create a new proxy server.
    ///
    /// # Arguments
    /// * `config` - Server configuration
    ///
    /// # Errors
    /// * `ProxyError::InvalidDomain` - If a pattern in the allowlist is not
    ///   valid (for example, if it contains characters that are not ASCII).
    ///
    /// # Example
    /// ```no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use pent_proxy::{ProxyConfig, ProxyServer};
    ///
    /// let config = ProxyConfig {
    ///     domain_allowlist: vec!["*.github.com".to_string()],
    ///     ..ProxyConfig::default()
    /// };
    /// let handle = ProxyServer::new(config)?.start().await?;
    /// // ... the sandboxed process uses the proxy ...
    /// handle.shutdown().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(config: ProxyConfig) -> Result<Self> {
        let state = Arc::new(
            SharedState::try_new(&config.domain_allowlist)?
                .with_event_tx(config.event_tx.clone())
                .with_decider(config.decider.clone()),
        );
        Ok(Self { config, state })
    }

    /// Start the proxy server.
    ///
    /// Binds the DNS UDP socket and the TCP proxy listener on the host, and
    /// spawns the DNS server and TCP proxy as concurrent tasks.
    /// Returns a handle for controlling the running server.
    ///
    /// # Errors
    /// * `ProxyError::Bind` - If binding the DNS UDP socket or the TCP proxy
    ///   listener fails (e.g. address already in use).
    pub async fn start(self) -> Result<ProxyHandle> {
        use tokio::net::{TcpListener, UdpSocket};

        // Pre-bind sockets so actual OS-assigned ports are known immediately.
        let tcp_listener = TcpListener::bind(self.config.proxy_bind_addr)
            .await
            .map_err(|e| ProxyError::Bind {
                addr: self.config.proxy_bind_addr,
                source: e,
            })?;
        let actual_proxy_addr = tcp_listener.local_addr().map_err(|e| ProxyError::Bind {
            addr: self.config.proxy_bind_addr,
            source: e,
        })?;

        let udp_socket = UdpSocket::bind(self.config.dns_bind_addr)
            .await
            .map_err(|e| ProxyError::Bind {
                addr: self.config.dns_bind_addr,
                source: e,
            })?;
        let actual_dns_addr = udp_socket.local_addr().map_err(|e| ProxyError::Bind {
            addr: self.config.dns_bind_addr,
            source: e,
        })?;

        let handle = self.into_handle(Some(actual_dns_addr), Some(actual_proxy_addr))?;
        let dns = Arc::clone(&handle.dns_server);
        let proxy = Arc::clone(&handle.tcp_proxy);
        // Run both servers on the pre-bound sockets. At the stop signal the
        // task drops the two server futures. Each of them owns a JoinSet of
        // its tasks, and the drop of a JoinSet aborts all its tasks.
        let task = handle.spawn_until_stop(async move {
            tokio::select! {
                result = dns.run_on(udp_socket) => result,
                result = proxy.run_on(tcp_listener) => result,
            }
        });
        lock(&handle.tasks).push(task);
        Ok(handle)
    }

    /// Start the proxy server without host listeners.
    ///
    /// The server serves only on the listeners that the caller gives to
    /// [`ProxyHandle::attach_listeners`]. On Linux, the sandboxed child makes
    /// these listeners in its own network namespace, so the proxy needs no
    /// port on the host.
    ///
    /// # Errors
    /// Currently infallible; the `Result` type matches
    /// [`ProxyServer::start`].
    pub fn start_unbound(self) -> Result<ProxyHandle> {
        self.into_handle(None, None)
    }

    /// Make the handle with the DNS server and the TCP proxy, and no tasks.
    fn into_handle(
        self,
        dns_addr: Option<SocketAddr>,
        proxy_addr: Option<SocketAddr>,
    ) -> Result<ProxyHandle> {
        // The servers use the listeners that they get. The bind addresses in
        // their configurations are used only by `DnsServer::run` and
        // `TcpProxy::run`, which the handle does not call.
        let dns_config = self
            .config
            .dns_config(dns_addr.unwrap_or(self.config.dns_bind_addr));
        let mut tcp_config = self
            .config
            .tcp_config(proxy_addr.unwrap_or(self.config.proxy_bind_addr));
        // The DNS server of a bound proxy listens on the loopback of the
        // host too. The proxy must not reach it.
        tcp_config
            .own_ports
            .extend(dns_addr.map(|addr| addr.port()));
        let dns_server = Arc::new(DnsServer::new(dns_config, Arc::clone(&self.state))?);
        let tcp_proxy = Arc::new(TcpProxy::new(tcp_config, Arc::clone(&self.state))?);
        Ok(ProxyHandle {
            stop_tx: watch::Sender::new(false),
            tasks: std::sync::Mutex::new(Vec::new()),
            dns_server,
            tcp_proxy,
            dns_bind_addr: dns_addr,
            proxy_bind_addr: proxy_addr,
            state: self.state,
        })
    }

    /// Run the proxy server until shutdown.
    ///
    /// Alternative to `start()` for blocking operation.
    /// Runs until a signal is received or an error occurs.
    ///
    /// # Errors
    /// * `ProxyError::Bind` - If binding to the configured address fails.
    /// * `ProxyError::Internal` - If the DNS server or TCP proxy encounter
    ///   a fatal runtime error.
    pub async fn run(self) -> Result<()> {
        let dns_config = self.config.dns_config(self.config.dns_bind_addr);
        let tcp_config = self.config.tcp_config(self.config.proxy_bind_addr);

        let dns_server = DnsServer::new(dns_config, Arc::clone(&self.state))?;
        let tcp_proxy = TcpProxy::new(tcp_config, Arc::clone(&self.state))?;

        // Run both servers concurrently
        tokio::select! {
            result = dns_server.run() => result,
            result = tcp_proxy.run() => result,
        }
    }

    /// Get the current domain allowlist.
    #[must_use]
    pub fn allowlist(&self) -> Vec<String> {
        self.state.allowlist()
    }

    /// Add a domain to the allowlist at runtime.
    ///
    /// The change takes effect immediately for new DNS queries.
    ///
    /// Note: This does not persist the change to config - only updates the runtime state.
    ///
    /// # Errors
    /// Returns [`ProxyError::InvalidDomain`] if the pattern is not valid.
    pub fn add_domain(&self, domain: String) -> Result<()> {
        self.state.add_domain(domain)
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
    /// The limit of the questions that wait is not below the limit of the
    /// slots of a server, so the questions could hold each slot.
    #[error(
        "the limit of the questions that wait ({questions}) must be below the limit of the {server} ({slots})"
    )]
    QuestionLimit {
        /// The limit of the questions (see `SharedState::question_limit`).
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

#[cfg(test)]
#[allow(clippy::items_after_statements)] // use statements inside test fns after skip_if_no_bind!()
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
