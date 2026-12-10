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

mod config;
mod handle;

pub use config::{ConfigError, ProxyConfig};
pub use handle::{ExternalListeners, ProxyHandle};

use crate::{DnsServer, ProxyError, Result, SharedState, TcpProxy};
use handle::lock;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;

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
        })
    }
}

#[cfg(test)]
#[allow(clippy::items_after_statements)] // use statements inside test fns after skip_if_no_bind!()
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
