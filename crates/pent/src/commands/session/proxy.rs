//! The proxy of one child session of `pent run`: its start, the listeners
//! of the child, and its stop.

use pent_proxy::ExternalListeners;
use pent_proxy::{ProxyConfig, ProxyHandle, ProxyServer};
use pent_sandbox::NetworkMode;
use pent_sandbox::ProxyListeners;
use pent_settings::ProxySettings;
use tokio::sync::mpsc::UnboundedSender;

use crate::error::CliError;
use crate::ui;

/// A running proxy and the network mode that sends the child through it.
pub(crate) struct ProxySession {
    /// The handle of the proxy server.
    pub handle: ProxyHandle,
    /// The `ProxyOnly` mode with the address of the proxy.
    pub network: NetworkMode,
}

impl ProxySession {
    /// Give the proxy the listeners that the child made in its network
    /// namespace (Linux). Call this right after the spawn. Connections that
    /// arrive before the call wait in the queue of the listener.
    ///
    /// # Errors
    /// Returns an error if the spawn returned no listeners, or if the proxy
    /// cannot use them.
    pub fn attach(&self, listeners: Option<ProxyListeners>) -> Result<(), CliError> {
        let listeners = listeners.ok_or_else(|| {
            CliError::Other("the sandbox did not make the proxy listeners".to_string())
        })?;
        self.handle.attach_listeners(ExternalListeners {
            tcp: listeners.tcp,
            dns_udp: listeners.dns_udp,
            dns_tcp: Some(listeners.dns_tcp),
        })?;
        Ok(())
    }

    /// Stop the proxy. A failure is not fatal: pent shows a warning.
    pub async fn shutdown(self) {
        if let Err(e) = self.handle.shutdown().await {
            ui::warn(format!("proxy shutdown failed: {e}"));
        }
    }
}

/// The channels that the proxy sends its events to.
pub(crate) struct ProxyChannels {
    /// The structured events (each DNS query and each connection).
    pub events: UnboundedSender<pent_rules::WatchEvent>,
}

/// Start the proxy with `domains` and the ports `localhost_ports` on the
/// loopback of the host. `decider` decides a domain off the list.
///
/// The proxy has no host listener. The child unshares its network
/// namespace and makes the listeners there (127.0.0.1:3128 for SOCKS5 and
/// HTTP CONNECT, 127.0.0.1:53 for DNS). Then it sends them to pent. Call
/// [`ProxySession::attach`] after the spawn. The child can reach only its
/// own loopback, so all its traffic goes through the proxy. No privilege is
/// necessary.
///
/// # Errors
/// Returns an error if the settings are not valid or the proxy cannot start.
pub(crate) async fn start_proxy(
    settings: &ProxySettings,
    domains: Vec<String>,
    localhost_ports: pent_rules::LocalhostPorts,
    channels: ProxyChannels,
    decider: std::sync::Arc<dyn pent_proxy::DomainDecider>,
) -> Result<ProxySession, CliError> {
    let mut config = ProxyConfig::try_from(settings).map_err(|e| CliError::Other(e.to_string()))?;
    config.domain_allowlist = domains;
    config.localhost_ports = localhost_ports;
    config.event_tx = Some(channels.events);
    config.decider = Some(decider);
    let server = ProxyServer::new(config)?;

    let (handle, proxy_addr, dns_port) = (
        server.start_unbound()?,
        pent_sandbox::child_proxy_addr(),
        pent_sandbox::CHILD_DNS_PORT,
    );
    tracing::debug!(
        proxy = %proxy_addr,
        dns_port,
        "proxy started (HTTP CONNECT + SOCKS5h on same port); DNS resolved server-side"
    );
    Ok(ProxySession {
        handle,
        network: NetworkMode::ProxyOnly {
            proxy_addr,
            dns_port,
        },
    })
}
