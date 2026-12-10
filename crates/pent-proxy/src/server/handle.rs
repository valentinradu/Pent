//! The handle of a running proxy server: the listeners that another process
//! gives, the tasks of the servers, and the shutdown.

use crate::{DnsServer, ProxyError, Result, TcpProxy};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;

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
/// Allows shutting down the server gracefully.
/// When the handle drops without [`ProxyHandle::shutdown`], the server tasks
/// stop too.
pub struct ProxyHandle {
    /// The stop signal for all server tasks. The tasks also stop when the
    /// sender drops.
    pub(super) stop_tx: watch::Sender<bool>,

    /// The server tasks: one task for each listener.
    pub(super) tasks: std::sync::Mutex<Vec<JoinHandle<Result<()>>>>,

    /// The DNS server. All listeners share it.
    pub(super) dns_server: Arc<DnsServer>,

    /// The TCP proxy. All listeners share it, and with it the connection
    /// limit.
    pub(super) tcp_proxy: Arc<TcpProxy>,

    /// DNS server bind address (`None` without a host listener).
    pub(super) dns_bind_addr: Option<SocketAddr>,

    /// TCP proxy bind address (`None` without a host listener).
    pub(super) proxy_bind_addr: Option<SocketAddr>,
}

impl ProxyHandle {
    /// Check if the server is still running.
    ///
    /// Returns false after a server task stopped (for example on a fatal
    /// error).
    #[cfg(test)]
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
    pub(super) fn spawn_until_stop<F>(&self, serve: F) -> JoinHandle<Result<()>>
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
    /// [`ProxyServer::start_unbound`](crate::ProxyServer::start_unbound)).
    #[must_use]
    pub const fn dns_addr(&self) -> Option<SocketAddr> {
        self.dns_bind_addr
    }

    /// Get the TCP proxy bind address.
    ///
    /// Returns `None` when the proxy has no host listener (see
    /// [`ProxyServer::start_unbound`](crate::ProxyServer::start_unbound)).
    #[must_use]
    pub const fn proxy_addr(&self) -> Option<SocketAddr> {
        self.proxy_bind_addr
    }
}

/// Set `listener` to nonblocking mode and register it with tokio.
fn to_tokio_listener(listener: std::net::TcpListener) -> std::io::Result<tokio::net::TcpListener> {
    listener.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(listener)
}

/// Lock the task list. A poisoned lock still holds a valid list.
pub(super) fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
