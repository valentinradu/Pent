//! The relay of data between the client and the destination, with an
//! idle timeout.

use super::TcpProxy;
use crate::{ProxyError, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::info;

impl TcpProxy {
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
    pub(super) async fn relay(&self, client: TcpStream, destination: TcpStream) -> Result<()> {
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
pub(super) enum RelayEnd {
    /// Both directions reached EOF, or a peer reset the connection.
    Closed,
    /// No data flowed for the idle timeout.
    Idle,
    /// An I/O error occurred.
    Failed(std::io::Error),
}

/// The time of the most recent transfer, shared by the two directions.
pub(super) struct Activity {
    start: tokio::time::Instant,
    last_ms: AtomicU64,
}

impl Activity {
    pub(super) fn new() -> Self {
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
pub(super) async fn pump<R, W>(
    mut reader: R,
    mut writer: W,
    activity: &Activity,
) -> std::io::Result<()>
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
pub(super) async fn relay_streams<CR, CW, DR, DW>(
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
