//! The end of a client while its access waits for a question.

use tokio::net::TcpStream;

/// Wait until the peer of `stream` closes the connection, or the
/// connection fails. When the peer sends data first, the peer still
/// waits: the future then never ends.
pub(crate) async fn closed(stream: &TcpStream) {
    let mut byte = [0u8; 1];
    match stream.peek(&mut byte).await {
        Ok(0) | Err(_) => {}
        Ok(_) => std::future::pending().await,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
