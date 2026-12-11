//! The end of a client while its access waits for a question.
//!
//! The client can send data before the end (the body of a request, a
//! second DNS query), and the server reads it only after the decision. A
//! `peek` then sees the data and never the close behind it. So the wait
//! watches the readiness of the socket: the kernel marks the close
//! (`EPOLLRDHUP`) also when data waits. The watch uses a second descriptor
//! of the same socket, with its own registration: the wait clears the
//! readiness of that descriptor only, and a later read of the server still
//! sees the data that waits.

use std::os::fd::AsFd as _;

use tokio::io::Interest;
use tokio::net::TcpStream;

/// Wait until the peer of `stream` closes the connection, or the
/// connection fails. Data of the peer does not end the wait.
pub(crate) async fn closed(stream: &TcpStream) {
    match watcher(stream) {
        Some(watch) => read_closed(&watch).await,
        None => peek_closed(stream).await,
    }
}

/// A second descriptor of the socket of `stream`, with its own
/// registration in the runtime.
fn watcher(stream: &TcpStream) -> Option<TcpStream> {
    let fd = stream.as_fd().try_clone_to_owned().ok()?;
    let std = std::net::TcpStream::from(fd);
    // The descriptors share the file, which is non-blocking already; the
    // call only makes sure of it.
    std.set_nonblocking(true).ok()?;
    TcpStream::from_std(std).ok()
}

/// Wait until the readiness of `watch` marks the close of the peer.
async fn read_closed(watch: &TcpStream) {
    loop {
        match watch.ready(Interest::READABLE).await {
            Ok(ready) if !ready.is_read_closed() => {
                // Data waits for the server. Clear the readiness of this
                // descriptor, so that the next wait sees the next event:
                // more data, or the close. The closure reads nothing, so
                // its `WouldBlock` is the only result.
                let _ = watch.try_io(Interest::READABLE, || {
                    Err::<(), _>(std::io::ErrorKind::WouldBlock.into())
                });
            }
            _ => return,
        }
    }
}

/// The fallback when the socket has no second descriptor: a close with no
/// data before it ends the wait, and data keeps it.
async fn peek_closed(stream: &TcpStream) {
    let mut byte = [0u8; 1];
    match stream.peek(&mut byte).await {
        Ok(0) | Err(_) => {}
        Ok(_) => std::future::pending().await,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test fails on a value that it must not get
mod tests;
