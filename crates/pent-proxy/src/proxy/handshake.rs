//! The proxy handshake of a client: the protocol, the target, and the
//! replies of the proxy for a success or a failure.

use super::http::negotiate_http_connect;
use super::socks5::{self, build_socks5_error, build_socks5_response, negotiate_socks5};
use crate::{ProxyError, Result};
use pent_rules::NetProtocol;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

/// The proxy protocol of a client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Protocol {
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
    pub(super) const fn net_protocol(self) -> NetProtocol {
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

/// The destination that a client asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Target {
    /// An IP address and a port.
    Ip(SocketAddr),
    /// A host name, as the client sent it, and a port.
    Domain { host: String, port: u16 },
}

impl Target {
    pub(super) const fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain { port, .. } => *port,
        }
    }
}

// Only the messages of the tests print a target.
#[cfg(test)]
impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(addr) => write!(f, "{} port {}", addr.ip(), addr.port()),
            Self::Domain { host, port } => write!(f, "{host:?} port {port}"),
        }
    }
}

/// A failure that the proxy reports to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Failure {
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
pub(super) struct Negotiated {
    pub(super) protocol: Protocol,
    pub(super) target: Target,
    /// Bytes that the client sent after the handshake (for example after the
    /// end of the HTTP CONNECT headers). The proxy forwards them.
    pub(super) initial: Vec<u8>,
}

/// A handshake error, with the failure to report to the client.
pub(super) struct HandshakeError {
    pub(super) protocol: Protocol,
    pub(super) failure: Option<Failure>,
    pub(super) error: ProxyError,
}

impl HandshakeError {
    pub(super) fn new(protocol: Protocol, failure: Option<Failure>, error: ProxyError) -> Self {
        Self {
            protocol,
            failure,
            error,
        }
    }
}

/// Send a failure reply to the client.
pub(super) async fn send_failure(client: &mut TcpStream, protocol: Protocol, failure: Failure) {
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
pub(super) async fn send_success(
    client: &mut TcpStream,
    protocol: Protocol,
    dest: &TcpStream,
) -> Result<()> {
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
pub(super) async fn negotiate<S>(client: &mut S) -> std::result::Result<Negotiated, HandshakeError>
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
