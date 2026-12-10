//! The SOCKS5 protocol: the greeting, the request, the replies and the
//! constants of the protocol.

use super::handshake::{Failure, HandshakeError, Negotiated, Protocol, Target};
use crate::ProxyError;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::debug;

/// A parsed SOCKS5 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Socks5Request {
    /// The command (`0x01` CONNECT, `0x02` BIND, `0x03` UDP ASSOCIATE).
    pub(super) cmd: u8,
    /// The destination.
    pub(super) target: Target,
}

/// Read the SOCKS5 greeting and request (the version byte was already read).
pub(super) async fn negotiate_socks5<S>(
    client: &mut S,
) -> std::result::Result<Negotiated, HandshakeError>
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

    if !methods.contains(&METHOD_NO_AUTH) {
        // The write result is not important: the proxy closes the connection.
        if let Err(e) = client.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await {
            debug!(error = %e, "failed to send the SOCKS5 method rejection");
        }
        return Err(HandshakeError::new(
            Protocol::Socks5,
            None,
            ProxyError::Internal("SOCKS5 client does not offer the no-auth method".to_string()),
        ));
    }

    client
        .write_all(&[VERSION, METHOD_NO_AUTH])
        .await
        .map_err(|e| io_error("send SOCKS5 greeting response", e))?;

    let request = read_socks5_request(client).await?;
    if request.cmd != CMD_CONNECT {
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
pub(super) async fn read_socks5_request<R>(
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
    if version != VERSION {
        return Err(HandshakeError::new(
            Protocol::Socks5,
            Some(Failure::General),
            ProxyError::Internal(format!("Invalid SOCKS5 version: {version}")),
        ));
    }

    let target = match atyp {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            reader.read_exact(&mut addr).await.map_err(short)?;
            let port = reader.read_u16().await.map_err(short)?;
            Target::Ip(SocketAddr::new(IpAddr::from(addr), port))
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            reader.read_exact(&mut addr).await.map_err(short)?;
            let port = reader.read_u16().await.map_err(short)?;
            Target::Ip(SocketAddr::new(IpAddr::from(addr), port))
        }
        ATYP_DOMAIN => {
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

/// Build SOCKS5 success response.
///
/// # Arguments
/// * `bound_addr` - Local address bound for the connection
pub(super) fn build_socks5_response(bound_addr: SocketAddr) -> Vec<u8> {
    // SOCKS5 reply format:
    // +----+-----+-------+------+----------+----------+
    // |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
    // +----+-----+-------+------+----------+----------+

    let mut response = Vec::with_capacity(22);
    response.push(VERSION); // Version
    response.push(SUCCEEDED); // Reply
    response.push(0x00); // Reserved

    match bound_addr {
        SocketAddr::V4(addr) => {
            response.push(ATYP_IPV4);
            response.extend_from_slice(&addr.ip().octets());
            response.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            response.push(ATYP_IPV6);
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
pub(super) fn build_socks5_error(code: u8) -> Vec<u8> {
    // Reply with error code and dummy address (0.0.0.0:0)
    vec![
        VERSION, code, // Reply code
        0x00, // Reserved
        ATYP_IPV4, 0x00, 0x00, 0x00, 0x00, // Address: 0.0.0.0
        0x00, 0x00, // Port: 0
    ]
}

// SOCKS5 protocol constants.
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
