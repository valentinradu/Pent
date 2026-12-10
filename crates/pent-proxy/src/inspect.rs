//! Inspection of the first bytes that a client sends through a tunnel.
//!
//! A client can connect by IP address to a shared CDN address that an allowed
//! domain resolved to, and then ask the CDN for a different host (domain
//! fronting). To make this more difficult, the proxy reads the first TLS
//! record (port 443) or the HTTP request head (port 80) before it relays
//! data, and gets the requested host name from the TLS SNI extension or from
//! the HTTP `Host` header.
//!
//! # Residual risk
//!
//! - Encrypted Client Hello (ECH) hides the real SNI. The outer SNI that the
//!   proxy sees can be a public name of the CDN.
//! - A client can send an allowed SNI and then send a different HTTP `Host`
//!   header inside the TLS session. The proxy cannot see the encrypted data,
//!   thus it cannot find this type of domain fronting.
//! - A client that sends no SNI, or a ClientHello that the parser cannot
//!   read, gets only the IP-cache check.

use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The TLS record content type for a handshake.
const TLS_HANDSHAKE: u8 = 0x16;

/// The TLS handshake message type for a ClientHello.
const TLS_CLIENT_HELLO: u8 = 0x01;

/// The TLS extension type for `server_name`.
const TLS_EXT_SERVER_NAME: u16 = 0x0000;

/// The length of a TLS record header.
const TLS_RECORD_HEADER_LEN: usize = 5;

/// The maximum length of a TLS record body (2^14 plus the permitted expansion).
const TLS_MAX_RECORD_LEN: usize = 16_384 + 2_048;

/// The maximum length of an HTTP request head that the proxy reads.
pub(crate) const MAX_HTTP_HEAD_LEN: usize = 8_192;

/// The usual port of TLS.
const TLS_PORT_DEFAULT: u16 = 443;

/// The usual port of HTTP.
const HTTP_PORT_DEFAULT: u16 = 80;

/// The ports where the proxy inspects the first bytes of the client.
///
/// The usual ports are the default. A test gives other ports, because an
/// unprivileged process cannot bind a port below 1024.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InspectPorts {
    /// The port of TLS. The proxy reads the first TLS record there and
    /// takes the host name from the SNI extension.
    pub(crate) tls: u16,
    /// The port of HTTP. The proxy reads the request head there and takes
    /// the host name from the `Host` header.
    pub(crate) http: u16,
}

impl Default for InspectPorts {
    fn default() -> Self {
        Self {
            tls: TLS_PORT_DEFAULT,
            http: HTTP_PORT_DEFAULT,
        }
    }
}

/// The port of TLS of this process.
static TLS_PORT: AtomicU16 = AtomicU16::new(TLS_PORT_DEFAULT);

/// The port of HTTP of this process.
static HTTP_PORT: AtomicU16 = AtomicU16::new(HTTP_PORT_DEFAULT);

/// The ports that the proxy inspects in this process.
fn inspect_ports() -> InspectPorts {
    InspectPorts {
        tls: TLS_PORT.load(Ordering::Relaxed),
        http: HTTP_PORT.load(Ordering::Relaxed),
    }
}

/// Set the ports that the proxy inspects in this process.
///
/// Only a test calls this function. The proxy of a session keeps the usual
/// ports, because [`crate::ProxyConfig`] has no setting for them yet.
#[cfg(test)]
fn set_inspect_ports(ports: InspectPorts) {
    TLS_PORT.store(ports.tls, Ordering::Relaxed);
    HTTP_PORT.store(ports.http, Ordering::Relaxed);
}

/// The protocol that the proxy expects on a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inspect {
    /// Read the first TLS record and get the SNI.
    Tls,
    /// Read the HTTP request head and get the `Host` header.
    Http,
}

impl Inspect {
    /// Select the inspection for a destination port.
    ///
    /// The proxy inspects only ports where the client always sends data
    /// first. On other ports the proxy must not wait for client data,
    /// because the server can speak first.
    pub(crate) fn for_port(port: u16) -> Option<Self> {
        Self::for_port_in(port, inspect_ports())
    }

    /// Select the inspection for a destination port and a set of ports.
    ///
    /// The port of TLS comes first: when the two ports of `ports` are the
    /// same, the proxy reads a TLS record.
    pub(crate) const fn for_port_in(port: u16, ports: InspectPorts) -> Option<Self> {
        if port == ports.tls {
            Some(Self::Tls)
        } else if port == ports.http {
            Some(Self::Http)
        } else {
            None
        }
    }

    /// Return `true` when `buf` holds enough data for the inspection.
    fn is_complete(self, buf: &[u8]) -> bool {
        match self {
            Self::Tls => match buf.first() {
                None => false,
                Some(&first) if first != TLS_HANDSHAKE => true,
                Some(_) => match buf.get(3..TLS_RECORD_HEADER_LEN) {
                    None => false,
                    Some(len) => {
                        let body = usize::from(u16::from_be_bytes([len[0], len[1]]));
                        let body = body.min(TLS_MAX_RECORD_LEN);
                        buf.len() >= TLS_RECORD_HEADER_LEN.saturating_add(body)
                    }
                },
            },
            Self::Http => {
                buf.len() >= MAX_HTTP_HEAD_LEN
                    || buf.first().is_some_and(|b| !b.is_ascii_uppercase())
                    || buf.windows(4).any(|w| w == b"\r\n\r\n")
            }
        }
    }

    /// Get the host name that the client asks for, if the data contains one.
    pub(crate) fn host_name(self, buf: &[u8]) -> Option<String> {
        match self {
            Self::Tls => extract_sni(buf),
            Self::Http => extract_http_host(buf),
        }
    }
}

/// Read from `reader` until `buf` holds enough data for `inspect`, the peer
/// closes its side, or `limit` elapses.
///
/// The function keeps all the bytes that it reads, also on timeout, so that
/// the caller can forward them to the destination.
///
/// # Errors
/// Returns the I/O error of a failed read.
pub(crate) async fn read_initial<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut buf: Vec<u8>,
    inspect: Inspect,
    limit: Duration,
) -> std::io::Result<Vec<u8>> {
    let deadline = tokio::time::Instant::now().checked_add(limit);
    let mut chunk = [0u8; 4096];
    while !inspect.is_complete(&buf) {
        let read = reader.read(&mut chunk);
        let result = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, read).await {
                Ok(result) => result,
                Err(_) => break, // The client sent no more data in time.
            },
            None => read.await,
        };
        let n = result?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    Ok(buf)
}

/// A bounds-checked reader over a byte slice.
struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.data.len() {
            return None;
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).and_then(|b| b.first().copied())
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
    }

    fn u24(&mut self) -> Option<usize> {
        let b = self.take(3)?;
        Some(
            (usize::from(*b.first()?) << 16)
                | (usize::from(*b.get(1)?) << 8)
                | usize::from(*b.get(2)?),
        )
    }

    /// Read a vector that has a one-byte length prefix.
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    /// Read a vector that has a two-byte length prefix.
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// Get the SNI host name from a TLS record that holds a ClientHello.
///
/// Returns `None` if the data is not a TLS handshake record, is not a
/// ClientHello, has no `server_name` extension, or is malformed. The function
/// reads only the first record. If the ClientHello continues in a second
/// record and the extension is not in the first record, the function
/// returns `None`.
pub(crate) fn extract_sni(record: &[u8]) -> Option<String> {
    let mut rec = Cursor::new(record);
    if rec.u8()? != TLS_HANDSHAKE {
        return None;
    }
    let _legacy_version = rec.u16()?;
    let record_len = usize::from(rec.u16()?);
    // Use the available part of the record body if the record is cut short.
    let body = rec.take(record_len).unwrap_or(rec.data);

    let mut hs = Cursor::new(body);
    if hs.u8()? != TLS_CLIENT_HELLO {
        return None;
    }
    let hello_len = hs.u24()?;
    let hello = hs.take(hello_len).unwrap_or(hs.data);

    let mut ch = Cursor::new(hello);
    let _client_version = ch.u16()?;
    let _random = ch.take(32)?;
    let _session_id = ch.vec8()?;
    let _cipher_suites = ch.vec16()?;
    let _compression = ch.vec8()?;
    let mut extensions = Cursor::new(ch.vec16()?);

    while !extensions.data.is_empty() {
        let ext_type = extensions.u16()?;
        let ext_data = extensions.vec16()?;
        if ext_type != TLS_EXT_SERVER_NAME {
            continue;
        }
        let mut list = Cursor::new(Cursor::new(ext_data).vec16()?);
        while !list.data.is_empty() {
            let name_type = list.u8()?;
            let name = list.vec16()?;
            if name_type == 0 {
                return std::str::from_utf8(name).ok().map(str::to_string);
            }
        }
        return None;
    }
    None
}

/// Get the host name from the `Host` header of an HTTP/1.x request head.
///
/// The function removes the port. It returns `None` if there is no `Host`
/// header, if the head is not valid UTF-8, or if the host is an IP literal
/// (an IP literal gives no domain name to check). A value that is not a
/// valid authority (see [`pent_rules::parse_authority`]) comes back as
/// written: it is no valid host name, so the check of the name refuses it.
pub(crate) fn extract_http_host(head: &[u8]) -> Option<String> {
    let end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(head.len());
    let text = std::str::from_utf8(head.get(..end)?).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    if !request_line.contains(" HTTP/") {
        return None;
    }
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("host") {
            continue;
        }
        let value = value.trim();
        return match pent_rules::parse_authority(value) {
            // An IP literal such as "[::1]:80" gives no name to check.
            Ok(authority) => match authority.host() {
                pent_rules::AuthorityHost::Ip(_) => None,
                pent_rules::AuthorityHost::Name(host) => Some(host.to_string()),
            },
            // A value that is not a valid authority is the name to check,
            // as written. It is no valid host name, so the check refuses it.
            Err(_) => Some(value.to_string()),
        };
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)] // test infrastructure
pub(crate) mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // the generator uses only literals
mod inspect_properties;
