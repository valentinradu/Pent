//! The HTTP handshake: an HTTP `CONNECT` request for a tunnel, or a plain
//! HTTP proxy request in the absolute form.

use super::handshake::{Failure, HandshakeError, Negotiated, Protocol, Target};
use crate::inspect;
use crate::{ProxyError, Result};
use pent_rules::AuthorityHost;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Read an HTTP request of a client (the first byte was already read).
///
/// Two forms arrive here. `CONNECT host:port HTTP/1.1` asks for a tunnel;
/// the bytes after the end of the headers go into
/// [`Negotiated::initial`]. Every other request line is a plain proxy
/// request in the absolute form (`GET http://host/path HTTP/1.1`), which a
/// client sends for an `http://` URL when `HTTP_PROXY` names the proxy.
/// The proxy then forwards the whole request, so the destination reaches
/// the same checks and each refusal becomes a recorded event.
pub(super) async fn negotiate_http_connect<S>(
    client: &mut S,
    first_byte: u8,
) -> std::result::Result<Negotiated, HandshakeError>
where
    S: AsyncRead + Unpin,
{
    let fail = |failure, message: String| {
        HandshakeError::new(
            Protocol::HttpConnect,
            Some(failure),
            ProxyError::Internal(message),
        )
    };

    let mut buf = vec![first_byte];
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos.saturating_add(4);
        }
        if buf.len() > inspect::MAX_HTTP_HEAD_LEN {
            return Err(fail(
                Failure::General,
                "HTTP CONNECT request head is too long".to_string(),
            ));
        }
        let n = client
            .read(&mut tmp)
            .await
            .map_err(|e| fail(Failure::General, format!("HTTP CONNECT read error: {e}")))?;
        if n == 0 {
            return Err(HandshakeError::new(
                Protocol::HttpConnect,
                None,
                ProxyError::Internal("HTTP CONNECT: the client closed the connection".to_string()),
            ));
        }
        buf.extend_from_slice(tmp.get(..n).unwrap_or_default());
    };

    let initial = buf.split_off(head_end.min(buf.len()));
    let header = std::str::from_utf8(&buf).map_err(|_| {
        fail(
            Failure::General,
            "HTTP CONNECT: non-UTF8 request".to_string(),
        )
    })?;
    let first_line = header.lines().next().unwrap_or("");
    let connect_error = match parse_http_connect_target(first_line) {
        Ok(target) => {
            return Ok(Negotiated {
                protocol: Protocol::HttpConnect,
                target,
                initial,
            })
        }
        Err(e) => e,
    };
    // Not a CONNECT: try the absolute form of a plain proxy request.
    let target = parse_http_forward_target(first_line).map_err(|_| HandshakeError {
        protocol: Protocol::HttpConnect,
        failure: Some(Failure::General),
        error: connect_error,
    })?;
    let mut forward = forward_head(header).into_bytes();
    forward.extend_from_slice(&initial);
    Ok(Negotiated {
        protocol: Protocol::Http,
        target,
        initial: forward,
    })
}

/// Parse "CONNECT host:port HTTP/1.x" into a [`Target`].
///
/// An IP literal (`1.2.3.4:443` or `[2001:db8::1]:443`) gives an IP target.
/// The port is necessary. See [`pent_rules::parse_authority`] for the
/// form of the authority.
pub(super) fn parse_http_connect_target(line: &str) -> Result<Target> {
    // Format: CONNECT <host>:<port> HTTP/1.x
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err(ProxyError::Internal(format!(
            "Expected CONNECT, got {method:?}"
        )));
    }

    let authority = pent_rules::parse_authority(target).map_err(|e| {
        ProxyError::Internal(format!("HTTP CONNECT target {target:?} is not valid: {e}"))
    })?;
    let port = authority.port().ok_or_else(|| {
        ProxyError::Internal(format!("HTTP CONNECT target missing port: {target:?}"))
    })?;
    Ok(target_of(authority.host(), port.get()))
}

/// The [`Target`] for the host of an authority and a port.
fn target_of(host: AuthorityHost<'_>, port: u16) -> Target {
    match host {
        AuthorityHost::Ip(ip) => Target::Ip(SocketAddr::new(ip, port)),
        AuthorityHost::Name(host) => Target::Domain {
            host: host.to_string(),
            port,
        },
    }
}

/// The default port of an `http` URL.
const HTTP_DEFAULT_PORT: u16 = 80;

/// Parse the request line of a plain HTTP proxy request into a [`Target`].
///
/// The form is `METHOD http://host[:port][/path] HTTP/1.x`, the
/// absolute form of RFC 9112. A client sends it for an `http://` URL when
/// `HTTP_PROXY` names the proxy. Without a port the target takes port 80.
///
/// # Errors
/// Returns `ProxyError::Internal` when the line is not an absolute-form
/// request for the `http` scheme, or when the authority is not valid (see
/// [`pent_rules::parse_authority`]).
pub(super) fn parse_http_forward_target(line: &str) -> Result<Target> {
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    if method.is_empty() || method.eq_ignore_ascii_case("CONNECT") {
        return Err(ProxyError::Internal(format!(
            "not a plain HTTP proxy request: {method:?}"
        )));
    }
    let scheme = uri.get(..7).unwrap_or_default();
    if !scheme.eq_ignore_ascii_case("http://") {
        return Err(ProxyError::Internal(format!(
            "the proxy forwards only an absolute http:// request: {uri:?}"
        )));
    }
    let rest = uri.get(7..).unwrap_or_default();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // RFC 9110 permits userinfo in a URI; it is not part of the authority
    // that the proxy connects to.
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let parsed = pent_rules::parse_authority(authority).map_err(|e| {
        ProxyError::Internal(format!("the request names no valid host: {uri:?}: {e}"))
    })?;
    let port = parsed
        .port()
        .map_or(HTTP_DEFAULT_PORT, std::num::NonZeroU16::get);
    Ok(target_of(parsed.host(), port))
}

/// Rewrite the head of a plain HTTP proxy request for the destination.
///
/// The proxy checks the destination one time, when the connection starts,
/// so the connection must carry one request only. The new head drops each
/// `Connection` and `Proxy-Connection` header of the client and asks the
/// server to close the connection after its answer. A client that then
/// sends a request for another host on the same connection reaches no
/// second destination.
///
/// The request line keeps the absolute form. An HTTP/1.1 server must
/// accept it (RFC 9112, section 3.2.2).
pub(super) fn forward_head(head: &str) -> String {
    /// The headers that the proxy replaces. The names are lowercase.
    const DROP: [&str; 2] = ["connection:", "proxy-connection:"];
    let mut out = String::with_capacity(head.len().saturating_add(19));
    let mut dropping = false;
    for (index, line) in head.split_inclusive("\r\n").enumerate() {
        let text = line.trim_end_matches(['\r', '\n']);
        if index > 0 && text.is_empty() {
            break; // The end of the head.
        }
        // A line that starts with a space belongs to the header above it.
        if index > 0 && text.starts_with([' ', '\t']) {
            if !dropping {
                out.push_str(line);
            }
            continue;
        }
        let lower = text.to_ascii_lowercase();
        dropping = index > 0 && DROP.iter().any(|name| lower.starts_with(name));
        if !dropping {
            out.push_str(line);
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}
