//! The upstream side of the DNS server: the query to each upstream server,
//! and the check of its response.

use super::wire::{
    build_dns_query, rcode, read_name, read_question, read_u16, read_u32, rtype, LabelBytes,
    Pointers, WireError, CLASS_IN, FLAG_QR, HEADER_LEN,
};
use super::{DnsServer, UDP_BUFFER_LEN};
use crate::{ProxyError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tracing::{debug, warn};

/// Clamp a TTL to the bounds. The maximum has priority over the minimum.
pub(super) fn clamp_ttl(ttl: u32, (min, max): (u32, u32)) -> u32 {
    ttl.max(min).min(max)
}

/// The useful parts of an upstream response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UpstreamReply {
    /// The response, with the TTLs clamped.
    pub(super) message: Vec<u8>,
    /// The response code.
    pub(super) rcode: u8,
    /// The A and AAAA addresses in the answer section.
    pub(super) addresses: Vec<IpAddr>,
    /// The smallest clamped TTL of the address records, in seconds.
    pub(super) address_ttl: Option<u32>,
}

/// Check an upstream response against the query, clamp all the TTLs in it,
/// and collect the addresses in the answer section.
pub(super) fn process_upstream_response(
    mut message: Vec<u8>,
    expected_id: u16,
    name: &str,
    qtype: u16,
    bounds: (u32, u32),
) -> std::result::Result<UpstreamReply, WireError> {
    if message.len() < HEADER_LEN {
        return Err(WireError::Truncated);
    }
    let id = read_u16(&message, 0)?;
    let flags = *message.get(2).ok_or(WireError::Truncated)?;
    let rcode = *message.get(3).ok_or(WireError::Truncated)? & 0x0F;
    if id != expected_id || flags & FLAG_QR == 0 || read_u16(&message, 4)? != 1 {
        return Err(WireError::Mismatch);
    }
    let question = read_question(&message, Pointers::Allowed)?;
    if !question.name.eq_ignore_ascii_case(name)
        || question.qtype != qtype
        || question.qclass != CLASS_IN
    {
        return Err(WireError::Mismatch);
    }

    let ancount = usize::from(read_u16(&message, 6)?);
    let nscount = usize::from(read_u16(&message, 8)?);
    let arcount = usize::from(read_u16(&message, 10)?);
    let total = ancount.saturating_add(nscount).saturating_add(arcount);

    let mut addresses = Vec::new();
    let mut address_ttl: Option<u32> = None;
    let mut pos = question.end;
    for index in 0..total {
        let (_, after_name) = read_name(&message, pos, Pointers::Allowed, LabelBytes::Any)?;
        let rr_type = read_u16(&message, after_name)?;
        let ttl_pos = after_name.saturating_add(4);
        let ttl = read_u32(&message, ttl_pos)?;
        let rdlen = usize::from(read_u16(&message, after_name.saturating_add(8))?);
        let rdata_start = after_name.saturating_add(10);
        let rdata = message
            .get(rdata_start..rdata_start.saturating_add(rdlen))
            .ok_or(WireError::Truncated)?;

        // The TTL field of an OPT record holds flags, not a TTL.
        let clamped = clamp_ttl(ttl, bounds);
        if index < ancount {
            let address = match (rr_type, rdata.len()) {
                (rtype::A, 4) => <[u8; 4]>::try_from(rdata)
                    .ok()
                    .map(|o| IpAddr::V4(Ipv4Addr::from(o))),
                (rtype::AAAA, 16) => <[u8; 16]>::try_from(rdata)
                    .ok()
                    .map(|o| IpAddr::V6(Ipv6Addr::from(o))),
                _ => None,
            };
            if let Some(address) = address {
                addresses.push(address);
                address_ttl = Some(address_ttl.map_or(clamped, |t| t.min(clamped)));
            }
        }
        if rr_type != rtype::OPT {
            if let Some(field) = message.get_mut(ttl_pos..ttl_pos.saturating_add(4)) {
                field.copy_from_slice(&clamped.to_be_bytes());
            }
        }
        pos = rdata_start.saturating_add(rdlen);
    }
    message.truncate(pos);

    Ok(UpstreamReply {
        message,
        rcode,
        addresses,
        address_ttl,
    })
}

/// Make a transaction ID that a remote host cannot easily guess.
pub(super) fn random_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    let [a, b, ..] = hasher.finish().to_le_bytes();
    u16::from_le_bytes([a, b])
}

impl DnsServer {
    /// Forward a query for `name` and `qtype` to the upstream servers.
    ///
    /// Tries each upstream in turn. A NOERROR or NXDOMAIN response ends the
    /// search; the server skips an upstream that fails, times out, or
    /// answers SERVFAIL or REFUSED, and logs each skipped upstream.
    pub(super) async fn query_upstream(&self, name: &str, qtype: u16) -> Result<UpstreamReply> {
        use tokio::net::UdpSocket;

        if self.upstreams.is_empty() {
            return Err(ProxyError::DnsResolution {
                domain: name.to_string(),
                message: "No upstream DNS servers configured".to_string(),
            });
        }

        const ANY_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        const ANY_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        let bounds = self.config.ttl_bounds();

        // A fresh socket is created for each upstream so that ICMP errors or
        // stale state from a non-responsive server cannot affect the next attempt.
        for upstream in self.upstreams.iter() {
            let local = if upstream.is_ipv6() { ANY_V6 } else { ANY_V4 };
            let socket = match UdpSocket::bind(local).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(%upstream, error = %e, "skip the DNS upstream: bind failed");
                    continue;
                }
            };
            if let Err(e) = socket.connect(upstream).await {
                warn!(%upstream, error = %e, "skip the DNS upstream: connect failed");
                continue;
            }
            let id = random_id();
            let query = build_dns_query(id, name, qtype);
            if let Err(e) = socket.send(&query).await {
                warn!(%upstream, error = %e, "skip the DNS upstream: send failed");
                continue;
            }

            match self.receive_reply(&socket, id, name, qtype, bounds).await {
                Some(reply) if reply.rcode == rcode::NOERROR || reply.rcode == rcode::NXDOMAIN => {
                    return Ok(reply);
                }
                Some(reply) => {
                    warn!(%upstream, rcode = reply.rcode, name, "skip the DNS upstream: error response");
                }
                None => {
                    warn!(%upstream, name, "skip the DNS upstream: no valid response in time");
                }
            }
        }

        Err(ProxyError::DnsResolution {
            domain: name.to_string(),
            message: "Failed to resolve via any upstream server".to_string(),
        })
    }

    /// Receive the response that matches the query, until the resolve
    /// timeout. The server ignores datagrams that do not match.
    async fn receive_reply(
        &self,
        socket: &tokio::net::UdpSocket,
        id: u16,
        name: &str,
        qtype: u16,
        bounds: (u32, u32),
    ) -> Option<UpstreamReply> {
        let deadline = tokio::time::Instant::now().checked_add(self.config.resolve_timeout)?;
        let mut buf = vec![0u8; UDP_BUFFER_LEN];
        loop {
            let len = match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Ok(Ok(len)) => len,
                Ok(Err(e)) => {
                    debug!(error = %e, "DNS upstream receive error");
                    return None;
                }
                Err(_) => return None,
            };
            let message = buf.get(..len).unwrap_or_default().to_vec();
            match process_upstream_response(message, id, name, qtype, bounds) {
                Ok(reply) => return Some(reply),
                Err(e) => debug!(error = %e, "ignore the DNS upstream datagram"),
            }
        }
    }
}
