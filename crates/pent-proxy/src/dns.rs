//! DNS server with domain filtering.
//!
//! Intercepts DNS queries from sandboxed processes and only resolves
//! domains that are on the allowlist. Blocked domains receive REFUSED.
//!
//! # Protocol Support
//!
//! - UDP DNS (standard port 53 or custom)
//! - All query types. The server forwards the query type of the client to
//!   the upstream server (A, AAAA, CNAME, TXT, MX, HTTPS, SVCB and others)
//!   and returns the upstream answer. Zone transfers (AXFR, IXFR) get
//!   NOTIMP.
//! - Exactly one question per query. Other queries get FORMERR.
//!
//! # Resolution Flow
//!
//! ```text
//! Client Query
//!      |
//!      v
//! DomainFilter::matches(domain)?
//!      |
//!      +-- yes --> Forward the query (same QTYPE) to upstream DNS
//!      |                 |
//!      |                 v
//!      |           Clamp TTLs; cache A/AAAA answers in ResolutionCache
//!      |                 |
//!      |                 v
//!      |           Return the upstream answer
//!      |
//!      +-- no --> Return REFUSED (SERVFAIL at the deadline of a question)
//! ```
//!

use crate::{DomainName, ProxyError, Result, SharedState};
use pent_rules::{Outcome, WatchEvent};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tracing::{debug, warn};

/// DNS header length.
const HEADER_LEN: usize = 12;

/// The receive buffer size for client queries and upstream responses.
const UDP_BUFFER_LEN: usize = 4096;

/// The time after which the server closes an idle DNS TCP connection.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// The maximum length of a domain name in wire format.
const MAX_WIRE_NAME_LEN: usize = 255;

/// The maximum number of compression pointers that a name can follow.
const MAX_POINTER_HOPS: usize = 32;

/// The file that holds the resolvers of the host.
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Read the resolvers from the text of a `resolv.conf` file.
///
/// Each `nameserver` line gives one address on port 53. The function skips
/// a line with no address and an address that it cannot parse, and it
/// returns `None` when the text has no usable address.
fn parse_resolv_conf(content: &str) -> Option<Vec<SocketAddr>> {
    let resolvers: Vec<SocketAddr> = content
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            if parts.next() != Some("nameserver") {
                return None;
            }
            let entry = parts.next()?;
            // Remove a zone index such as "fe80::1%eth0": the parser does
            // not accept it.
            let ip_text = entry.split('%').next().unwrap_or(entry);
            match ip_text.parse::<IpAddr>() {
                Ok(ip) => Some(SocketAddr::new(ip, 53)),
                Err(_) => {
                    warn!(nameserver = %entry, "skip the nameserver entry that is not an IP address");
                    None
                }
            }
        })
        .collect();

    if resolvers.is_empty() {
        None
    } else {
        Some(resolvers)
    }
}

/// Header flag: the message is a response.
const FLAG_QR: u8 = 0x80;
/// Header flag: the response is truncated.
const FLAG_TC: u8 = 0x02;
/// Header flag: recursion desired.
const FLAG_RD: u8 = 0x01;
/// Header flag (second byte): recursion available.
const FLAG_RA: u8 = 0x80;

/// Response codes.
mod rcode {
    pub(super) const NOERROR: u8 = 0;
    pub(super) const FORMERR: u8 = 1;
    pub(super) const SERVFAIL: u8 = 2;
    pub(super) const NXDOMAIN: u8 = 3;
    pub(super) const NOTIMP: u8 = 4;
    pub(super) const REFUSED: u8 = 5;
}

/// Record types that the server handles in a special way.
mod rtype {
    pub(super) const A: u16 = 1;
    pub(super) const AAAA: u16 = 28;
    pub(super) const OPT: u16 = 41;
    pub(super) const IXFR: u16 = 251;
    pub(super) const AXFR: u16 = 252;
}

/// The class IN.
const CLASS_IN: u16 = 1;

/// The text name of a record type, for log and trace messages.
fn qtype_name(qtype: u16) -> String {
    let name = match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        other => return format!("TYPE{other}"),
    };
    name.to_string()
}

/// Configuration for the DNS server.
#[derive(Debug, Clone)]
pub struct DnsServerConfig {
    /// Address to bind the DNS server to.
    /// Default: `127.0.0.1:5353`
    pub bind_addr: SocketAddr,

    /// Upstream DNS servers for resolution.
    /// Default: `None` (use system resolvers from `/etc/resolv.conf`)
    ///
    /// If `None`, the server reads system DNS configuration at startup.
    /// Set explicitly to override system resolvers.
    pub upstream: Option<Vec<SocketAddr>>,

    /// Maximum TTL.
    ///
    /// The server uses the upstream TTL, but not more than this value, for
    /// the TTLs in the response and for the expiry of the IP-to-domain
    /// cache.
    /// Default: 5 minutes
    pub ttl: Duration,

    /// Minimum TTL.
    ///
    /// The server increases a shorter upstream TTL to this value, so that
    /// the cache does not change too frequently. `ttl` has priority if it is
    /// smaller.
    /// Default: 30 seconds
    pub min_ttl: Duration,

    /// Per-upstream timeout when resolving a query.
    /// Default: 5 seconds
    pub resolve_timeout: Duration,

    /// Maximum number of client queries that the server handles at the same
    /// time. One slow upstream query does not block the other queries.
    /// Default: 256
    pub max_concurrent_queries: usize,
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        const LOCALHOST_ANY: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Self {
            bind_addr: LOCALHOST_ANY,
            upstream: None, // Use system resolvers
            ttl: Duration::from_secs(300),
            min_ttl: Duration::from_secs(30),
            resolve_timeout: Duration::from_secs(5),
            max_concurrent_queries: 256,
        }
    }
}

impl DnsServerConfig {
    /// Get upstream servers, falling back to system resolvers.
    ///
    /// Reads `/etc/resolv.conf` if no explicit upstream is set.
    /// Falls back to well-known public DNS if system config is unavailable.
    #[must_use]
    pub fn get_upstream(&self) -> Vec<SocketAddr> {
        if let Some(ref upstream) = self.upstream {
            return upstream.clone();
        }

        // Try to read system DNS configuration
        Self::read_system_resolvers().unwrap_or_else(|| {
            // Fallback to well-known public DNS
            const CLOUDFLARE: SocketAddr =
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
            const GOOGLE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
            vec![CLOUDFLARE, GOOGLE]
        })
    }

    /// Read system DNS resolvers from /etc/resolv.conf.
    fn read_system_resolvers() -> Option<Vec<SocketAddr>> {
        Self::read_resolvers(std::path::Path::new(RESOLV_CONF))
    }

    /// Read the resolvers from the file at `path`.
    ///
    /// The caller gives the path, thus a test can give another file.
    /// Returns `None` when pent cannot read the file, and when the file
    /// holds no usable `nameserver` line.
    fn read_resolvers(path: &std::path::Path) -> Option<Vec<SocketAddr>> {
        parse_resolv_conf(&std::fs::read_to_string(path).ok()?)
    }

    /// The TTL bounds in seconds: `(min, max)`.
    fn ttl_bounds(&self) -> (u32, u32) {
        let max = u32::try_from(self.ttl.as_secs()).unwrap_or(u32::MAX);
        let min = u32::try_from(self.min_ttl.as_secs()).unwrap_or(u32::MAX);
        (min, max)
    }
}

/// Clamp a TTL to the bounds. The maximum has priority over the minimum.
fn clamp_ttl(ttl: u32, (min, max): (u32, u32)) -> u32 {
    ttl.max(min).min(max)
}

/// An error in a DNS message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum WireError {
    #[error("the message is too short")]
    Truncated,
    #[error("a label length byte uses the reserved bits 0x40 or 0x80")]
    ReservedLabelType,
    #[error("a compression pointer is not permitted here")]
    UnexpectedPointer,
    #[error("a compression pointer does not point backward")]
    BadPointer,
    #[error("a label contains a dot or a byte that is not printable ASCII")]
    BadLabelByte,
    #[error("the name is longer than 255 bytes")]
    NameTooLong,
    #[error("the upstream response does not match the query")]
    Mismatch,
}

/// Read a big-endian `u16` at `pos`.
fn read_u16(msg: &[u8], pos: usize) -> std::result::Result<u16, WireError> {
    match msg.get(pos..pos.saturating_add(2)) {
        Some([a, b]) => Ok(u16::from_be_bytes([*a, *b])),
        _ => Err(WireError::Truncated),
    }
}

/// Read a big-endian `u32` at `pos`.
fn read_u32(msg: &[u8], pos: usize) -> std::result::Result<u32, WireError> {
    match msg.get(pos..pos.saturating_add(4)) {
        Some([a, b, c, d]) => Ok(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(WireError::Truncated),
    }
}

/// How to treat compression pointers in a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pointers {
    /// Pointers are not permitted (a name in the question of a query).
    Forbidden,
    /// Pointers are permitted (names in a response).
    Allowed,
}

/// How to treat the bytes of a label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LabelBytes {
    /// Accept only printable ASCII without `.` (names that the server uses).
    Strict,
    /// Accept all bytes (owner names of records that the server skips).
    Any,
}

/// Read a domain name at `start`.
///
/// Returns the name in text form (labels joined with `.`) and the position
/// after the name in the message.
fn read_name(
    msg: &[u8],
    start: usize,
    pointers: Pointers,
    bytes: LabelBytes,
) -> std::result::Result<(String, usize), WireError> {
    let mut pos = start;
    let mut after: Option<usize> = None;
    let mut hops = 0usize;
    let mut wire_len = 0usize;
    let mut labels: Vec<String> = Vec::new();

    loop {
        let len_byte = *msg.get(pos).ok_or(WireError::Truncated)?;
        match len_byte >> 6 {
            0b00 => {
                let len = usize::from(len_byte);
                wire_len = wire_len.saturating_add(len).saturating_add(1);
                if wire_len > MAX_WIRE_NAME_LEN {
                    return Err(WireError::NameTooLong);
                }
                if len == 0 {
                    pos = pos.saturating_add(1);
                    break;
                }
                let first = pos.saturating_add(1);
                let label = msg
                    .get(first..first.saturating_add(len))
                    .ok_or(WireError::Truncated)?;
                if bytes == LabelBytes::Strict
                    && label.iter().any(|b| *b == b'.' || !b.is_ascii_graphic())
                {
                    return Err(WireError::BadLabelByte);
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
                pos = first.saturating_add(len);
            }
            0b11 => {
                if pointers == Pointers::Forbidden {
                    return Err(WireError::UnexpectedPointer);
                }
                let low = *msg.get(pos.saturating_add(1)).ok_or(WireError::Truncated)?;
                let target = (usize::from(len_byte & 0x3F) << 8) | usize::from(low);
                if after.is_none() {
                    after = Some(pos.saturating_add(2));
                }
                hops = hops.saturating_add(1);
                if target >= pos || hops > MAX_POINTER_HOPS {
                    return Err(WireError::BadPointer);
                }
                pos = target;
            }
            _ => return Err(WireError::ReservedLabelType),
        }
    }

    Ok((labels.join("."), after.unwrap_or(pos)))
}

/// The parsed question of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Question {
    /// The name as the client sent it (labels joined with `.`).
    name: String,
    qtype: u16,
    qclass: u16,
    /// The position after the question in the message.
    end: usize,
}

/// Read the question at offset 12.
fn read_question(msg: &[u8], pointers: Pointers) -> std::result::Result<Question, WireError> {
    let (name, pos) = read_name(msg, HEADER_LEN, pointers, LabelBytes::Strict)?;
    let qtype = read_u16(msg, pos)?;
    let qclass = read_u16(msg, pos.saturating_add(2))?;
    Ok(Question {
        name,
        qtype,
        qclass,
        end: pos.saturating_add(4),
    })
}

/// The useful parts of an upstream response.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UpstreamReply {
    /// The response, with the TTLs clamped.
    message: Vec<u8>,
    /// The response code.
    rcode: u8,
    /// The A and AAAA addresses in the answer section.
    addresses: Vec<IpAddr>,
    /// The smallest clamped TTL of the address records, in seconds.
    address_ttl: Option<u32>,
}

/// Check an upstream response against the query, clamp all the TTLs in it,
/// and collect the addresses in the answer section.
fn process_upstream_response(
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
fn random_id() -> u16 {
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

/// Build a query for `name` and `qtype` with the transaction ID `id`.
fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(HEADER_LEN.saturating_add(name.len()).saturating_add(6));
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[FLAG_RD, 0x00]); // Standard query, recursion desired
    query.extend_from_slice(&[0x00, 0x01]); // QDCOUNT: 1
    query.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN, NS, AR
    for label in name.split('.').filter(|l| !l.is_empty()) {
        // `DomainName` limits a label to 63 bytes.
        query.push(u8::try_from(label.len()).unwrap_or(63));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0); // Root label
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&CLASS_IN.to_be_bytes());
    query
}

/// Build a response without answers, with the response code `code`.
///
/// If `question_end` is `Some`, the response repeats the question of the
/// query; otherwise its QDCOUNT is 0.
fn build_error_response(query: &[u8], question_end: Option<usize>, code: u8) -> Vec<u8> {
    let mut response = Vec::with_capacity(query.len().max(HEADER_LEN));
    response.extend_from_slice(query.get(..2).unwrap_or(&[0, 0])); // ID
    let rd = query.get(2).map_or(0, |f| f & FLAG_RD);
    let opcode = query.get(2).map_or(0, |f| f & 0x78);
    response.push(FLAG_QR | opcode | rd);
    response.push(FLAG_RA | (code & 0x0F));
    let question = question_end.and_then(|end| query.get(HEADER_LEN..end));
    let qdcount: u16 = u16::from(question.is_some());
    response.extend_from_slice(&qdcount.to_be_bytes());
    response.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN, NS, AR
    if let Some(question) = question {
        response.extend_from_slice(question);
    }
    response
}

/// DNS server that filters queries by domain allowlist.
///
/// Only resolves domains that match the configured allowlist.
/// All other domains receive REFUSED responses.
pub struct DnsServer {
    /// Server configuration.
    config: DnsServerConfig,

    /// Shared state with domain filter and resolution cache.
    state: Arc<SharedState>,

    /// The upstream servers, read once at creation.
    upstreams: Arc<[SocketAddr]>,
}

impl DnsServer {
    /// Create a new DNS server.
    ///
    /// Reads the upstream servers once (see [`DnsServerConfig::get_upstream`]).
    ///
    /// # Arguments
    /// * `config` - Server configuration
    /// * `state` - Shared state containing domain filter and cache
    ///
    /// # Errors
    /// `ProxyError::Config` when the question limit of `state` is not below
    /// `max_concurrent_queries` (see [`SharedState::question_limit`]).
    pub fn new(config: DnsServerConfig, state: Arc<SharedState>) -> Result<Self> {
        state.check_question_limit("DNS queries", config.max_concurrent_queries)?;
        let upstreams = config.get_upstream().into();
        Ok(Self {
            config,
            state,
            upstreams,
        })
    }

    /// Start the DNS server.
    ///
    /// Binds to the configured address and starts handling DNS queries.
    /// This method runs until the server is shut down.
    ///
    /// # Errors
    /// * `ProxyError::Bind` - If binding to `config.bind_addr` fails.
    /// * `ProxyError::Internal` - Fatal server error during operation.
    pub async fn run(&self) -> Result<()> {
        use tokio::net::UdpSocket;

        let socket =
            UdpSocket::bind(self.config.bind_addr)
                .await
                .map_err(|e| ProxyError::Bind {
                    addr: self.config.bind_addr,
                    source: e,
                })?;

        self.run_on(socket).await
    }

    /// Run the DNS server on a pre-bound socket.
    ///
    /// Used by [`crate::ProxyServer::start`] which pre-binds the socket to
    /// obtain the actual OS-assigned port before spawning the server task.
    ///
    /// The server handles each query in its own task, with at most
    /// `max_concurrent_queries` tasks at the same time. The tasks belong to
    /// this future: when the caller drops the future, the tasks stop.
    ///
    /// # Errors
    /// * `Err(ProxyError::Internal)` - Server error
    pub async fn run_on(&self, socket: tokio::net::UdpSocket) -> Result<()> {
        let socket = Arc::new(socket);
        let worker = Arc::new(Self {
            config: self.config.clone(),
            state: Arc::clone(&self.state),
            upstreams: Arc::clone(&self.upstreams),
        });
        let limit = Arc::new(tokio::sync::Semaphore::new(
            self.config.max_concurrent_queries.max(1),
        ));
        let mut tasks = tokio::task::JoinSet::new();
        let mut buf = vec![0u8; UDP_BUFFER_LEN];

        loop {
            let (len, src) = tokio::select! {
                received = socket.recv_from(&mut buf) => match received {
                    Ok(result) => result,
                    Err(e) => {
                        // Log error but continue serving
                        warn!(error = %e, "DNS recv error");
                        continue;
                    }
                },
                Some(finished) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(e) = finished {
                        if e.is_panic() {
                            warn!(error = %e, "DNS query task panicked");
                        }
                    }
                    continue;
                }
            };

            let query = buf.get(..len).unwrap_or_default().to_vec();
            // Ignore responses: an answer to a response can cause a loop.
            if query.get(2).is_some_and(|flags| flags & FLAG_QR != 0) {
                continue;
            }

            let permit = Arc::clone(&limit)
                .acquire_owned()
                .await
                .map_err(|e| ProxyError::Internal(format!("DNS query limiter closed: {e}")))?;
            let worker = Arc::clone(&worker);
            let socket = Arc::clone(&socket);
            tasks.spawn(async move {
                let _permit = permit;
                let response = match worker.handle_query(&query).await {
                    Ok(response) => response,
                    Err(e) => {
                        debug!(error = %e, "DNS query handling error");
                        Self::build_servfail_response(&query)
                    }
                };
                if let Err(e) = socket.send_to(&response, src).await {
                    warn!(error = %e, "DNS send error");
                }
            });
        }
    }

    /// Run the DNS server over TCP on a listener that the caller made.
    ///
    /// Each message has a two-byte length prefix (RFC 1035, section 4.2.2).
    /// One connection can send more than one query. The server closes a
    /// connection that is idle for 10 seconds. At most
    /// `max_concurrent_queries` connections are open at the same time; the
    /// server closes a new connection above this limit. The connection tasks
    /// belong to this future: when the caller drops the future, the tasks
    /// stop.
    ///
    /// # Errors
    /// Currently infallible: the loop runs until the caller drops the
    /// future. The `Result` return type matches [`DnsServer::run_on`].
    pub async fn run_tcp_on(&self, listener: tokio::net::TcpListener) -> Result<()> {
        let worker = Arc::new(Self {
            config: self.config.clone(),
            state: Arc::clone(&self.state),
            upstreams: Arc::clone(&self.upstreams),
        });
        let limit = Arc::new(tokio::sync::Semaphore::new(
            self.config.max_concurrent_queries.max(1),
        ));
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let (stream, peer) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(result) => result,
                    Err(e) => {
                        warn!(error = %e, "DNS TCP accept error");
                        continue;
                    }
                },
                Some(finished) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(e) = finished {
                        if e.is_panic() {
                            warn!(error = %e, "DNS TCP task panicked");
                        }
                    }
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                debug!(client = %peer, "DNS TCP connection limit reached; closing");
                continue;
            };
            let worker = Arc::clone(&worker);
            tasks.spawn(async move {
                let _permit = permit;
                if let Err(e) = worker.serve_tcp(stream).await {
                    debug!(client = %peer, error = %e, "DNS TCP connection error");
                }
            });
        }
    }

    /// Answer the queries of one DNS TCP connection until the client closes
    /// it or it is idle for `TCP_IDLE_TIMEOUT`.
    async fn serve_tcp(&self, mut stream: tokio::net::TcpStream) -> std::io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let mut len_buf = [0u8; 2];
            match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
                Ok(Ok(_)) => {}
                // The client is gone: it closed the connection, the read
                // failed, or the connection was idle for too long. The
                // server holds no state between two queries of one
                // connection, thus it ends the connection in each case.
                // The server itself continues with the next client.
                Ok(Err(_)) | Err(_) => return Ok(()),
            }
            let len = usize::from(u16::from_be_bytes(len_buf));
            let mut query = vec![0u8; len];
            match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            }
            // Ignore responses: an answer to a response can cause a loop.
            if query.get(2).is_some_and(|flags| flags & FLAG_QR != 0) {
                return Ok(());
            }
            let response = match self.handle_query(&query).await {
                Ok(response) => response,
                Err(e) => {
                    debug!(error = %e, "DNS query handling error");
                    Self::build_servfail_response(&query)
                }
            };
            let Ok(response_len) = u16::try_from(response.len()) else {
                debug!(len = response.len(), "DNS response too long for TCP");
                return Ok(());
            };
            let mut out = Vec::with_capacity(response.len().saturating_add(2));
            out.extend_from_slice(&response_len.to_be_bytes());
            out.extend_from_slice(&response);
            stream.write_all(&out).await?;
        }
    }

    /// Build a SERVFAIL response for internal errors.
    fn build_servfail_response(query: &[u8]) -> Vec<u8> {
        let question_end = read_question(query, Pointers::Forbidden)
            .ok()
            .map(|q| q.end);
        build_error_response(query, question_end, rcode::SERVFAIL)
    }

    /// Handle a single DNS query.
    ///
    /// # Arguments
    /// * `query` - The DNS query to handle
    ///
    /// # Returns
    /// * DNS response bytes to send back to client
    ///
    /// # Behavior
    /// * Answers FORMERR if the query does not have exactly one valid question
    /// * Checks the domain against the policy
    /// * Sends one watch event for each query with a valid question that the
    ///   server does not reject as not implemented
    /// * If allowed: forwards the query type to upstream, caches A/AAAA
    ///   answers, returns the upstream answer
    /// * If blocked: returns REFUSED; at the deadline of a question,
    ///   SERVFAIL
    async fn handle_query(&self, query: &[u8]) -> Result<Vec<u8>> {
        // Validate minimum DNS header size
        if query.len() < HEADER_LEN {
            return Err(ProxyError::Internal("DNS query too short".to_string()));
        }
        let flags = query.get(2).copied().unwrap_or(0);
        let opcode = (flags >> 3) & 0x0F;
        if opcode != 0 {
            return Ok(build_error_response(query, None, rcode::NOTIMP));
        }
        if read_u16(query, 4).ok() != Some(1) {
            return Ok(build_error_response(query, None, rcode::FORMERR));
        }
        let question = match read_question(query, Pointers::Forbidden) {
            Ok(q) => q,
            Err(e) => {
                debug!(error = %e, "malformed DNS question");
                return Ok(build_error_response(query, None, rcode::FORMERR));
            }
        };
        let respond = |code| build_error_response(query, Some(question.end), code);
        let type_name = qtype_name(question.qtype);

        if question.qclass != CLASS_IN
            || question.qtype == rtype::AXFR
            || question.qtype == rtype::IXFR
        {
            return Ok(respond(rcode::NOTIMP));
        }

        // Check the domain against the policy (ASCII case-insensitive). The
        // server forwards the same normalized name that it checks, and
        // nothing goes upstream before the policy permits the name.
        //
        // A refusal is REFUSED, never NXDOMAIN: pent never says that a name
        // that exists does not exist. At the deadline of a question the
        // answer is SERVFAIL ("cannot answer now"), and the question stays
        // open, so a later try can get the answer.
        let name = match question.name.parse::<DomainName>() {
            Ok(name) => name,
            Err(_) => {
                // The name is not valid, thus it has no normalized form. The
                // event uses the lowercase name without the trailing dot.
                let raw = question.name.trim_end_matches('.').to_ascii_lowercase();
                self.emit_dns(raw, type_name, Outcome::Denied);
                return Ok(respond(rcode::REFUSED));
            }
        };
        let verdict = self
            .state
            .decide_domain(&name, pent_rules::DNS_DEADLINE)
            .await;
        // The server forwards the text of the name that it checked.
        let name = String::from(name);
        match verdict {
            crate::DomainVerdict::Allow => {}
            crate::DomainVerdict::Deny => {
                self.emit_dns(name, type_name, Outcome::Denied);
                return Ok(respond(rcode::REFUSED));
            }
            crate::DomainVerdict::Deadline => {
                self.emit_dns(name, type_name, Outcome::Denied);
                return Ok(respond(rcode::SERVFAIL));
            }
            // "Cannot answer now": the C library tries again later.
            crate::DomainVerdict::Busy => {
                self.emit_dns(name, type_name, Outcome::Denied);
                return Ok(respond(rcode::SERVFAIL));
            }
        }
        // The event records the policy decision. An upstream failure after
        // this point does not change the outcome.
        self.emit_dns(name.clone(), type_name, Outcome::Allowed);

        let reply = self.query_upstream(&name, question.qtype).await?;

        // Cache the addresses with the same TTL that the client gets.
        if let Some(ttl) = reply.address_ttl {
            self.state.insert_resolved(crate::ResolvedAddress {
                domain: name,
                addresses: reply.addresses.clone(),
                expires_at: std::time::Instant::now()
                    .checked_add(Duration::from_secs(u64::from(ttl)))
                    .unwrap_or_else(std::time::Instant::now),
            });
        }

        Ok(Self::finish_response(query, &question, reply.message))
    }

    /// Send a watch event for one DNS query.
    fn emit_dns(&self, name: String, qtype: String, outcome: Outcome) {
        self.state.emit(WatchEvent::Dns {
            name,
            qtype,
            outcome,
        });
    }

    /// Change an upstream response into the response for the client.
    fn finish_response(query: &[u8], question: &Question, mut message: Vec<u8>) -> Vec<u8> {
        // ID of the client.
        if let (Some(dst), Some(src)) = (message.get_mut(..2), query.get(..2)) {
            dst.copy_from_slice(src);
        }
        // QR=1, opcode 0, AA=0, RD from the client, RA=1, rcode from
        // upstream.
        //
        // The truncation bit of the upstream answer stays. An earlier
        // version cleared it, with the reason that pent served no DNS over
        // TCP. Pent serves DNS over TCP now, so a client that sees the bit
        // asks again over TCP and gets the whole answer. Without the bit
        // the client takes a part of the answer for the whole one.
        let rd = query.get(2).map_or(0, |f| f & FLAG_RD);
        if let Some(flags) = message.get_mut(2) {
            *flags = FLAG_QR | rd | (*flags & FLAG_TC);
        }
        if let Some(flags) = message.get_mut(3) {
            *flags = FLAG_RA | (*flags & 0x0F);
        }
        // Copy the question of the client, so that the case of the name is
        // the same as in the query. The names have the same length, thus
        // the compression pointers in the answers stay correct.
        let client_question = query.get(HEADER_LEN..question.end);
        let upstream_question = message.get_mut(HEADER_LEN..question.end);
        if let (Some(dst), Some(src)) = (upstream_question, client_question) {
            if dst.eq_ignore_ascii_case(src) {
                dst.copy_from_slice(src);
            }
        }
        message
    }

    /// Forward a query for `name` and `qtype` to the upstream servers.
    ///
    /// Tries each upstream in turn. A NOERROR or NXDOMAIN response ends the
    /// search; the server skips an upstream that fails, times out, or
    /// answers SERVFAIL or REFUSED, and logs each skipped upstream.
    async fn query_upstream(&self, name: &str, qtype: u16) -> Result<UpstreamReply> {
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

    /// Build a REFUSED response for a blocked domain.
    ///
    /// # Arguments
    /// * `query` - The original query (for copying ID and question)
    #[cfg(test)]
    fn build_refused_response(query: &[u8]) -> Vec<u8> {
        let question_end = read_question(query, Pointers::Forbidden)
            .ok()
            .map(|q| q.end);
        build_error_response(query, question_end, rcode::REFUSED)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;

/// Property tests of the DNS wire parser and the DNS builder.
///
/// A hostile program chooses every byte of a query, and a hostile upstream
/// server chooses every byte of a response. The properties here hold for
/// each of those byte strings. See `docs/testing/fuzzing-and-coverage.md`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // the generator uses only literals
mod wire_properties {
    use super::*;
    use crate::test_support::{rounds, Rng};

    /// The number of messages that each property test reads by default.
    const ROUNDS: usize = 200_000;

    /// Append a domain name to `out`.
    ///
    /// The generator writes normal labels, labels that are too long, labels
    /// with the reserved length bits, and compression pointers, so that the
    /// parser sees every label type.
    fn push_name(rng: &mut Rng, out: &mut Vec<u8>) {
        let labels = rng.below(6);
        for _ in 0..labels {
            match rng.below(16) {
                0 => {
                    // A compression pointer to a random place.
                    let target = rng.below(out.len().max(1));
                    #[allow(clippy::cast_possible_truncation, reason = "the pointer is 14 bits")]
                    let hi = 0xC0 | ((target >> 8) & 0x3F) as u8;
                    #[allow(clippy::cast_possible_truncation, reason = "the low byte")]
                    let lo = (target & 0xFF) as u8;
                    out.push(hi);
                    out.push(lo);
                    return;
                }
                1 => {
                    // A length byte with a reserved bit pattern.
                    out.push(0x40 | rng.byte() & 0x3F);
                }
                2 => {
                    // A label that says more bytes than the message holds.
                    out.push(0x3F);
                    let len = rng.below(10);
                    out.extend(rng.bytes(len));
                    return;
                }
                3 => {
                    // A label at the limit of 63 bytes, to reach the length
                    // check of a name of 253 characters.
                    out.push(63);
                    out.extend(std::iter::repeat_n(b'a', 63));
                }
                _ => {
                    let len = rng.below(20);
                    #[allow(clippy::cast_possible_truncation, reason = "len is below 20")]
                    out.push(len as u8);
                    if rng.one_in(2) {
                        // A label that a host name can hold, so that the
                        // test reaches the normalization and the builder.
                        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
                        for _ in 0..len {
                            let at = rng.below(ALPHABET.len());
                            out.push(*ALPHABET.get(at).unwrap_or(&b'a'));
                        }
                    } else {
                        out.extend(rng.bytes(len));
                    }
                }
            }
        }
        out.push(0);
    }

    /// The shape of a generated message.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Shape {
        /// A message as a client sends it.
        Query,
        /// A message as an upstream server sends it: the QR bit is set, the
        /// question count is 1, and the class is IN. Without this shape
        /// `process_upstream_response` rejects nearly every input before it
        /// reads one record.
        Response,
    }

    /// Build a message that looks like a DNS query or a DNS response.
    fn gen_message(rng: &mut Rng, shape: Shape) -> Vec<u8> {
        if rng.one_in(8) {
            // Pure noise, of a length that can be shorter than the header.
            let len = rng.below(40);
            return rng.bytes(len);
        }
        let mut msg = rng.bytes(HEADER_LEN);
        // A plausible question count, and plausible record counts.
        let questions = if shape == Shape::Response {
            1
        } else {
            rng.below(3)
        };
        let counts = [questions, rng.below(3), rng.below(3), rng.below(3)];
        for (index, count) in counts.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation, reason = "the count is below 3")]
            let bytes = (*count as u16).to_be_bytes();
            let at = 4usize.saturating_add(index.saturating_mul(2));
            if let Some(field) = msg.get_mut(at..at.saturating_add(2)) {
                field.copy_from_slice(&bytes);
            }
        }
        if shape == Shape::Response {
            if let Some(flags) = msg.get_mut(2) {
                *flags |= FLAG_QR;
            }
        }
        push_name(rng, &mut msg);
        msg.extend(rng.bytes(2)); // QTYPE
        if shape == Shape::Response {
            msg.extend(CLASS_IN.to_be_bytes());
        } else {
            msg.extend(rng.bytes(2)); // QCLASS
        }
        let records = counts[1]
            .saturating_add(counts[2])
            .saturating_add(counts[3]);
        for _ in 0..records {
            push_name(rng, &mut msg);
            msg.extend(rng.bytes(2)); // TYPE
            msg.extend(rng.bytes(2)); // CLASS
            msg.extend(rng.bytes(4)); // TTL
            let rdlen = rng.below(20);
            #[allow(clippy::cast_possible_truncation, reason = "rdlen is below 20")]
            msg.extend((rdlen as u16).to_be_bytes());
            msg.extend(rng.bytes(rdlen));
        }
        // Flip a few bytes, so that the structure breaks in every place.
        // A response keeps its header, so that the test reaches the records.
        let flips = if shape == Shape::Response {
            rng.below(2)
        } else {
            rng.below(4)
        };
        for _ in 0..flips {
            let first = if shape == Shape::Response {
                HEADER_LEN
            } else {
                0
            };
            let at = first.saturating_add(rng.below(msg.len().saturating_sub(first).max(1)));
            if let Some(byte) = msg.get_mut(at) {
                *byte = rng.byte();
            }
        }
        msg
    }

    /// `read_name` must return a name that follows its own rules, and it
    /// must always stop.
    #[test]
    fn read_name_holds_its_rules() {
        let mut rng = Rng::new(0x5EED_0001);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let msg = gen_message(&mut rng, Shape::Query);
            let start = rng.below(msg.len().max(1));
            for pointers in [Pointers::Forbidden, Pointers::Allowed] {
                if let Ok((name, after)) = read_name(&msg, start, pointers, LabelBytes::Strict) {
                    checked = checked.saturating_add(1);
                    assert!(
                        after <= msg.len(),
                        "the end {after} is after the message {}",
                        msg.len()
                    );
                    assert!(
                        name.len() <= MAX_WIRE_NAME_LEN,
                        "the name {name:?} is too long"
                    );
                    assert!(
                        name.bytes().all(|b| b.is_ascii_graphic()),
                        "the strict name {name:?} holds a byte that is not printable"
                    );
                }
                // The lenient mode takes every byte, but the length limit
                // and the end of the message still hold.
                if let Ok((name, after)) = read_name(&msg, start, pointers, LabelBytes::Any) {
                    assert!(after <= msg.len(), "the end {after} is after the message");
                    // A byte that is not valid UTF-8 becomes one replacement
                    // character, so the test counts characters, not bytes.
                    assert!(
                        name.chars().count() <= MAX_WIRE_NAME_LEN,
                        "the lenient name {name:?} is too long"
                    );
                }
            }
        }
        assert!(
            checked > total / 10,
            "only {checked} of {total} starts held a name; the test proves little"
        );
    }

    /// `read_question` must never return an end after the message.
    #[test]
    fn read_question_stays_in_the_message() {
        let mut rng = Rng::new(0x5EED_0002);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let msg = gen_message(&mut rng, Shape::Query);
            for pointers in [Pointers::Forbidden, Pointers::Allowed] {
                if let Ok(question) = read_question(&msg, pointers) {
                    checked = checked.saturating_add(1);
                    assert!(
                        question.end <= msg.len(),
                        "the question ends at {} after the message {}",
                        question.end,
                        msg.len()
                    );
                    assert!(
                        question.end >= HEADER_LEN,
                        "the question ends inside the header"
                    );
                }
            }
        }
        assert!(
            checked > total / 10,
            "only {checked} of {total} messages held a question; the test proves little"
        );
    }

    /// An error response is always a response: the QR bit is set, the header
    /// is complete, and the question count matches the question that the
    /// response holds. Without the QR bit the server would answer its own
    /// answer and make a loop.
    #[test]
    fn error_response_is_a_response() {
        let mut rng = Rng::new(0x5EED_0003);
        for _ in 0..rounds(ROUNDS) {
            let query = gen_message(&mut rng, Shape::Query);
            let end = read_question(&query, Pointers::Forbidden)
                .ok()
                .map(|q| q.end);
            for code in [
                rcode::FORMERR,
                rcode::SERVFAIL,
                rcode::NXDOMAIN,
                rcode::NOTIMP,
            ] {
                for question_end in [None, end] {
                    let response = build_error_response(&query, question_end, code);
                    assert!(
                        response.len() >= HEADER_LEN,
                        "the response is shorter than the header"
                    );
                    let flags = *response.get(2).unwrap();
                    assert!(flags & FLAG_QR != 0, "the response has no QR bit");
                    assert_eq!(
                        *response.get(3).unwrap() & 0x0F,
                        code,
                        "the response has the wrong code"
                    );
                    let qdcount = read_u16(&response, 4).unwrap();
                    let body = response.get(HEADER_LEN..).unwrap_or_default();
                    if qdcount == 0 {
                        assert!(body.is_empty(), "a response with no question has a body");
                    } else {
                        assert_eq!(qdcount, 1, "the question count is not 0 or 1");
                        let expected = question_end
                            .and_then(|e| query.get(HEADER_LEN..e))
                            .unwrap_or_default();
                        assert_eq!(body, expected, "the question is not the one of the query");
                    }
                }
            }
        }
    }

    /// `process_upstream_response` must never panic, and every TTL that it
    /// reports must be inside the bounds of the configuration.
    #[test]
    fn upstream_response_clamps_every_ttl() {
        let mut rng = Rng::new(0x5EED_0004);
        let bounds = (30u32, 300u32);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let msg = gen_message(&mut rng, Shape::Response);
            let id = read_u16(&msg, 0).unwrap_or(0);
            let name = read_question(&msg, Pointers::Allowed)
                .map(|q| q.name)
                .unwrap_or_default();
            let qtype = read_question(&msg, Pointers::Allowed)
                .map(|q| q.qtype)
                .unwrap_or(rtype::A);
            let len = msg.len();
            if let Ok(reply) = process_upstream_response(msg, id, &name, qtype, bounds) {
                checked = checked.saturating_add(1);
                assert!(
                    reply.message.len() <= len,
                    "the reply grew from {len} to {}",
                    reply.message.len()
                );
                if let Some(ttl) = reply.address_ttl {
                    assert!(
                        (bounds.0..=bounds.1).contains(&ttl),
                        "the TTL {ttl} is outside the bounds {bounds:?}"
                    );
                }
                assert!(reply.rcode <= 0x0F, "the rcode has more than four bits");
            }
        }
        assert!(
            checked > total / 100,
            "only {checked} of {total} messages were a usable response; the test proves little"
        );
    }

    /// The name that the server checks is the name that it sends upstream.
    ///
    /// The server reads the question, normalizes the name, checks the
    /// allowlist with it, and then builds a new query from the same text. If
    /// the build changed the name, the allowlist decision would apply to
    /// another name.
    #[test]
    fn the_checked_name_is_the_forwarded_name() {
        let mut rng = Rng::new(0x5EED_0005);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let msg = gen_message(&mut rng, Shape::Query);
            let Ok(question) = read_question(&msg, Pointers::Forbidden) else {
                continue;
            };
            let Ok(name) = question.name.parse::<DomainName>().map(String::from) else {
                continue;
            };
            checked = checked.saturating_add(1);
            let query = build_dns_query(0x1234, &name, question.qtype);
            match read_question(&query, Pointers::Forbidden) {
                Ok(built) => {
                    assert_eq!(
                        built.name, name,
                        "the forwarded name is not the checked one"
                    );
                    assert_eq!(built.qtype, question.qtype, "the query type changed");
                    assert_eq!(built.qclass, CLASS_IN, "the query class is not IN");
                    assert_eq!(built.end, query.len(), "the built query has extra bytes");
                }
                Err(e) => panic!("the built query for {name:?} does not parse: {e}"),
            }
        }
        assert!(
            checked > total / 100,
            "only {checked} of {total} questions held a valid host name; the test proves little"
        );
    }

    /// Build a query and the answer of an upstream server for it. The
    /// answer holds the flags `flags` in the second byte of the header.
    fn query_and_answer(flags: u8) -> (Vec<u8>, Vec<u8>) {
        let query = build_dns_query(0x1234, "example.com", rtype::A);
        let mut answer = query.clone();
        if let Some(byte) = answer.get_mut(2) {
            *byte = flags;
        }
        (query, answer)
    }

    /// The server must keep the truncation bit of the
    /// upstream answer. Without the bit the client takes a short answer as
    /// the whole answer and never asks again over TCP. The server does
    /// serve DNS over TCP (`DnsServer::run_tcp_on`), so the retry works.
    #[test]
    fn the_server_keeps_the_truncation_bit() {
        let (query, answer) = query_and_answer(FLAG_QR | FLAG_TC);
        let Ok(question) = read_question(&query, Pointers::Forbidden) else {
            panic!("the query of the test must parse");
        };
        let response = DnsServer::finish_response(&query, &question, answer);
        let Some(flags) = response.get(2) else {
            panic!("the response has no header");
        };
        assert!(
            flags & FLAG_TC != 0,
            "the server removed the truncation bit of the upstream answer"
        );
    }

    /// A clamped TTL is always inside the bounds, for every pair of bounds.
    #[test]
    fn clamp_ttl_stays_in_the_bounds() {
        let mut rng = Rng::new(0x5EED_0006);
        for _ in 0..rounds(ROUNDS) {
            #[allow(clippy::cast_possible_truncation, reason = "the test wants 32 bits")]
            let ttl = rng.next_u64() as u32;
            #[allow(clippy::cast_possible_truncation, reason = "the test wants 32 bits")]
            let min = rng.next_u64() as u32;
            #[allow(clippy::cast_possible_truncation, reason = "the test wants 32 bits")]
            let max = rng.next_u64() as u32;
            let clamped = clamp_ttl(ttl, (min, max));
            if min <= max {
                assert!(
                    (min..=max).contains(&clamped),
                    "clamp_ttl({ttl}, ({min}, {max})) gave {clamped}"
                );
            } else {
                // The maximum has priority, as the doc comment says.
                assert_eq!(clamped, max, "the maximum must win over the minimum");
            }
        }
    }
}
