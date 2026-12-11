//! The configuration of the DNS server, and the resolvers of the host from
//! `/etc/resolv.conf`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tracing::warn;

/// The file that holds the resolvers of the host.
pub(super) const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Read the resolvers from the text of a `resolv.conf` file.
///
/// Each `nameserver` line gives one address on port 53. The function skips
/// a line with no address and an address that it cannot parse, and it
/// returns `None` when the text has no usable address.
pub(super) fn parse_resolv_conf(content: &str) -> Option<Vec<SocketAddr>> {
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

/// Configuration for the DNS server.
#[derive(Debug, Clone)]
pub struct DnsServerConfig {
    /// Address to bind the DNS server to.
    /// Default: `127.0.0.1:5353`
    // Only `DnsServer::run` reads the field, and only tests call it.
    #[cfg_attr(not(test), allow(dead_code))]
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

    /// The most time that a UDP query waits for a question. UDP gives no
    /// sign that the resolver of the client stopped, so the wait ends here
    /// with `SERVFAIL`; the question stays open, and its answer reaches
    /// the next try. glibc and Go stop after 10 s (two tries of 5 s).
    /// Default: 12 seconds
    pub udp_wait: Duration,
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
            udp_wait: Duration::from_secs(12),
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
    pub(super) fn read_system_resolvers() -> Option<Vec<SocketAddr>> {
        Self::read_resolvers(std::path::Path::new(RESOLV_CONF))
    }

    /// Read the resolvers from the file at `path`.
    ///
    /// The caller gives the path, thus a test can give another file.
    /// Returns `None` when pent cannot read the file, and when the file
    /// holds no usable `nameserver` line.
    pub(super) fn read_resolvers(path: &std::path::Path) -> Option<Vec<SocketAddr>> {
        parse_resolv_conf(&std::fs::read_to_string(path).ok()?)
    }

    /// The TTL bounds in seconds: `(min, max)`.
    pub(super) fn ttl_bounds(&self) -> (u32, u32) {
        let max = u32::try_from(self.ttl.as_secs()).unwrap_or(u32::MAX);
        let min = u32::try_from(self.min_ttl.as_secs()).unwrap_or(u32::MAX);
        (min, max)
    }
}
