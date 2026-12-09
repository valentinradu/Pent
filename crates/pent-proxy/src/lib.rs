//! Domain-filtered proxy for sandbox network isolation.
//!
//! `pent-proxy` provides DNS + TCP proxying with domain allowlist enforcement.
//! Sandboxed processes can only reach the internet through this proxy,
//! which enforces domain-level access control.
//!
//! # Architecture
//!
//! ```text
//! Sandboxed Process
//!       |
//!       | (only allowed outbound)
//!       v
//! pent-proxy (127.0.0.1:PROXY_PORT)
//!       |
//!       +-- DNS Server (intercepts queries)
//!       |      |
//!       |      +-- allowed domain? --> resolve via upstream
//!       |      +-- blocked domain? --> return NXDOMAIN
//!       |
//!       +-- TCP Proxy (forwards connections)
//!              |
//!              +-- destination in resolved set? --> forward
//!              +-- unknown destination? --> reject
//! ```
//!
//! # Components
//!
//! - [`DnsServer`]: Intercepts DNS queries, resolves only allowed domains
//! - [`TcpProxy`]: Forwards TCP connections to resolved (allowed) destinations
//! - [`DomainFilter`]: Matches domains against allowlist (supports wildcards)
//! - [`ProxyServer`]: Combined DNS + TCP proxy server
//!
//! # Usage
//!
//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use pent_proxy::{ProxyConfig, ProxyServer};
//!
//! let config = ProxyConfig {
//!     domain_allowlist: vec![
//!         "api.anthropic.com".to_string(),
//!         "*.github.com".to_string(),
//!     ],
//!     ..ProxyConfig::default()
//! };
//!
//! let handle = ProxyServer::new(config)?.start().await?;
//! println!("the proxy listens on {:?}", handle.proxy_addr());
//! handle.shutdown().await?;
//! # Ok(())
//! # }
//! ```
//!
//! # Security Model
//!
//! - Binds to `127.0.0.1` only (not reachable from network)
//! - Sandboxed processes forced to use this proxy via network namespace
//! - On Linux, the proxy has no host listener: it serves on listeners that
//!   the child made in its own network namespace
//!   ([`ProxyHandle::attach_listeners`])
//! - No authentication needed (localhost-only binding is the security boundary)
//! - The TCP proxy rejects destinations that are not public addresses
//!   (loopback, private, link-local and similar ranges), unless
//!   [`ProxyConfig::private_destinations`] permits them. This also stops DNS
//!   rebinding to the host.
//! - On ports 443 and 80 the TCP proxy reads the TLS SNI or the HTTP `Host`
//!   header and checks it against the allowlist. ECH and an encrypted inner
//!   `Host` header can hide the real host; the proxy cannot see them.
//!

mod dns;
mod filter;
mod inspect;
mod netaddr;
mod proxy;
mod server;
#[cfg(test)]
mod test_support;

pub use dns::{DnsServer, DnsServerConfig};
pub use filter::{DomainFilter, DomainMatch};
pub use netaddr::PrivateDestinations;
pub use pent_rules::{DomainName, DomainNameError};
pub use proxy::{TcpProxy, TcpProxyConfig};
pub use server::{ConfigError, ExternalListeners, ProxyConfig, ProxyHandle, ProxyServer};

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Result type for proxy operations.
pub type Result<T> = std::result::Result<T, ProxyError>;

/// The decision of a [`DomainDecider`] about a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainVerdict {
    /// Permit the access.
    Allow,
    /// Refuse the access: a rule, an answer, or no pentd.
    Deny,
    /// The deadline came first. The access gets the error of a refusal,
    /// and the question stays open, so a later try can get the answer.
    Deadline,
    /// Too many questions wait already (see
    /// [`SharedState::question_limit`]). The access gets the error of a
    /// refusal at once, and no question goes to pentd.
    Busy,
}

/// The default number of questions of the proxy and of DNS that wait at one
/// time (see [`SharedState::question_limit`]).
pub const MAX_WAITING_QUESTIONS: usize = 64;

/// The future of a decision of a [`DomainDecider`].
pub type DecisionFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = DomainVerdict> + Send + 'a>>;

/// Decides an access to a domain that the allowlist does not hold: a DNS
/// query or a connection.
///
/// `pent run` gives its chain of deciders, which can ask pentd. The proxy
/// waits for the decision, and the decider keeps to `deadline`.
pub trait DomainDecider: Send + Sync + std::fmt::Debug {
    /// The decision about `name` with no question (a rule, a flag, an
    /// answer of this run), or `None` when only a question can decide it.
    fn known(&self, name: &pent_rules::DomainName) -> Option<DomainVerdict>;

    /// Decide an access to `name`, and wait at most `deadline`.
    fn decide<'a>(
        &'a self,
        name: &'a pent_rules::DomainName,
        deadline: std::time::Duration,
    ) -> DecisionFuture<'a>;
}

// ── Lock helpers ─────────────────────────────────────────────────────────────
//
// These centralise the `unwrap_or_else(|e| e.into_inner())` poisoning-recovery
// pattern so it isn't repeated at every lock site.

fn read_lock<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_lock<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Errors that can occur in proxy operations.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// Failed to bind to address.
    #[error("Failed to bind to {addr}: {source}")]
    Bind {
        /// The address that the proxy tried to bind.
        addr: SocketAddr,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },

    /// DNS resolution failed.
    #[error("DNS resolution failed for {domain}: {message}")]
    DnsResolution {
        /// The name that the proxy tried to resolve.
        domain: String,
        /// The reason.
        message: String,
    },

    /// Domain blocked by allowlist.
    #[error("Domain blocked: {domain}")]
    DomainBlocked {
        /// The blocked domain, or a description of the blocked destination.
        domain: String,
    },

    /// The destination address is not a public address.
    #[error("Destination {addr} blocked: the address is {reason}")]
    NonPublicDestination {
        /// The destination.
        addr: SocketAddr,
        /// The address range of the destination (for example `loopback`).
        reason: String,
    },

    /// A domain name or an allowlist pattern is not valid.
    #[error("Invalid domain name: {0}")]
    InvalidDomain(#[from] DomainNameError),

    /// The proxy configuration is not valid.
    #[error("Invalid proxy configuration: {0}")]
    Config(#[from] ConfigError),

    /// The client did not complete the proxy handshake in time.
    #[error("The client did not complete the proxy handshake in time")]
    HandshakeTimeout,

    /// TCP connection failed.
    #[error("TCP connection to {addr} failed: {source}")]
    TcpConnection {
        /// The destination.
        addr: SocketAddr,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Server shutdown error.
    #[error("Server shutdown error: {0}")]
    Shutdown(String),

    /// A listener from another process cannot be used.
    #[error("Cannot use the listener: {0}")]
    Listener(#[source] std::io::Error),

    /// Internal error.
    #[error("Internal error: {0}")]
    Internal(String),
}

/// Resolved address with associated domain.
///
/// Tracks which domain a resolved IP belongs to,
/// allowing the TCP proxy to verify connections are to allowed destinations.
#[derive(Debug, Clone)]
pub struct ResolvedAddress {
    /// The domain that was resolved.
    pub domain: String,

    /// The resolved IP addresses.
    pub addresses: Vec<std::net::IpAddr>,

    /// When this resolution expires (TTL-based).
    pub expires_at: std::time::Instant,
}

/// Default maximum number of IP entries in the resolution cache.
const DEFAULT_MAX_CACHE_ENTRIES: usize = 4096;

/// Maximum number of domains that the cache keeps for one IP address.
///
/// Many domains on a shared CDN can resolve to the same address. The limit
/// keeps the memory for one address bounded.
const MAX_DOMAINS_PER_IP: usize = 64;

/// One domain that an IP address was resolved from.
#[derive(Debug, Clone)]
struct DomainEntry {
    /// The domain name.
    domain: String,
    /// When this mapping expires.
    expires_at: std::time::Instant,
    /// When the cache recorded this mapping.
    inserted_at: std::time::Instant,
}

/// The domains of one IP address.
#[derive(Debug, Default)]
struct IpEntry {
    domains: Vec<DomainEntry>,
}

impl IpEntry {
    /// The time of the most recent insertion for this address.
    fn last_inserted(&self) -> Option<std::time::Instant> {
        self.domains.iter().map(|d| d.inserted_at).max()
    }
}

/// Cache of resolved domains.
///
/// Maps IP addresses back to domains for TCP proxy validation.
/// Entries expire based on DNS TTL. One IP address can map to more than one
/// domain, because domains on a shared host or CDN can resolve to the same
/// address.
///
/// The cache is bounded by `max_entries` IP addresses. On insert, expired
/// entries are evicted first; if the cache is still full, the addresses with
/// the oldest insertion time are evicted until there is room.
pub struct ResolutionCache {
    /// Map from IP address to the domains that resolved to it.
    entries: std::sync::RwLock<std::collections::HashMap<std::net::IpAddr, IpEntry>>,
    /// Maximum number of IP entries to retain.
    max_entries: usize,
}

impl ResolutionCache {
    /// Create a new empty cache with the default capacity limit.
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_max(DEFAULT_MAX_CACHE_ENTRIES)
    }

    /// Create a new empty cache with a custom capacity limit.
    #[must_use]
    pub fn new_with_max(max_entries: usize) -> Self {
        Self {
            entries: std::sync::RwLock::new(std::collections::HashMap::new()),
            max_entries,
        }
    }

    /// Insert a resolved address into the cache.
    ///
    /// Adds the domain to the set of domains of each address. If the address
    /// already has the domain, the expiry time is updated.
    ///
    /// Evicts expired entries first, then evicts the oldest-by-insertion-time
    /// entries if the cache is still at capacity.
    ///
    /// # Arguments
    /// * `resolved` - The resolved address to cache
    #[allow(clippy::needless_pass_by_value)] // owned for ergonomics at call sites
    pub fn insert(&self, resolved: ResolvedAddress) {
        self.insert_at(resolved, std::time::Instant::now());
    }

    /// The same as [`ResolutionCache::insert`], with the time as a
    /// parameter.
    ///
    /// A test cannot wait for an entry to expire, and it cannot make the
    /// expiry of an entry equal to the time of the check. With the time as
    /// a parameter it can do both.
    #[allow(clippy::needless_pass_by_value)] // owned for ergonomics at call sites
    pub fn insert_at(&self, resolved: ResolvedAddress, now: std::time::Instant) {
        let mut entries = write_lock(&self.entries);

        // 1. Evict expired entries
        entries.retain(|_, entry| {
            entry.domains.retain(|d| d.expires_at > now);
            !entry.domains.is_empty()
        });

        // 2. If still at or over capacity, evict oldest-by-insertion-time
        let new_ips = resolved
            .addresses
            .iter()
            .filter(|ip| !entries.contains_key(ip))
            .count();
        while !entries.is_empty() && entries.len().saturating_add(new_ips) > self.max_entries {
            if let Some(oldest_ip) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_inserted())
                .map(|(ip, _)| *ip)
            {
                entries.remove(&oldest_ip);
            } else {
                break;
            }
        }

        // 3. Insert new entries
        for addr in &resolved.addresses {
            let entry = entries.entry(*addr).or_default();
            if let Some(existing) = entry
                .domains
                .iter_mut()
                .find(|d| d.domain == resolved.domain)
            {
                existing.expires_at = existing.expires_at.max(resolved.expires_at);
                existing.inserted_at = now;
                continue;
            }
            if entry.domains.len() >= MAX_DOMAINS_PER_IP {
                if let Some(pos) = entry
                    .domains
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, d)| d.inserted_at)
                    .map(|(i, _)| i)
                {
                    entry.domains.swap_remove(pos);
                }
            }
            entry.domains.push(DomainEntry {
                domain: resolved.domain.clone(),
                expires_at: resolved.expires_at,
                inserted_at: now,
            });
        }
    }

    /// Look up a domain for an IP address.
    ///
    /// Returns `Some(domain)` if the IP was resolved from an allowed domain
    /// and the cache entry hasn't expired. If more than one domain resolved
    /// to the IP, returns the domain that the cache recorded last.
    ///
    /// # Arguments
    /// * `addr` - The IP address to look up
    pub fn lookup(&self, addr: &std::net::IpAddr) -> Option<String> {
        self.lookup_at(addr, std::time::Instant::now())
    }

    /// The same as [`ResolutionCache::lookup`], with the time as a
    /// parameter. See [`ResolutionCache::insert_at`].
    pub fn lookup_at(&self, addr: &std::net::IpAddr, now: std::time::Instant) -> Option<String> {
        let entries = read_lock(&self.entries);
        entries.get(addr).and_then(|entry| {
            entry
                .domains
                .iter()
                .filter(|d| d.expires_at > now)
                .max_by_key(|d| d.inserted_at)
                .map(|d| d.domain.clone())
        })
    }

    /// Look up all the domains that resolved to an IP address and did not
    /// expire.
    ///
    /// # Arguments
    /// * `addr` - The IP address to look up
    pub fn lookup_all(&self, addr: &std::net::IpAddr) -> Vec<String> {
        self.lookup_all_at(addr, std::time::Instant::now())
    }

    /// The same as [`ResolutionCache::lookup_all`], with the time as a
    /// parameter. See [`ResolutionCache::insert_at`].
    pub fn lookup_all_at(&self, addr: &std::net::IpAddr, now: std::time::Instant) -> Vec<String> {
        let entries = read_lock(&self.entries);
        entries.get(addr).map_or_else(Vec::new, |entry| {
            entry
                .domains
                .iter()
                .filter(|d| d.expires_at > now)
                .map(|d| d.domain.clone())
                .collect()
        })
    }

    /// Returns true if the cache is empty.
    pub fn is_empty(&self) -> bool {
        read_lock(&self.entries).is_empty()
    }

    /// Returns the number of IP entries in the cache.
    pub fn len(&self) -> usize {
        read_lock(&self.entries).len()
    }
}

impl Default for ResolutionCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared state between DNS server and TCP proxy.
///
/// Contains the domain filter and resolution cache.
/// The filter is wrapped in `RwLock` to support runtime domain additions.
pub struct SharedState {
    /// Domain filter for allowlist matching (wrapped for mutation).
    filter: std::sync::RwLock<DomainFilter>,

    /// Cache of resolved addresses.
    pub(crate) cache: ResolutionCache,

    /// Optional channel for structured watch events.
    event_tx: Option<tokio::sync::mpsc::UnboundedSender<pent_rules::WatchEvent>>,

    /// The decider of a domain that the allowlist does not hold. Without
    /// it, the allowlist alone decides.
    decider: Option<Arc<dyn DomainDecider>>,

    /// The slots of the questions that wait, for DNS and the proxy
    /// together (see [`SharedState::question_limit`]).
    questions: Arc<tokio::sync::Semaphore>,

    /// The number of slots of `questions`.
    question_limit: usize,

    /// The number of watch events that the proxy could not send, because
    /// the receiver was closed.
    dropped_events: AtomicU64,

    /// Total number of proxy connections ever accepted (DNS queries + TCP
    /// CONNECT requests).  Monotonically increasing; used by the caller to
    /// detect whether the sandboxed process is actually routing traffic
    /// through the proxy.  Stored as an Arc so callers can cheaply clone
    /// a reference for use in background tasks.
    pub connections_accepted: Arc<AtomicU64>,
}

impl SharedState {
    /// Create new shared state with the given domain allowlist.
    ///
    /// Patterns that are not valid are skipped with a warning. Use
    /// [`SharedState::try_new`] to get an error instead.
    ///
    /// # Arguments
    /// * `allowlist` - List of allowed domains (supports wildcards like `*.github.com`)
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // Vec<String> owned for ergonomics
    pub fn new(allowlist: Vec<String>) -> Self {
        Self::from_filter(DomainFilter::new(&allowlist))
    }

    /// Create new shared state, and reject allowlist patterns that are not valid.
    ///
    /// # Errors
    /// Returns [`ProxyError::InvalidDomain`] if a pattern is not valid.
    pub fn try_new(allowlist: &[String]) -> Result<Self> {
        Ok(Self::from_filter(DomainFilter::try_new(allowlist)?))
    }

    fn from_filter(filter: DomainFilter) -> Self {
        Self {
            filter: std::sync::RwLock::new(filter),
            cache: ResolutionCache::new(),
            event_tx: None,
            decider: None,
            questions: Arc::new(tokio::sync::Semaphore::new(MAX_WAITING_QUESTIONS)),
            question_limit: MAX_WAITING_QUESTIONS,
            dropped_events: AtomicU64::new(0),
            connections_accepted: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Set the channel for structured watch events. The proxy sends one
    /// event for each DNS query and each TCP connection attempt.
    #[must_use]
    pub fn with_event_tx(
        mut self,
        event_tx: Option<tokio::sync::mpsc::UnboundedSender<pent_rules::WatchEvent>>,
    ) -> Self {
        self.event_tx = event_tx;
        self
    }

    /// Set the decider of a domain that the allowlist does not hold.
    #[must_use]
    pub fn with_decider(mut self, decider: Option<Arc<dyn DomainDecider>>) -> Self {
        self.decider = decider;
        self
    }

    /// Set the number of questions that wait at one time (the default is
    /// [`MAX_WAITING_QUESTIONS`]).
    #[must_use]
    pub fn with_question_limit(mut self, limit: usize) -> Self {
        self.questions = Arc::new(tokio::sync::Semaphore::new(limit));
        self.question_limit = limit;
        self
    }

    /// The number of DNS queries and proxy connections that can wait for a
    /// question at one time. An access above it gets
    /// [`DomainVerdict::Busy`] at once, so the waiting accesses never hold
    /// each slot of a server, and a name with a rule still gets its
    /// answer. Each server checks at its start that the limit is below its
    /// own number of slots.
    #[must_use]
    pub const fn question_limit(&self) -> usize {
        self.question_limit
    }

    /// Check that the question limit is below `slots`, the number of
    /// slots of `server`.
    ///
    /// # Errors
    /// `ConfigError::QuestionLimit` when the limit is not below `slots`.
    pub fn check_question_limit(
        &self,
        server: &'static str,
        slots: usize,
    ) -> std::result::Result<(), crate::server::ConfigError> {
        if self.question_limit < slots {
            return Ok(());
        }
        Err(crate::server::ConfigError::QuestionLimit {
            questions: self.question_limit,
            server,
            slots,
        })
    }

    /// Decide whether the policy permits a connection to `domain` within
    /// [`pent_rules::PROXY_DEADLINE`]. See [`SharedState::decide_domain`].
    pub async fn permits_connection(&self, domain: &DomainName) -> bool {
        self.decide_domain(domain, pent_rules::PROXY_DEADLINE).await == DomainVerdict::Allow
    }

    /// Decide an access to `name`. The allowlist permits it, else the
    /// decider decides within `deadline`. Without a decider, a domain off
    /// the allowlist gets `Deny`.
    pub async fn decide_domain(
        &self,
        name: &DomainName,
        deadline: std::time::Duration,
    ) -> DomainVerdict {
        if self.allows(name) {
            return DomainVerdict::Allow;
        }
        let Some(decider) = &self.decider else {
            return DomainVerdict::Deny;
        };
        if let Some(verdict) = decider.known(name) {
            return verdict;
        }
        // The access waits for a question: it takes a slot of the shared
        // limit, which goes free when the decision comes.
        let Ok(_slot) = Arc::clone(&self.questions).try_acquire_owned() else {
            return DomainVerdict::Busy;
        };
        decider.decide(name, deadline).await
    }

    /// Return true if the policy permits `name` with no question: the
    /// allowlist, or a decision that the decider knows already.
    pub fn permits_now(&self, name: &DomainName) -> bool {
        if self.allows(name) {
            return true;
        }
        let Some(decider) = &self.decider else {
            return false;
        };
        decider.known(name) == Some(DomainVerdict::Allow)
    }

    /// Return true if a decider decides the domains off the allowlist. A
    /// refusal then comes from a rule, an answer, a deadline or a missing
    /// pentd, not from the allowlist alone.
    pub const fn has_decider(&self) -> bool {
        self.decider.is_some()
    }

    /// Send a watch event, and count it if the receiver is closed.
    pub fn emit(&self, event: pent_rules::WatchEvent) {
        if let Some(tx) = &self.event_tx {
            if tx.send(event).is_err() {
                self.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// The number of watch events that the proxy could not deliver,
    /// because the receiver of the channel was closed.
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Check if a domain is allowed by the filter. A text that is not a
    /// valid host name is not allowed.
    pub fn is_allowed(&self, domain: &str) -> bool {
        read_lock(&self.filter).is_allowed(domain)
    }

    /// Return true if the allowlist permits `name`.
    pub fn allows(&self, name: &DomainName) -> bool {
        read_lock(&self.filter).allows(name)
    }

    /// Add a domain to the allowlist.
    ///
    /// Mutates the filter in-place in O(1) amortized time.
    ///
    /// # Errors
    /// Returns [`ProxyError::InvalidDomain`] if the pattern is not valid.
    pub fn add_domain(&self, domain: String) -> Result<()> {
        write_lock(&self.filter).push(domain)?;
        Ok(())
    }

    /// Insert a resolved address into the cache.
    ///
    /// This is the canonical way for the DNS server to populate the cache.
    /// The DNS server calls it only for a domain that the policy permits.
    pub fn insert_resolved(&self, resolved: ResolvedAddress) {
        self.cache.insert(resolved);
    }

    /// Look up a cached domain for a given IP address.
    ///
    /// Returns the domain name if the IP was resolved through the DNS server
    /// and the cache entry has not expired. Used by the TCP proxy to verify
    /// that a destination IP came from an allowed domain.
    pub fn lookup_resolved(&self, addr: &std::net::IpAddr) -> Option<String> {
        self.cache.lookup(addr)
    }

    /// Look up all the cached domains for a given IP address.
    pub fn lookup_resolved_all(&self, addr: &std::net::IpAddr) -> Vec<String> {
        self.cache.lookup_all(addr)
    }

    /// Get the current allowlist patterns.
    pub fn allowlist(&self) -> Vec<String> {
        read_lock(&self.filter).patterns()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;
