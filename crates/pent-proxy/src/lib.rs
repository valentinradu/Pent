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
pub use filter::{normalize_hostname, DomainFilter, DomainMatch, DomainNameError};
pub use netaddr::PrivateDestinations;
pub use proxy::{TcpProxy, TcpProxyConfig};
pub use server::{
    ConfigError, ExternalListeners, ProxyConfig, ProxyHandle, ProxyPolicy, ProxyServer,
};

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Result type for proxy operations.
pub type Result<T> = std::result::Result<T, ProxyError>;

/// The reason of the refusal of a domain, for a trace message. Without a
/// decider, the allowlist alone decides. With one, a rule, an answer, a
/// deadline or a missing pentd refused it, and `pent denials` names the
/// cause.
pub(crate) fn refusal_reason(state: &SharedState) -> &'static str {
    if state.has_decider() {
        "the domain is denied (see the cause: pent denials)"
    } else {
        "the domain is not in the allowlist"
    }
}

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
    fn known(&self, name: &pent_profile::DomainName) -> Option<DomainVerdict>;

    /// Decide an access to `name`, and wait at most `deadline`.
    fn decide<'a>(
        &'a self,
        name: &'a pent_profile::DomainName,
        deadline: std::time::Duration,
    ) -> DecisionFuture<'a>;
}

/// A structured event emitted by the proxy during trace mode.
///
/// Replaces the previous stringly-typed `"access:..."` prefix convention,
/// giving receivers a proper discriminant without string parsing.
///
/// The messages start with `network:`. A DNS message has the form
/// `network: DNS query for "<name>" (<type>) ...`. A TCP message names the
/// protocol (`SOCKS5` or `CONNECT`), the destination, and the destination
/// port.
#[derive(Debug, Clone)]
pub enum TraceEvent {
    /// A connection or DNS query was blocked by the allowlist.
    Violation(String),
    /// A connection or DNS query was permitted.
    Access(String),
    /// A connection to a port on localhost was blocked, because the profile
    /// does not open the port. The caller can name the fix
    /// (`--localhost <port>`) from `port`, not from the text.
    LocalhostClosed {
        /// The message, in the form of [`TraceEvent::Violation`].
        message: String,
        /// The port that the profile does not open.
        port: u16,
    },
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

    /// Optional channel for reporting trace events (violations and granted access).
    violation_tx: Option<tokio::sync::mpsc::UnboundedSender<TraceEvent>>,

    /// The policy of the proxy (enforce the allowlist, or observe only).
    policy: ProxyPolicy,

    /// Optional channel for structured watch events.
    event_tx: Option<tokio::sync::mpsc::UnboundedSender<pent_profile::WatchEvent>>,

    /// The decider of a domain that the allowlist does not hold, in enforce
    /// mode. Without it, the allowlist alone decides.
    decider: Option<Arc<dyn DomainDecider>>,

    /// The slots of the questions that wait, for DNS and the proxy
    /// together (see [`SharedState::question_limit`]).
    questions: Arc<tokio::sync::Semaphore>,

    /// The number of slots of `questions`.
    question_limit: usize,

    /// The number of trace events and watch events that the proxy could not
    /// send, because the receiver was closed.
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
    /// [`SharedState::try_with_violation_tx`] to get an error instead.
    ///
    /// # Arguments
    /// * `allowlist` - List of allowed domains (supports wildcards like `*.github.com`)
    #[must_use]
    pub fn new(allowlist: Vec<String>) -> Self {
        Self::with_violation_tx(allowlist, None)
    }

    /// Create new shared state, optionally wiring up a violation channel.
    ///
    /// Patterns that are not valid are skipped with a warning.
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // Vec<String> owned for ergonomics
    pub fn with_violation_tx(
        allowlist: Vec<String>,
        violation_tx: Option<tokio::sync::mpsc::UnboundedSender<TraceEvent>>,
    ) -> Self {
        Self::from_filter(DomainFilter::new(&allowlist), violation_tx)
    }

    /// Create new shared state, and reject allowlist patterns that are not valid.
    ///
    /// # Errors
    /// Returns [`ProxyError::InvalidDomain`] if a pattern is not valid.
    pub fn try_with_violation_tx(
        allowlist: &[String],
        violation_tx: Option<tokio::sync::mpsc::UnboundedSender<TraceEvent>>,
    ) -> Result<Self> {
        Ok(Self::from_filter(
            DomainFilter::try_new(allowlist)?,
            violation_tx,
        ))
    }

    fn from_filter(
        filter: DomainFilter,
        violation_tx: Option<tokio::sync::mpsc::UnboundedSender<TraceEvent>>,
    ) -> Self {
        Self {
            filter: std::sync::RwLock::new(filter),
            cache: ResolutionCache::new(),
            violation_tx,
            policy: ProxyPolicy::Enforce,
            event_tx: None,
            decider: None,
            questions: Arc::new(tokio::sync::Semaphore::new(MAX_WAITING_QUESTIONS)),
            question_limit: MAX_WAITING_QUESTIONS,
            dropped_events: AtomicU64::new(0),
            connections_accepted: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Set the policy of the proxy.
    #[must_use]
    pub const fn with_policy(mut self, policy: ProxyPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Set the channel for structured watch events. The proxy sends one
    /// event for each DNS query and each TCP connection attempt.
    #[must_use]
    pub fn with_event_tx(
        mut self,
        event_tx: Option<tokio::sync::mpsc::UnboundedSender<pent_profile::WatchEvent>>,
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

    /// Decide whether the policy permits a connection to `domain`, a
    /// normalized name, within [`pent_profile::PROXY_DEADLINE`]. See
    /// [`SharedState::decide_domain`].
    pub async fn permits_connection(&self, domain: &str) -> bool {
        self.decide_domain(domain, pent_profile::PROXY_DEADLINE)
            .await
            == DomainVerdict::Allow
    }

    /// Decide an access to `domain`, a normalized name. In observe mode
    /// the policy permits each domain. In enforce mode, the allowlist
    /// permits it, else the decider decides within `deadline`. Without a
    /// decider, a domain off the allowlist gets `Deny`.
    pub async fn decide_domain(
        &self,
        domain: &str,
        deadline: std::time::Duration,
    ) -> DomainVerdict {
        if self.is_permitted(domain) {
            return DomainVerdict::Allow;
        }
        let Some(decider) = &self.decider else {
            return DomainVerdict::Deny;
        };
        let Ok(name) = domain.parse::<pent_profile::DomainName>() else {
            return DomainVerdict::Deny;
        };
        if let Some(verdict) = decider.known(&name) {
            return verdict;
        }
        // The access waits for a question: it takes a slot of the shared
        // limit, which goes free when the decision comes.
        let Ok(_slot) = Arc::clone(&self.questions).try_acquire_owned() else {
            return DomainVerdict::Busy;
        };
        decider.decide(&name, deadline).await
    }

    /// Return true if the policy permits `domain`, a normalized name, with
    /// no question: observe mode, the allowlist, or a decision that the
    /// decider knows already.
    pub fn permits_now(&self, domain: &str) -> bool {
        if self.is_permitted(domain) {
            return true;
        }
        let (Some(decider), Ok(name)) = (&self.decider, domain.parse::<pent_profile::DomainName>())
        else {
            return false;
        };
        decider.known(&name) == Some(DomainVerdict::Allow)
    }

    /// Return true if a decider decides the domains off the allowlist. A
    /// refusal then comes from a rule, an answer, a deadline or a missing
    /// pentd, not from the allowlist alone.
    pub const fn has_decider(&self) -> bool {
        self.decider.is_some()
    }

    /// The policy of the proxy.
    pub const fn policy(&self) -> ProxyPolicy {
        self.policy
    }

    /// Check if the policy permits a domain. In observe mode, the policy
    /// permits each domain. In enforce mode, the domain must be on the
    /// allowlist.
    pub fn is_permitted(&self, domain: &str) -> bool {
        match self.policy {
            ProxyPolicy::Observe => true,
            ProxyPolicy::Enforce => self.is_allowed(domain),
        }
    }

    /// Send a watch event, and count it if the receiver is closed.
    pub fn emit(&self, event: pent_profile::WatchEvent) {
        if let Some(tx) = &self.event_tx {
            if tx.send(event).is_err() {
                self.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Send a trace event, and count it if the receiver is closed.
    fn send_event(&self, event: TraceEvent) {
        if let Some(tx) = &self.violation_tx {
            if tx.send(event).is_err() {
                self.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Report a policy violation (denied access) if a trace channel is configured.
    pub fn report_violation(&self, message: String) {
        self.send_event(TraceEvent::Violation(message));
    }

    /// Report the refusal of a port on localhost that the profile does not
    /// open, if a trace channel is configured.
    pub fn report_localhost_closed(&self, message: String, port: u16) {
        self.send_event(TraceEvent::LocalhostClosed { message, port });
    }

    /// Report a granted-access event if a trace channel is configured.
    pub fn report_access(&self, message: String) {
        self.send_event(TraceEvent::Access(message));
    }

    /// The number of trace events and watch events that the proxy could not
    /// deliver, because the receiver of the channel was closed.
    pub fn dropped_trace_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Check if a domain is allowed by the filter.
    pub fn is_allowed(&self, domain: &str) -> bool {
        read_lock(&self.filter).is_allowed(domain)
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
        read_lock(&self.filter)
            .patterns()
            .iter()
            .map(std::string::ToString::to_string)
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test infrastructure: parse on known-good literals
mod tests {
    use super::*;

    /// A decider that knows nothing and never answers.
    #[derive(Debug)]
    struct NeverDecider;

    impl DomainDecider for NeverDecider {
        fn known(&self, name: &pent_profile::DomainName) -> Option<DomainVerdict> {
            (name.to_string() == "known.example").then_some(DomainVerdict::Deny)
        }

        fn decide<'a>(
            &'a self,
            _name: &'a pent_profile::DomainName,
            _deadline: std::time::Duration,
        ) -> DecisionFuture<'a> {
            Box::pin(std::future::pending())
        }
    }

    /// DNS and the proxy share one limit of questions that wait. An access
    /// above it is `Busy` at once; a known verdict and the allowlist need
    /// no slot.
    #[tokio::test]
    async fn the_questions_that_wait_have_one_shared_limit() {
        let state = Arc::new(
            SharedState::new(vec!["listed.example".to_string()])
                .with_decider(Some(Arc::new(NeverDecider)))
                .with_question_limit(1),
        );
        let waiting = {
            let state = Arc::clone(&state);
            tokio::spawn(async move { state.permits_connection("first.example").await })
        };
        let started = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while state.questions.available_permits() > 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(started.is_ok(), "the first access took no slot");
        let second = state
            .decide_domain("second.example", std::time::Duration::from_secs(60))
            .await;
        assert_eq!(second, DomainVerdict::Busy);
        assert!(!state.permits_connection("third.example").await);
        let known = state
            .decide_domain("known.example", std::time::Duration::from_secs(60))
            .await;
        assert_eq!(known, DomainVerdict::Deny);
        assert!(state.permits_connection("listed.example").await);
        waiting.abort();
        // The aborted access gives its slot back.
        let _ = waiting.await;
        assert_eq!(state.questions.available_permits(), 1);
    }

    #[test]
    fn a_server_needs_more_slots_than_the_questions() {
        let state = SharedState::new(Vec::new());
        assert_eq!(state.question_limit(), MAX_WAITING_QUESTIONS);
        assert!(state
            .check_question_limit("DNS queries", MAX_WAITING_QUESTIONS + 1)
            .is_ok());
        assert!(matches!(
            state.check_question_limit("DNS queries", MAX_WAITING_QUESTIONS),
            Err(crate::server::ConfigError::QuestionLimit { .. })
        ));
        let config = crate::dns::DnsServerConfig {
            max_concurrent_queries: MAX_WAITING_QUESTIONS,
            ..Default::default()
        };
        assert!(
            crate::dns::DnsServer::new(config, Arc::new(SharedState::new(Vec::new()))).is_err()
        );
        let config = crate::proxy::TcpProxyConfig {
            max_connections: MAX_WAITING_QUESTIONS,
            ..Default::default()
        };
        assert!(
            crate::proxy::TcpProxy::new(config, Arc::new(SharedState::new(Vec::new()))).is_err()
        );
    }

    // ========================================================================
    // ResolutionCache Tests
    // ========================================================================

    #[test]
    fn test_resolution_cache_new_is_empty() {
        let cache = ResolutionCache::new();
        assert!(cache.is_empty());
    }

    #[test]
    fn test_resolution_cache_insert_single() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let resolved = ResolvedAddress {
            domain: "example.com".to_string(),
            addresses: vec![ip],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        cache.insert(resolved);
        assert_eq!(cache.lookup(&ip), Some("example.com".to_string()));
    }

    #[test]
    fn test_resolution_cache_insert_multiple_ips_same_domain() {
        let cache = ResolutionCache::new();
        let ip1: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let ip2: std::net::IpAddr = "5.6.7.8".parse().unwrap();
        let resolved = ResolvedAddress {
            domain: "example.com".to_string(),
            addresses: vec![ip1, ip2],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        cache.insert(resolved);
        assert_eq!(cache.lookup(&ip1), Some("example.com".to_string()));
        assert_eq!(cache.lookup(&ip2), Some("example.com".to_string()));
    }

    #[test]
    fn test_resolution_cache_lookup_missing() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(cache.lookup(&ip), None);
    }

    #[test]
    fn test_resolution_cache_lookup_expired() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let resolved = ResolvedAddress {
            domain: "example.com".to_string(),
            addresses: vec![ip],
            expires_at: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(1))
                .expect("system monotonic clock predates program start"),
        };
        cache.insert(resolved);
        assert_eq!(cache.lookup(&ip), None);
    }

    #[test]
    fn test_resolution_cache_lookup_not_expired() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let resolved = ResolvedAddress {
            domain: "example.com".to_string(),
            addresses: vec![ip],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        cache.insert(resolved);
        assert_eq!(cache.lookup(&ip), Some("example.com".to_string()));
    }

    #[test]
    fn test_resolution_cache_overwrite_same_ip() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let resolved1 = ResolvedAddress {
            domain: "first.com".to_string(),
            addresses: vec![ip],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        cache.insert(resolved1);
        let resolved2 = ResolvedAddress {
            domain: "second.com".to_string(),
            addresses: vec![ip],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        cache.insert(resolved2);
        assert_eq!(cache.lookup(&ip), Some("second.com".to_string()));
    }

    #[test]
    fn test_resolution_cache_thread_safety() {
        use std::sync::Arc;
        use std::thread;

        let cache = Arc::new(ResolutionCache::new());
        let mut handles = vec![];

        for i in 0..10 {
            let cache = Arc::clone(&cache);
            handles.push(thread::spawn(move || {
                let ip: std::net::IpAddr = format!("1.2.3.{i}").parse().unwrap();
                let resolved = ResolvedAddress {
                    domain: format!("domain{i}.com"),
                    addresses: vec![ip],
                    expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
                };
                cache.insert(resolved);
                cache.lookup(&ip);
            }));
        }

        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(cache.len(), 10);
    }

    #[test]
    fn test_resolution_cache_ipv4_and_ipv6() {
        let cache = ResolutionCache::new();
        let ipv4: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let ipv6: std::net::IpAddr = "::1".parse().unwrap();
        let resolved = ResolvedAddress {
            domain: "example.com".to_string(),
            addresses: vec![ipv4, ipv6],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        cache.insert(resolved);
        assert_eq!(cache.lookup(&ipv4), Some("example.com".to_string()));
        assert_eq!(cache.lookup(&ipv6), Some("example.com".to_string()));
    }

    // ========================================================================
    // SharedState Tests
    // ========================================================================

    #[test]
    fn test_shared_state_new_with_empty_allowlist() {
        let state = SharedState::new(vec![]);
        assert!(!state.is_allowed("any.com"));
        assert!(state.cache.is_empty());
    }

    #[test]
    fn test_shared_state_new_with_domains() {
        let state = SharedState::new(vec!["example.com".to_string(), "*.github.com".to_string()]);
        assert!(state.is_allowed("example.com"));
        assert!(state.is_allowed("api.github.com"));
        assert!(!state.is_allowed("other.com"));
    }

    #[test]
    fn test_shared_state_filter_and_cache_connected() {
        let state = SharedState::new(vec!["example.com".to_string()]);
        assert!(state.is_allowed("example.com"));
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let resolved = ResolvedAddress {
            domain: "example.com".to_string(),
            addresses: vec![ip],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        state.cache.insert(resolved);
        assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
    }

    // ========================================================================
    // ProxyError Tests
    // ========================================================================

    #[test]
    fn test_proxy_error_display_bind() {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let err = ProxyError::Bind {
            addr,
            source: std::io::Error::new(std::io::ErrorKind::AddrInUse, "in use"),
        };
        assert!(err.to_string().contains("127.0.0.1:8080"));
    }

    #[test]
    fn test_proxy_error_display_domain_blocked() {
        let err = ProxyError::DomainBlocked {
            domain: "evil.com".to_string(),
        };
        assert!(err.to_string().contains("evil.com"));
    }

    #[test]
    fn test_proxy_error_display_dns_resolution() {
        let err = ProxyError::DnsResolution {
            domain: "test.com".to_string(),
            message: "NXDOMAIN".to_string(),
        };
        assert!(err.to_string().contains("test.com"));
        assert!(err.to_string().contains("NXDOMAIN"));
    }

    // ========================================================================
    // RwLock Poisoning Consistency Tests
    // ========================================================================

    /// This test verifies that `SharedState` handles `RwLock` poisoning consistently.
    /// Both `cache` and `filter` now use `unwrap_or_else(|e| e.into_inner())` to
    /// recover from poisoned locks, so operations continue to work even after
    /// a thread panics while holding a lock.
    #[test]
    fn test_shared_state_filter_handles_poisoning() {
        use std::sync::Arc;
        use std::thread;

        let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));

        // Poison the filter's RwLock by panicking while holding a write lock
        let state_clone = Arc::clone(&state);
        let handle = thread::spawn(move || {
            // Get write lock on filter and panic
            let _guard = state_clone.filter.write().unwrap();
            panic!("Intentionally poisoning the filter RwLock");
        });

        // Wait for the thread to panic (poisoning the lock)
        let _ = handle.join();

        // Now try to use the filter - should NOT panic because is_allowed uses
        // unwrap_or_else to recover from poisoned lock
        let result = state.is_allowed("example.com");

        // The filter should still work correctly
        assert!(
            result,
            "Filter should still allow example.com after poisoning"
        );

        // add_domain should also work
        state.add_domain("test.com".to_string()).unwrap();

        // allowlist should work too
        let patterns = state.allowlist();
        assert!(patterns.len() >= 2, "Should have at least 2 patterns");
    }

    /// Verify that cache handles poisoning gracefully (control test).
    #[test]
    fn test_resolution_cache_evicts_when_full() {
        // Create a cache that holds at most 2 entries
        let cache = ResolutionCache::new_with_max(2);

        let make_resolved = |suffix: u8, secs: u64| ResolvedAddress {
            domain: format!("d{suffix}.com"),
            addresses: vec![format!("1.2.3.{suffix}").parse().unwrap()],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(secs),
        };

        // Fill cache to capacity
        cache.insert(make_resolved(1, 300));
        cache.insert(make_resolved(2, 300));
        assert_eq!(cache.len(), 2);

        // Inserting a third should evict the oldest
        cache.insert(make_resolved(3, 300));
        assert_eq!(cache.len(), 2);
    }

    /// The cache is not empty after an insert.
    #[test]
    fn test_resolution_cache_is_not_empty_after_an_insert() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "1.2.3.4"
            .parse()
            .expect("the test builds a valid IPv4 address");
        cache.insert(ResolvedAddress {
            domain: "example.com".to_string(),
            addresses: vec![ip],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        });
        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 1);
    }

    /// `IpEntry::last_inserted` gives the time of the newest mapping, not
    /// the time of the first one. The eviction uses this time.
    #[test]
    fn test_ip_entry_last_inserted_is_the_newest_mapping() {
        let early = std::time::Instant::now();
        let late = early + std::time::Duration::from_secs(1);
        let expires = early + std::time::Duration::from_secs(300);
        let entry = IpEntry {
            domains: vec![
                DomainEntry {
                    domain: "a.example".to_string(),
                    expires_at: expires,
                    inserted_at: early,
                },
                DomainEntry {
                    domain: "b.example".to_string(),
                    expires_at: expires,
                    inserted_at: late,
                },
            ],
        };
        assert_eq!(entry.last_inserted(), Some(late));
        assert_eq!(IpEntry::default().last_inserted(), None);
    }

    /// An entry whose expiry is exactly the time of the check has expired:
    /// `insert` must drop it, and `lookup` and `lookup_all` must not
    /// report it.
    #[test]
    fn test_resolution_cache_drops_an_entry_that_expires_at_the_time_of_the_check() {
        let now = std::time::Instant::now();
        let ip: std::net::IpAddr = std::net::Ipv4Addr::new(10, 0, 0, 1).into();
        let cache = ResolutionCache::new();
        cache.insert_at(
            ResolvedAddress {
                domain: "a.example".to_string(),
                addresses: vec![ip],
                expires_at: now,
            },
            now,
        );
        assert!(
            cache.lookup_at(&ip, now).is_none(),
            "an entry that expires at the time of the check is not valid"
        );
        assert!(
            cache.lookup_all_at(&ip, now).is_empty(),
            "an entry that expires at the time of the check is not valid"
        );

        // One nanosecond earlier the same entry is still valid, so the
        // test proves the boundary and not that the cache is always empty.
        let before = now
            .checked_sub(std::time::Duration::from_nanos(1))
            .unwrap_or(now);
        let cache = ResolutionCache::new();
        cache.insert_at(
            ResolvedAddress {
                domain: "a.example".to_string(),
                addresses: vec![ip],
                expires_at: now,
            },
            before,
        );
        assert_eq!(
            cache.lookup_at(&ip, before).as_deref(),
            Some("a.example"),
            "an entry that expires later is valid"
        );
    }

    /// A full cache removes the address with the oldest insertion time. An
    /// address that the cache saw again keeps its place.
    #[test]
    fn test_resolution_cache_evicts_the_address_with_the_oldest_insertion() {
        const CAPACITY: u8 = 8;
        let cache = ResolutionCache::new_with_max(usize::from(CAPACITY));
        let ip = |n: u8| -> std::net::IpAddr {
            format!("10.0.0.{n}")
                .parse()
                .expect("the test builds a valid IPv4 address")
        };
        let insert = |n: u8| {
            cache.insert(ResolvedAddress {
                domain: format!("d{n}.example"),
                addresses: vec![ip(n)],
                expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
            });
        };
        for n in 0..CAPACITY {
            insert(n);
        }
        // Each address except the first one gets a new insertion time.
        for n in 1..CAPACITY {
            insert(n);
        }
        insert(100);

        assert_eq!(
            cache.lookup(&ip(0)),
            None,
            "the address with the oldest insertion time must go"
        );
        for n in 1..CAPACITY {
            assert_eq!(
                cache.lookup(&ip(n)),
                Some(format!("d{n}.example")),
                "the address that the cache saw again must stay"
            );
        }
        assert_eq!(cache.lookup(&ip(100)), Some("d100.example".to_string()));
        assert_eq!(cache.len(), usize::from(CAPACITY));
    }

    #[test]
    fn test_resolution_cache_evicts_expired_before_oldest() {
        // When inserting into a full cache, expired entries are evicted first,
        // even if they were inserted after other (still-valid) entries.
        let cache = ResolutionCache::new_with_max(2);

        // long_ttl is inserted first (oldest by insertion time)
        let long_ttl = ResolvedAddress {
            domain: "old.com".to_string(),
            addresses: vec!["1.2.3.1".parse().unwrap()],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(3600),
        };
        // short_ttl is inserted second but has a very short TTL
        let short_ttl = ResolvedAddress {
            domain: "short.com".to_string(),
            addresses: vec!["1.2.3.2".parse().unwrap()],
            expires_at: std::time::Instant::now() + std::time::Duration::from_millis(10),
        };
        cache.insert(long_ttl);
        cache.insert(short_ttl);
        assert_eq!(cache.len(), 2);

        // Wait for short_ttl to expire
        std::thread::sleep(std::time::Duration::from_millis(20));

        // Insert a new entry into the full cache.
        // The expired short_ttl entry should be evicted, not the older long_ttl.
        let new_entry = ResolvedAddress {
            domain: "new.com".to_string(),
            addresses: vec!["1.2.3.3".parse().unwrap()],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        };
        cache.insert(new_entry);
        assert_eq!(cache.len(), 2);

        // old.com (long_ttl, inserted first) should still be accessible
        let ip_old: std::net::IpAddr = "1.2.3.1".parse().unwrap();
        assert_eq!(cache.lookup(&ip_old), Some("old.com".to_string()));

        // short.com should be gone (it expired)
        let ip_short: std::net::IpAddr = "1.2.3.2".parse().unwrap();
        assert_eq!(cache.lookup(&ip_short), None);
    }

    #[test]
    fn test_resolution_cache_handles_poisoning() {
        use std::sync::Arc;
        use std::thread;

        let cache = Arc::new(ResolutionCache::new());

        // Poison the RwLock
        let cache_clone = Arc::clone(&cache);
        let handle = thread::spawn(move || {
            let _guard = cache_clone.entries.write().unwrap();
            panic!("Intentionally poisoning the cache RwLock");
        });

        // The thread panics on purpose to poison the lock; the error is expected.
        let _ = handle.join();

        // Cache should still work (won't panic) because it uses unwrap_or_else
        let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
        let result = cache.lookup(&ip); // Should NOT panic
        assert_eq!(result, None);

        // is_empty should also work
        let empty = cache.is_empty(); // Should NOT panic
        assert!(empty);
    }

    #[test]
    fn test_resolution_cache_keeps_all_domains_of_shared_ip() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "104.16.0.1".parse().unwrap();
        for domain in ["a.example", "b.example"] {
            cache.insert(ResolvedAddress {
                domain: domain.to_string(),
                addresses: vec![ip],
                expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
            });
        }
        let mut all = cache.lookup_all(&ip);
        all.sort();
        assert_eq!(all, vec!["a.example".to_string(), "b.example".to_string()]);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_resolution_cache_bounds_domains_per_ip() {
        let cache = ResolutionCache::new();
        let ip: std::net::IpAddr = "104.16.0.1".parse().unwrap();
        for i in 0..(MAX_DOMAINS_PER_IP + 10) {
            cache.insert(ResolvedAddress {
                domain: format!("d{i}.example"),
                addresses: vec![ip],
                expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
            });
        }
        assert_eq!(cache.lookup_all(&ip).len(), MAX_DOMAINS_PER_IP);
    }

    #[test]
    fn test_dropped_trace_events_are_counted() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let state = SharedState::with_violation_tx(vec![], Some(tx));
        state.report_access("first".to_string());
        assert_eq!(state.dropped_trace_events(), 0);
        drop(rx);
        state.report_violation("second".to_string());
        state.report_access("third".to_string());
        assert_eq!(state.dropped_trace_events(), 2);
    }

    #[test]
    fn test_add_domain_rejects_invalid_pattern() {
        let state = SharedState::new(vec![]);
        assert!(matches!(
            state.add_domain("b\u{fc}cher.example".to_string()),
            Err(ProxyError::InvalidDomain(DomainNameError::NonAscii(_)))
        ));
        assert!(state.allowlist().is_empty());
    }

    /// `SharedState::lookup_resolved_all` gives each domain that the DNS
    /// server resolved to an address.
    ///
    /// No code of pent calls this function now. It is part of the public
    /// API, so it keeps a test.
    #[test]
    fn test_shared_state_reports_each_domain_of_an_address() {
        let state = SharedState::new(vec!["a.example".to_string(), "b.example".to_string()]);
        let shared: std::net::IpAddr = "203.0.113.9"
            .parse()
            .expect("the test builds a valid IPv4 address");
        let other: std::net::IpAddr = "203.0.113.10"
            .parse()
            .expect("the test builds a valid IPv4 address");
        for domain in ["a.example", "b.example"] {
            state.insert_resolved(ResolvedAddress {
                domain: domain.to_string(),
                addresses: vec![shared],
                expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
            });
        }
        let mut found = state.lookup_resolved_all(&shared);
        found.sort();
        assert_eq!(
            found,
            vec!["a.example".to_string(), "b.example".to_string()]
        );
        assert!(state.lookup_resolved_all(&other).is_empty());
    }
}
