//! The cache that maps a resolved IP address back to its domains. The DNS
//! server fills it, and the TCP proxy reads it.

use crate::{read_lock, write_lock};

/// Resolved address with associated domain.
///
/// Tracks which domain a resolved IP belongs to,
/// allowing the TCP proxy to verify connections are to allowed destinations.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedAddress {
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
pub(crate) struct ResolutionCache {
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
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        read_lock(&self.entries).is_empty()
    }

    /// Returns the number of IP entries in the cache.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        read_lock(&self.entries).len()
    }
}

impl Default for ResolutionCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;
