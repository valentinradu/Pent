
use super::*;

/// A decider that knows nothing and never answers.
#[derive(Debug)]
struct NeverDecider;

impl DomainDecider for NeverDecider {
    fn known(&self, name: &pent_rules::DomainName) -> Option<DomainVerdict> {
        (name.to_string() == "known.example").then_some(DomainVerdict::Deny)
    }

    fn decide<'a>(
        &'a self,
        _name: &'a pent_rules::DomainName,
        _deadline: std::time::Duration,
    ) -> DecisionFuture<'a> {
        Box::pin(std::future::pending())
    }
}

/// DNS and the proxy share one limit of questions that wait. An access
/// above it is `Busy` at once; a known verdict and the allowlist need
/// no slot.
#[tokio::test]
async fn the_questions_that_wait_have_one_shared_limit() -> std::result::Result<(), DomainNameError>
{
    let name = |s: &str| s.parse::<DomainName>();
    let (first, second, third, known, listed) = (
        name("first.example")?,
        name("second.example")?,
        name("third.example")?,
        name("known.example")?,
        name("listed.example")?,
    );
    let state = Arc::new(
        SharedState::new(vec!["listed.example".to_string()])
            .with_decider(Some(Arc::new(NeverDecider)))
            .with_question_limit(1),
    );
    let waiting = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.permits_connection(&first).await })
    };
    let started = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while state.questions.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(started.is_ok(), "the first access took no slot");
    let second = state
        .decide_domain(&second, std::time::Duration::from_secs(60))
        .await;
    assert_eq!(second, DomainVerdict::Busy);
    assert!(!state.permits_connection(&third).await);
    let known = state
        .decide_domain(&known, std::time::Duration::from_secs(60))
        .await;
    assert_eq!(known, DomainVerdict::Deny);
    assert!(state.permits_connection(&listed).await);
    waiting.abort();
    // The aborted access gives its slot back.
    let _ = waiting.await;
    assert_eq!(state.questions.available_permits(), 1);
    Ok(())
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
    assert!(crate::dns::DnsServer::new(config, Arc::new(SharedState::new(Vec::new()))).is_err());
    let config = crate::proxy::TcpProxyConfig {
        max_connections: MAX_WAITING_QUESTIONS,
        ..Default::default()
    };
    assert!(crate::proxy::TcpProxy::new(config, Arc::new(SharedState::new(Vec::new()))).is_err());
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

/// A watch event for the tests of the counter of the dropped events.
pub(crate) fn dns_event(name: &str) -> pent_rules::WatchEvent {
    pent_rules::WatchEvent::Dns {
        name: name.to_string(),
        qtype: "A".to_string(),
        outcome: pent_rules::Outcome::Allowed,
    }
}

#[test]
fn test_dropped_events_are_counted() {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let state = SharedState::new(vec![]).with_event_tx(Some(tx));
    state.emit(dns_event("first.example"));
    assert_eq!(state.dropped_events(), 0);
    drop(rx);
    state.emit(dns_event("second.example"));
    state.emit(dns_event("third.example"));
    assert_eq!(state.dropped_events(), 2);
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
