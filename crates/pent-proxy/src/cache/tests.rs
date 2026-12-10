//! The unit tests of the cache of resolved addresses.

use super::*;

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
