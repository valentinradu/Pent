
use super::*;

async fn udp_bind_or_skip(addr: &str) -> Option<tokio::net::UdpSocket> {
    match tokio::net::UdpSocket::bind(addr).await {
        Ok(socket) => Some(socket),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::test_support::skip("this machine cannot bind a UDP socket on the loopback");
            None
        }
        Err(err) => panic!("Failed to bind UDP socket for test: {err}"),
    }
}

// ========================================================================
// DnsServerConfig Tests
// ========================================================================

#[test]
fn test_dns_server_config_default() {
    let config = DnsServerConfig::default();
    // Port 0 lets the OS assign an available port
    assert_eq!(config.bind_addr.port(), 0);
    assert!(config.upstream.is_none()); // Uses system resolvers
}

#[test]
fn test_dns_server_config_get_upstream_from_system() {
    // Should read /etc/resolv.conf when upstream is None
    let config = DnsServerConfig::default();
    let upstream = config.get_upstream();
    // Should return at least one resolver (system or fallback)
    assert!(!upstream.is_empty());
    // All should use port 53
    for addr in &upstream {
        assert_eq!(addr.port(), 53);
    }
}

#[test]
fn test_dns_server_config_get_upstream_explicit() {
    // Should use explicit upstream when set
    let explicit: Vec<SocketAddr> = vec![
        "9.9.9.9:53".parse().unwrap(),
        "149.112.112.112:53".parse().unwrap(),
    ];
    let config = DnsServerConfig {
        upstream: Some(explicit.clone()),
        ..Default::default()
    };
    let upstream = config.get_upstream();
    assert_eq!(upstream, explicit);
}

#[test]
fn test_dns_server_config_get_upstream_fallback() {
    // When system config unavailable, should fall back to public DNS
    // We can't easily test this without mocking filesystem, but we can
    // verify the fallback values are valid public DNS servers
    let config = DnsServerConfig::default();
    let upstream = config.get_upstream();
    // Should have at least one resolver
    assert!(!upstream.is_empty());
}

#[test]
fn test_dns_server_config_default_ttl() {
    let config = DnsServerConfig::default();
    assert_eq!(config.ttl, std::time::Duration::from_secs(300));
}

#[test]
fn test_dns_server_config_default_binds_localhost() {
    let config = DnsServerConfig::default();
    assert!(config.bind_addr.ip().is_loopback());
}

// ========================================================================
// DnsServer Creation Tests
// ========================================================================

#[test]
fn test_dns_server_new_with_valid_config() {
    use crate::SharedState;
    let upstream: SocketAddr = "198.51.100.7:53".parse().unwrap();
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        ..Default::default()
    };
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let Ok(server) = DnsServer::new(config.clone(), state) else {
        panic!("DnsServer::new must accept a valid configuration");
    };
    // The server keeps the configuration, reads the upstream list one
    // time, and uses the allowlist of the shared state.
    assert_eq!(server.config.bind_addr, config.bind_addr);
    assert_eq!(server.upstreams.as_ref(), [upstream]);
    assert!(server.state.is_allowed("example.com"));
    assert!(!server.state.is_allowed("other.example"));
}

#[test]
fn test_dns_server_new_with_empty_upstream() {
    use crate::SharedState;
    let config = DnsServerConfig {
        upstream: Some(vec![]),
        ..Default::default()
    };
    let state = Arc::new(SharedState::new(vec![]));
    let Ok(server) = DnsServer::new(config, state) else {
        panic!("DnsServer::new must accept an empty upstream list");
    };
    // An explicit empty list stays empty: the server does not fall back
    // to the resolvers of the host.
    assert!(server.upstreams.is_empty());
}

#[test]
fn test_dns_server_new_with_custom_ttl() {
    use crate::SharedState;
    let config = DnsServerConfig {
        ttl: std::time::Duration::from_secs(600),
        ..Default::default()
    };
    let state = Arc::new(SharedState::new(vec![]));
    let server = DnsServer::new(config, state).unwrap();
    assert_eq!(server.config.ttl, std::time::Duration::from_secs(600));
}

// ========================================================================
// DNS Query Handling - Allowed Domains
// ========================================================================

#[tokio::test]
async fn test_dns_query_allowed_domain_exact_match() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    assert_eq!(first_answer(&response).0, rtype::A);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
}

#[tokio::test]
async fn test_dns_query_allowed_domain_wildcard_match() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["*.example.com"]);

    // The wildcard allows a subdomain, and the cache keeps the name of
    // the subdomain, not the name of the rule.
    let query = build_test_dns_query("api.example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(first_answer(&response).0, rtype::A);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("api.example.com".to_string()));

    // The wildcard does not allow the parent name itself.
    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
}

#[tokio::test]
async fn test_dns_query_returns_multiple_ips() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &[MULTI_NAME]);

    // The upstream answers this name with two A records. The server
    // keeps both, and the cache holds both addresses.
    let query = build_test_dns_query(MULTI_NAME, rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 2);
    for text in ["198.51.100.1", "198.51.100.2"] {
        let ip: IpAddr = text.parse().unwrap();
        assert_eq!(
            state.cache.lookup(&ip),
            Some(MULTI_NAME.to_string()),
            "{ip}"
        );
    }
}

#[tokio::test]
async fn test_dns_query_returns_ipv4_and_ipv6() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    // An A query gives an A record, and an AAAA query gives an AAAA
    // record. The cache holds the address of each one.
    let response = server
        .handle_query(&build_test_dns_query("example.com", rtype::A))
        .await
        .unwrap();
    assert_eq!(first_answer(&response).0, rtype::A);
    let response = server
        .handle_query(&build_test_dns_query("example.com", rtype::AAAA))
        .await
        .unwrap();
    assert_eq!(first_answer(&response).0, rtype::AAAA);
    for text in ["93.184.216.34", "2606:2800:220:1::1"] {
        let ip: IpAddr = text.parse().unwrap();
        assert_eq!(
            state.cache.lookup(&ip),
            Some("example.com".to_string()),
            "{ip}"
        );
    }
}

#[tokio::test]
async fn test_dns_query_case_insensitive() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    // The allowlist folds the case of the name of the query.
    let query = build_test_dns_query("ExAmPlE.COM", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(first_answer(&response).0, rtype::A);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
}

// ========================================================================
// DNS Query Handling - Blocked Domains
// ========================================================================

#[tokio::test]

async fn test_dns_query_blocked_domain_returns_refused() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["allowed.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("blocked.com", 1);
    let response = server.handle_query(&query).await.unwrap();

    // A refusal is REFUSED, never NXDOMAIN.
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

#[tokio::test]

async fn test_dns_query_blocked_domain_no_upstream_query() {
    use crate::SharedState;
    use std::time::Instant;

    let state = Arc::new(SharedState::new(vec!["allowed.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("blocked.com", 1);
    let start = Instant::now();
    let _response = server.handle_query(&query).await.unwrap();
    let elapsed = start.elapsed();

    // Should be fast (no upstream query) - less than 10ms
    assert!(elapsed.as_millis() < 10);
}

#[tokio::test]

async fn test_dns_query_empty_allowlist_blocks_all() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec![]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("any-domain.com", 1);
    let response = server.handle_query(&query).await.unwrap();

    // A refusal is REFUSED, never NXDOMAIN.
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

// ========================================================================
// DNS Response Building
// ========================================================================

#[test]

fn test_build_refused_response_preserves_query_id() {
    // Query with ID 0x1234
    let mut query = build_test_dns_query("test.com", 1);
    query[0] = 0x12;
    query[1] = 0x34;

    let response = DnsServer::build_refused_response(&query);

    // Response ID should match query ID
    assert_eq!(response[0], 0x12);
    assert_eq!(response[1], 0x34);
}

#[test]

fn test_build_refused_response_has_correct_rcode() {
    let query = build_test_dns_query("test.com", 1);
    let response = DnsServer::build_refused_response(&query);

    // RCODE is in the lower 4 bits of byte 3
    let rcode = response[3] & 0x0F;
    assert_eq!(rcode, rcode::REFUSED);
}

// ========================================================================
// Caching Behavior
// ========================================================================

#[tokio::test]
async fn test_dns_resolution_cached_on_success() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    // A blocked name reaches no upstream, so it leaves the cache empty.
    server
        .handle_query(&build_test_dns_query("other.example", rtype::A))
        .await
        .unwrap();
    assert!(state.cache.is_empty());

    // An allowed name puts its address in the cache.
    server
        .handle_query(&build_test_dns_query("example.com", rtype::A))
        .await
        .unwrap();
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
}

#[tokio::test]
async fn test_dns_cache_respects_ttl() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    // The entry lives as long as the TTL of the answer. The upstream
    // gives 5 s for an A record, and the server raises it to the floor
    // of 30 s, so the entry is still there after the query.
    let response = server
        .handle_query(&build_test_dns_query("example.com", rtype::A))
        .await
        .unwrap();
    assert_eq!(first_answer(&response), (rtype::A, 30));
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
    // The expiry itself is in test_resolution_cache_lookup_expired of
    // lib.rs, which moves the clock of the entry.
}

#[tokio::test]
async fn test_dns_cache_allows_tcp_proxy_lookup() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    let query = build_test_dns_query("example.com", rtype::A);
    server.handle_query(&query).await.unwrap();

    // The TCP proxy asks the cache for the domain of an address. This
    // is the only way it knows which name a connection belongs to.
    let resolved: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(
        state.cache.lookup(&resolved),
        Some("example.com".to_string())
    );
    let other: IpAddr = "203.0.113.9".parse().unwrap();
    assert_eq!(state.cache.lookup(&other), None);
}

// ========================================================================
// Upstream Resolution
// ========================================================================

#[tokio::test]
async fn test_resolve_upstream_success() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);

    let reply = server
        .query_upstream("example.com", rtype::A)
        .await
        .unwrap();
    let expected: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(reply.addresses, vec![expected]);
}

#[tokio::test]
async fn test_resolve_upstream_nonexistent_domain() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["*.example.com"]);

    // The upstream answers NXDOMAIN for this name. The server passes
    // the answer on and gives no address.
    let Ok(reply) = server.query_upstream("nx.example.com", rtype::A).await else {
        panic!("an NXDOMAIN answer is an answer, not an error");
    };
    assert!(reply.addresses.is_empty());
    assert_eq!(rcode_of(&reply.message), rcode::NXDOMAIN);
}

#[tokio::test]
async fn test_resolve_upstream_timeout() {
    use crate::SharedState;
    // Bind a local silent UDP server — accepts packets but never responds.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        upstream: Some(vec![silent_addr]),
        // Short timeout so the test completes quickly.
        resolve_timeout: std::time::Duration::from_millis(100),
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();

    let result = server.query_upstream("example.com", 1).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_resolve_upstream_fallback_to_secondary() {
    use crate::SharedState;

    // A local UDP socket that accepts a query and never answers. This
    // is the primary that does not work.
    let Some(silent) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let primary_addr = silent.local_addr().unwrap();
    let _silent_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            // Read and discard each query; never answer.
            let _ = silent.recv_from(&mut buf).await;
        }
    });

    // The fake upstream is the secondary, so the test needs no
    // internet and the answer is a known address.
    let Some((secondary, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        upstream: Some(vec![primary_addr, secondary]),
        resolve_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();

    // The primary runs into the timeout; the secondary answers.
    let reply = server
        .query_upstream("example.com", rtype::A)
        .await
        .unwrap();
    let expected: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(reply.addresses, vec![expected]);
}

// ========================================================================
// Protocol Edge Cases
// ========================================================================

#[tokio::test]

async fn test_dns_query_malformed_packet() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    // Malformed packet (too short)
    let malformed = vec![0u8; 5];
    let result = server.handle_query(&malformed).await;

    // Should handle gracefully (error or FORMERR response)
    assert!(result.is_err() || (result.as_ref().unwrap()[3] & 0x0F) == 1);
}

#[tokio::test]

async fn test_dns_query_truncated_packet() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    // Start of valid query but truncated
    let truncated = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01];
    let result = server.handle_query(&truncated).await;

    // Should not panic, may return error or FORMERR
    assert!(result.is_err() || !result.unwrap().is_empty());
}

#[tokio::test]
async fn test_dns_query_unsupported_record_type() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    // An MX query (type 15) for an allowed name goes upstream like any
    // other type. The fake upstream has no MX record, so the answer is
    // NOERROR with no record, and nothing reaches the address cache.
    let query = build_test_dns_query("example.com", 15);
    let Ok(response) = server.handle_query(&query).await else {
        panic!("the server must answer an MX query, not fail");
    };
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert!(state.cache.is_empty());

    // The same type for a name that the allowlist does not have gets
    // REFUSED, like every other type.
    let query = build_test_dns_query("other.example", 15);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
}

#[tokio::test]
async fn test_dns_query_very_long_domain() {
    use crate::SharedState;
    // Max label is 63 chars, max domain is 253 chars
    // This tests long domain parsing, not resolution
    let long_label = "a".repeat(63);
    let domain = format!("{long_label}.example.com");
    let state = Arc::new(SharedState::new(vec![])); // Empty allowlist - test parsing only
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query(&domain, 1);
    let result = server.handle_query(&query).await;

    // Should parse long domain and return REFUSED (blocked)
    assert!(result.is_ok());
    let response = result.unwrap();
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

#[tokio::test]
async fn test_dns_query_punycode_domain() {
    use crate::SharedState;
    // xn--nxasmq5b is punycode for a Greek word
    // This tests punycode domain parsing, not resolution
    // We use a blocked domain to verify parsing works without needing external DNS
    let state = Arc::new(SharedState::new(vec![])); // Empty allowlist
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("xn--nxasmq5b.example.com", 1);
    let result = server.handle_query(&query).await;

    // Should parse punycode and return REFUSED (blocked)
    assert!(result.is_ok());
    let response = result.unwrap();
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

// ========================================================================
// Server Lifecycle
// ========================================================================

#[tokio::test]
async fn test_dns_server_binds_to_port() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(), // OS assigns port
        ..Default::default()
    };

    // Pre-bind to get the actual port
    let Some(socket) = udp_bind_or_skip(&config.bind_addr.to_string()).await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    drop(socket);

    let config = DnsServerConfig {
        bind_addr: bound_addr,
        ..Default::default()
    };
    let server = DnsServer::new(config.clone(), state).unwrap();

    // Start server in background
    let handle = tokio::spawn(async move { server.run().await });

    // Give server time to start
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // The proof is an answer, not a connect: a UDP connect to a port
    // that nothing serves also succeeds.
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        handle.abort();
        return;
    };
    let query = build_test_dns_query("blocked.example", 1);
    socket.send_to(&query, config.bind_addr).await.unwrap();
    let mut buf = [0u8; 512];
    let answer =
        tokio::time::timeout(std::time::Duration::from_secs(2), socket.recv(&mut buf)).await;
    handle.abort();
    let Ok(Ok(len)) = answer else {
        panic!("the DNS server did not answer the query");
    };
    assert!(len >= 12, "the answer is shorter than a DNS header");
    assert_eq!(&buf[0..2], &query[0..2], "the answer has the query id");
    assert_eq!(buf[2] & 0x80, 0x80, "the answer has the response bit");
}

#[tokio::test]
async fn test_dns_server_handles_concurrent_queries() {
    use crate::SharedState;
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let state = Arc::new(SharedState::new(vec!["*.example.com".to_string()]));

    // Pre-bind to get a free port.
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    drop(socket);

    let config = DnsServerConfig {
        bind_addr: bound_addr,
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let server = DnsServer::new(config.clone(), state).unwrap();

    let handle = tokio::spawn(async move { server.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    /// Send one query and wait for the answer. Returns the answer.
    async fn ask(addr: SocketAddr, name: &str) -> Option<Vec<u8>> {
        let socket = udp_bind_or_skip("127.0.0.1:0").await?;
        let query = build_test_dns_query(name, rtype::A);
        socket.send_to(&query, addr).await.ok()?;
        let mut buf = [0u8; 512];
        let got = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf)).await;
        match got {
            Ok(Ok(len)) => buf.get(..len).map(<[u8]>::to_vec),
            _ => None,
        }
    }

    // One query for which the upstream waits one second, and nine
    // queries that the upstream answers at once.
    let addr = config.bind_addr;
    let slow = tokio::spawn(async move { ask(addr, SLOW_NAME).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let fast: Vec<_> = (0..9)
        .map(|_| tokio::spawn(async move { ask(addr, "fast.example.com").await }))
        .collect();

    let start = std::time::Instant::now();
    let mut answered = 0;
    for task in fast {
        if matches!(task.await, Ok(Some(ref answer)) if rcode_of(answer) == rcode::NOERROR) {
            answered += 1;
        }
    }
    let fast_time = start.elapsed();

    // The nine fast answers come back while the slow one still waits.
    // A server that handles one query at a time needs more than the
    // second of the slow query.
    assert_eq!(answered, 9, "the server answered {answered} of 9 queries");
    assert!(
        fast_time < Duration::from_millis(800),
        "a slow query blocked the others: the fast answers took {fast_time:?}"
    );

    // The slow query gets its answer too.
    let slow = slow.await;
    handle.abort();
    let Ok(Some(answer)) = slow else {
        panic!("the server lost the slow query");
    };
    assert_eq!(rcode_of(&answer), rcode::NOERROR);
}

#[tokio::test]
async fn test_dns_server_graceful_shutdown() {
    use crate::SharedState;
    // Pre-bind to get port
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    drop(socket);

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        bind_addr: bound_addr,
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();

    let handle = tokio::spawn(async move { server.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Abort the server (simulating shutdown)
    handle.abort();
    let result = handle.await;

    // Should have been cancelled
    assert!(result.is_err());
}

#[tokio::test]
async fn test_dns_server_bind_address_in_use() {
    use crate::SharedState;
    // Pre-bind to get a specific port
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    // Keep socket bound to cause conflict

    let state = Arc::new(SharedState::new(vec![]));
    let config = DnsServerConfig {
        bind_addr: bound_addr, // Same port
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();

    let result = server.run().await;
    assert!(result.is_err());

    drop(socket);
}

// ========================================================================
// Test Helper Functions
// ========================================================================

/// Build a test DNS query packet for a domain.
fn build_test_dns_query(domain: &str, record_type: u16) -> Vec<u8> {
    let mut query = Vec::new();

    // Header (12 bytes)
    query.extend_from_slice(&[0xAB, 0xCD]); // ID
    query.extend_from_slice(&[0x01, 0x00]); // Flags: standard query
    query.extend_from_slice(&[0x00, 0x01]); // QDCOUNT: 1 question
    query.extend_from_slice(&[0x00, 0x00]); // ANCOUNT: 0
    query.extend_from_slice(&[0x00, 0x00]); // NSCOUNT: 0
    query.extend_from_slice(&[0x00, 0x00]); // ARCOUNT: 0

    // Question section
    for label in domain.split('.') {
        #[allow(clippy::cast_possible_truncation)]
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0); // Root label

    // QTYPE
    query.extend_from_slice(&record_type.to_be_bytes());
    // QCLASS: IN (1)
    query.extend_from_slice(&[0x00, 0x01]);

    query
}

// ========================================================================
// Local Fake Upstream Tests (no network access)
// ========================================================================

/// The name for which the fake upstream waits before it answers.
const SLOW_NAME: &str = "slow.example.com";

/// The name for which the fake upstream gives two A records.
const MULTI_NAME: &str = "multi.example.com";

/// Build the answer of the fake upstream for one query.
fn fake_answer(query: &[u8]) -> Option<Vec<u8>> {
    let question = read_question(query, Pointers::Forbidden).ok()?;
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut code = rcode::NOERROR;
    let record = |rr_type: u16, ttl: u32, rdata: &[u8]| {
        let mut r = vec![0xC0, 0x0C];
        r.extend_from_slice(&rr_type.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        r.extend_from_slice(rdata);
        r
    };
    if question.name.eq_ignore_ascii_case("nx.example.com") {
        code = rcode::NXDOMAIN;
    } else if question.name.eq_ignore_ascii_case(MULTI_NAME) {
        if question.qtype == rtype::A {
            records.push(record(rtype::A, 60, &[198, 51, 100, 1]));
            records.push(record(rtype::A, 60, &[198, 51, 100, 2]));
        }
    } else {
        match question.qtype {
            rtype::A => records.push(record(rtype::A, 5, &[93, 184, 216, 34])),
            rtype::AAAA => {
                let ip: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
                records.push(record(rtype::AAAA, 100_000, &ip.octets()));
            }
            16 => records.push(record(16, 60, b"\x05hello")),
            _ => {}
        }
    }
    let mut response = query.get(..2)?.to_vec();
    response.extend_from_slice(&[0x81, 0x80 | code]);
    response.extend_from_slice(&[0, 1]);
    response.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&[0, 0, 0, 0]);
    response.extend_from_slice(query.get(HEADER_LEN..question.end)?);
    for r in records {
        response.extend_from_slice(&r);
    }
    Some(response)
}

/// Start a fake upstream DNS server on `bind`. Returns `None` if the
/// test cannot bind the address.
async fn fake_upstream(bind: &str) -> Option<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = Arc::new(tokio::net::UdpSocket::bind(bind).await.ok()?);
    let addr = socket.local_addr().ok()?;
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, src)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let query = buf[..len].to_vec();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                let slow =
                    read_question(&query, Pointers::Forbidden).is_ok_and(|q| q.name == SLOW_NAME);
                if slow {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                if let Some(answer) = fake_answer(&query) {
                    // A fake peer: the other side can be gone, and the test checks
                    // what arrives, not this result.
                    let _ = socket.send_to(&answer, src).await;
                }
            });
        }
    });
    Some((addr, handle))
}

/// A server with the upstream `upstream`, and the channel of its watch
/// events.
fn server_with_upstream(
    upstream: SocketAddr,
    allowlist: &[&str],
) -> (
    DnsServer,
    Arc<SharedState>,
    tokio::sync::mpsc::UnboundedReceiver<WatchEvent>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let state = Arc::new(
        SharedState::new(allowlist.iter().map(|s| (*s).to_string()).collect())
            .with_event_tx(Some(tx)),
    );
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let server = DnsServer::new(config, Arc::clone(&state)).unwrap();
    (server, state, rx)
}

/// A decider that gives one verdict and counts its calls.
#[derive(Debug)]
struct CountingDecider {
    verdict: crate::DomainVerdict,
    calls: std::sync::Mutex<Vec<(String, Duration)>>,
}

impl crate::DomainDecider for CountingDecider {
    fn known(&self, _name: &pent_rules::DomainName) -> Option<crate::DomainVerdict> {
        None
    }

    fn decide<'a>(
        &'a self,
        name: &'a pent_rules::DomainName,
        deadline: Duration,
    ) -> crate::DecisionFuture<'a> {
        self.calls
            .lock()
            .unwrap()
            .push((name.to_string(), deadline));
        Box::pin(std::future::ready(self.verdict))
    }
}

/// A decider that knows nothing and holds each question until its
/// deadline, as a human who does not answer.
#[derive(Debug)]
struct SilentDecider {
    calls: std::sync::atomic::AtomicUsize,
}

impl crate::DomainDecider for SilentDecider {
    fn known(&self, _name: &pent_rules::DomainName) -> Option<crate::DomainVerdict> {
        None
    }

    fn decide<'a>(
        &'a self,
        _name: &'a pent_rules::DomainName,
        deadline: Duration,
    ) -> crate::DecisionFuture<'a> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(deadline).await;
            crate::DomainVerdict::Deadline
        })
    }
}

/// The queries that wait for a question have their own limit: a query
/// above it gets SERVFAIL at once and asks nothing. A name of the
/// allowlist needs no slot.
#[tokio::test]
async fn the_waiting_questions_have_their_own_limit() {
    use std::sync::atomic::Ordering;
    let (upstream, _count) = counting_upstream().await;
    let decider = Arc::new(SilentDecider {
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let shared: Arc<dyn crate::DomainDecider> = Arc::clone(&decider) as _;
    let state = Arc::new(
        SharedState::new(vec!["example.com".to_string()])
            .with_decider(Some(shared))
            .with_question_limit(1),
    );
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let server = Arc::new(DnsServer::new(config, state).unwrap());
    let first = {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let query = build_test_dns_query("first.example", rtype::A);
            server.handle_query(&query).await
        })
    };
    while decider.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let begin = std::time::Instant::now();
    let second = build_test_dns_query("second.example", rtype::A);
    let response = server.handle_query(&second).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::SERVFAIL);
    assert!(begin.elapsed() < Duration::from_secs(1), "the query waited");
    assert_eq!(decider.calls.load(Ordering::SeqCst), 1, "the query asked");
    let allowed = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&allowed).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    first.abort();
}

/// A fake upstream that answers each query and counts them.
async fn counting_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, src)) = socket.recv_from(&mut buf).await {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(answer) = fake_answer(&buf[..len]) {
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = socket.send_to(&answer, src).await;
            }
        }
    });
    (addr, count)
}

/// A server with the upstream `upstream`, no allowlist, and a decider
/// that gives `verdict`.
fn decided_server(
    upstream: SocketAddr,
    verdict: crate::DomainVerdict,
) -> (DnsServer, Arc<CountingDecider>) {
    let decider = Arc::new(CountingDecider {
        verdict,
        calls: std::sync::Mutex::new(Vec::new()),
    });
    let shared: Arc<dyn crate::DomainDecider> = Arc::clone(&decider) as _;
    let state = Arc::new(SharedState::new(Vec::new()).with_decider(Some(shared)));
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    (DnsServer::new(config, state).unwrap(), decider)
}

/// Nothing goes upstream before an "allow": a "deny" gets REFUSED, the
/// deadline gets SERVFAIL, and the upstream sees no query in both
/// cases. The decider gets the DNS deadline.
#[tokio::test]
async fn a_name_off_the_allowlist_goes_upstream_only_after_an_allow() {
    use crate::DomainVerdict;
    use std::sync::atomic::Ordering;
    let (upstream, count) = counting_upstream().await;
    let query = build_test_dns_query("asked.example", rtype::A);
    for (verdict, code) in [
        (DomainVerdict::Deny, rcode::REFUSED),
        (DomainVerdict::Deadline, rcode::SERVFAIL),
    ] {
        let (server, decider) = decided_server(upstream, verdict);
        let response = server.handle_query(&query).await.unwrap();
        assert_eq!(rcode_of(&response), code, "{verdict:?}");
        assert_eq!(
            decider.calls.lock().unwrap().clone(),
            vec![("asked.example".to_string(), pent_rules::DNS_DEADLINE)]
        );
    }
    assert_eq!(count.load(Ordering::SeqCst), 0, "a query went upstream");

    let (server, _decider) = decided_server(upstream, DomainVerdict::Allow);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(first_answer(&response).0, rtype::A);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// Return `(type, ttl)` of the first answer record of a response.
fn first_answer(response: &[u8]) -> (u16, u32) {
    let question = read_question(response, Pointers::Allowed).unwrap();
    let (_, pos) = read_name(response, question.end, Pointers::Allowed, LabelBytes::Any).unwrap();
    (
        read_u16(response, pos).unwrap(),
        read_u32(response, pos + 4).unwrap(),
    )
}

fn rcode_of(response: &[u8]) -> u8 {
    response[3] & 0x0F
}

#[tokio::test]
async fn test_a_query_forwards_a_and_clamps_ttl_floor() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();

    assert_eq!(&response[..2], &[0xAB, 0xCD], "client ID kept");
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    // Upstream TTL 5 is raised to the 30 s floor.
    assert_eq!(first_answer(&response), (rtype::A, 30));
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
}

#[tokio::test]
async fn test_aaaa_query_gets_aaaa_and_ttl_max() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, mut rx) = server_with_upstream(upstream, &["example.com"]);
    let query = build_test_dns_query("example.com", rtype::AAAA);
    let response = server.handle_query(&query).await.unwrap();

    // Never an A record for an AAAA query; upstream TTL 100000 is
    // reduced to the 300 s maximum.
    assert_eq!(first_answer(&response), (rtype::AAAA, 300));
    let ip: IpAddr = "2606:2800:220:1::1".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
    let v4: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&v4), None);

    assert_eq!(
        rx.try_recv().ok(),
        Some(dns_event("example.com", "AAAA", Outcome::Allowed))
    );
}

#[tokio::test]
async fn test_txt_query_passes_through() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let query = build_test_dns_query("example.com", 16);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(first_answer(&response), (16, 60));
    assert!(state.cache.is_empty());
}

#[tokio::test]
async fn test_upstream_nxdomain_passes_through() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["*.example.com"]);
    let query = build_test_dns_query("nx.example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NXDOMAIN);
}

#[tokio::test]
async fn test_response_keeps_client_case() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let query = build_test_dns_query("ExAmPlE.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    let question_end = read_question(&query, Pointers::Forbidden).unwrap().end;
    assert_eq!(&response[12..question_end], &query[12..question_end]);
}

#[tokio::test]
async fn test_ipv6_upstream_uses_ipv6_socket() {
    let Some((upstream, _task)) = fake_upstream("[::1]:0").await else {
        return; // No IPv6 loopback in this environment.
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let reply = server
        .query_upstream("example.com", rtype::A)
        .await
        .unwrap();
    assert_eq!(
        reply.addresses,
        vec!["93.184.216.34".parse::<IpAddr>().unwrap()]
    );
}

#[tokio::test]
async fn test_qdcount_not_one_gets_formerr() {
    let (server, _state, _rx) = server_with_upstream("127.0.0.1:9".parse().unwrap(), &[]);
    let mut two = build_test_dns_query("example.com", rtype::A);
    two[5] = 2;
    let response = server.handle_query(&two).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::FORMERR);
    assert_eq!(&response[4..6], &[0, 0]);

    let mut zero = build_test_dns_query("example.com", rtype::A);
    zero[5] = 0;
    let response = server.handle_query(&zero).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::FORMERR);
}

#[tokio::test]
async fn test_bad_labels_get_formerr() {
    let (server, _state, _rx) =
        server_with_upstream("127.0.0.1:9".parse().unwrap(), &["*.example.com"]);
    let header = [0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let tail = [0, 0, 1, 0, 1]; // root, QTYPE A, QCLASS IN
    let cases: [&[u8]; 5] = [
        &[0x41, b'a'],                    // length byte with 0x40 set
        &[0x81, b'a'],                    // length byte with 0x80 set
        &[3, b'a', b'.', b'b'],           // '.' inside a label
        &[3, b'a', 0x01, b'b'],           // byte that is not printable
        &[3, b'w', b'w', b'w', 0xC0, 12], // pointer in the question
    ];
    for case in cases {
        let mut query = header.to_vec();
        query.extend_from_slice(case);
        query.extend_from_slice(&tail);
        let response = server.handle_query(&query).await.unwrap();
        assert_eq!(rcode_of(&response), rcode::FORMERR, "case {case:?}");
    }
}

#[test]
fn test_read_name_rejects_forward_pointer_loop() {
    // A pointer to itself.
    let msg = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 12];
    assert_eq!(
        read_name(&msg, 12, Pointers::Allowed, LabelBytes::Any),
        Err(WireError::BadPointer)
    );
}

/// A compression pointer must point backwards. A pointer that points
/// forward lets a message send the parser ahead in the message.
#[test]
fn read_name_rejects_a_pointer_that_points_forward() {
    let mut msg = vec![0x01, b'a', 0x00]; // offset 0: the name "a"
    msg.extend_from_slice(&[0xC0, 0x08]); // offset 3: a pointer to 8
    msg.extend_from_slice(&[0x00, 0x00, 0x00]); // offsets 5, 6, 7
    msg.extend_from_slice(&[0x01, b'b', 0x00]); // offset 8: the name "b"
    assert_eq!(
        read_name(&msg, 3, Pointers::Allowed, LabelBytes::Any),
        Err(WireError::BadPointer)
    );
    // The same name, read without the pointer, is valid. Thus the
    // rejection comes from the direction of the pointer.
    assert_eq!(
        read_name(&msg, 8, Pointers::Allowed, LabelBytes::Any),
        Ok(("b".to_string(), 11))
    );
}

/// The parser follows at most `MAX_POINTER_HOPS` pointers. The limit
/// stops a chain that is long but has no loop.
#[test]
fn read_name_follows_at_most_the_permitted_number_of_pointers() {
    // The name "a" at offset 0, then a chain of backward pointers: the
    // pointer at offset p points to p - 2, and the first one points to 0.
    let mut msg = vec![0x01, b'a', 0x00];
    for i in 0..=MAX_POINTER_HOPS {
        let target = if i == 0 { 0 } else { 1 + 2 * i };
        msg.push(0xC0);
        msg.push(u8::try_from(target).unwrap());
    }
    let last = 3 + 2 * MAX_POINTER_HOPS;
    // From the second-last pointer the chain has exactly
    // `MAX_POINTER_HOPS` pointers, which is permitted.
    assert_eq!(
        read_name(&msg, last - 2, Pointers::Allowed, LabelBytes::Any),
        Ok(("a".to_string(), last))
    );
    // One pointer more is not permitted.
    assert_eq!(
        read_name(&msg, last, Pointers::Allowed, LabelBytes::Any),
        Err(WireError::BadPointer)
    );
}

/// A pointer can name an offset above 255, so the parser must use the
/// low six bits of the first byte as the high bits of the offset.
#[test]
fn read_name_follows_a_pointer_above_offset_255() {
    let mut msg = vec![0u8; 300];
    msg.extend_from_slice(&[0x04, b'd', b'e', b'e', b'p', 0x00]); // offset 300
    msg.extend_from_slice(&[0xC1, 0x2C]); // offset 306: a pointer to 0x012C
    assert_eq!(
        read_name(&msg, 306, Pointers::Allowed, LabelBytes::Any),
        Ok(("deep".to_string(), 308))
    );
}

/// The resolvers of the host come from the `nameserver` lines of
/// `resolv.conf`. A wrong answer here sends each query of the sandbox
/// to the wrong server, or to no server.
#[test]
fn resolv_conf_gives_each_nameserver_on_port_53() {
    let text = "# a comment\n\
                    domain example.com\n\
                    search example.com lan\n\
                    nameserver 192.0.2.1\n\
                    nameserver 2001:db8::1\n\
                    nameserver fe80::1%eth0\n\
                    nameserver not-an-address\n\
                    nameserver\n\
                    options edns0\n";
    assert_eq!(
        parse_resolv_conf(text),
        Some(vec![
            "192.0.2.1:53".parse().unwrap(),
            "[2001:db8::1]:53".parse().unwrap(),
            "[fe80::1]:53".parse().unwrap(),
        ])
    );
    // A file with no usable address gives nothing, so the caller takes
    // the fallback resolvers.
    assert_eq!(parse_resolv_conf(""), None);
    assert_eq!(parse_resolv_conf("search example.com\n"), None);
    assert_eq!(parse_resolv_conf("nameserver not-an-address\n"), None);
    // A line that only starts with "nameserver" is not a nameserver
    // line.
    assert_eq!(parse_resolv_conf("nameservers 192.0.2.1\n"), None);
}

/// The read of the resolver file gives the resolvers of the file, and
/// `None` for each file that holds no usable address. The caller then
/// takes the fallback resolvers.
#[test]
fn the_resolver_file_gives_the_resolvers_or_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let read = |name: &str| DnsServerConfig::read_resolvers(&dir.path().join(name));

    // A file that is not there.
    assert_eq!(read("missing"), None);
    // A directory at the path: the read fails with another error.
    std::fs::create_dir(dir.path().join("a-directory")).unwrap();
    assert_eq!(read("a-directory"), None);
    // An empty file.
    std::fs::write(dir.path().join("empty"), "").unwrap();
    assert_eq!(read("empty"), None);
    // A file with no nameserver line.
    std::fs::write(dir.path().join("no-nameserver"), "search example.com\n").unwrap();
    assert_eq!(read("no-nameserver"), None);
    // A file with an address that the parser does not accept.
    std::fs::write(dir.path().join("bad-address"), "nameserver 300.1.2.3\n").unwrap();
    assert_eq!(read("bad-address"), None);
    // A file with one good address and one bad address.
    std::fs::write(
        dir.path().join("good"),
        "nameserver 300.1.2.3\nnameserver 192.0.2.1\n",
    )
    .unwrap();
    assert_eq!(read("good"), Some(vec!["192.0.2.1:53".parse().unwrap()]));
}

/// The resolvers of the system come from the file of the system. The
/// test reads the same file and compares, thus it does not depend on
/// the content. It ends when the machine has no usable file.
#[test]
fn the_system_resolvers_come_from_the_file_of_the_system() {
    let expected = std::fs::read_to_string(RESOLV_CONF)
        .ok()
        .and_then(|text| parse_resolv_conf(&text));
    let Some(expected) = expected else {
        crate::test_support::skip("this machine has no usable /etc/resolv.conf");
        return;
    };
    assert_eq!(DnsServerConfig::read_system_resolvers(), Some(expected));
}

/// The transaction ID of an upstream query must not be the same each
/// time. A fixed ID lets a remote host answer before the real server.
#[test]
fn the_upstream_transaction_id_changes() {
    let seen: std::collections::HashSet<u16> = (0..1000).map(|_| random_id()).collect();
    assert!(
        seen.len() > 1,
        "the transaction ID is always the same: {seen:?}"
    );
}

/// An error response is a server answer: it repeats the ID, it sets QR
/// and RA, it keeps the opcode and the RD bit of the query, and it
/// carries the response code.
#[test]
fn an_error_response_has_the_flags_of_a_server_answer() {
    let query = build_test_dns_query("example.com", rtype::A); // RD = 1
    let r = build_error_response(&query, None, rcode::NXDOMAIN);
    assert_eq!(&r[..2], &[0xAB, 0xCD], "the ID of the query");
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
    assert_eq!(r[2] & 0x78, 0x00, "the opcode stays 0");
    assert_eq!(r[2] & 0x01, 0x01, "RD comes from the query");
    assert_eq!(r[2] & 0x02, 0x00, "TC is not set");
    assert_eq!(r[3] & 0x80, 0x80, "RA is set");
    assert_eq!(rcode_of(&r), rcode::NXDOMAIN);

    let mut no_rd = query.clone();
    no_rd[2] = 0x00;
    let r = build_error_response(&no_rd, None, rcode::NXDOMAIN);
    assert_eq!(
        r[2] & 0x01,
        0x00,
        "a query without RD gives a response without RD"
    );
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
}

/// A SERVFAIL response is a real response: the ID of the query, the QR
/// bit, the code and the question.
#[test]
fn a_servfail_response_answers_the_query() {
    let query = build_test_dns_query("example.com", rtype::A);
    let r = DnsServer::build_servfail_response(&query);
    assert_eq!(&r[..2], &[0xAB, 0xCD], "the ID of the query");
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
    assert_eq!(rcode_of(&r), rcode::SERVFAIL);
    assert_eq!(
        u16::from_be_bytes([r[4], r[5]]),
        1,
        "the response repeats the question"
    );
}

/// A query with a header and no question is a malformed query, not an
/// internal error. A query shorter than the header is an error.
#[test]
fn a_header_without_a_question_gets_formerr() {
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (server, _state, _rx) = server_with_upstream(dead, &["example.com"]);
    let header_only = vec![0xAB, 0xCD, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = runtime
        .block_on(server.handle_query(&header_only))
        .expect("a malformed query gets a response");
    assert_eq!(rcode_of(&r), rcode::FORMERR);
    assert!(
        runtime
            .block_on(server.handle_query(&header_only[..11]))
            .is_err(),
        "a query shorter than the header is an error"
    );
}

/// A zone transfer, and a class other than IN, get NOTIMP. The proxy
/// does not forward them.
#[tokio::test]
async fn zone_transfers_and_other_classes_get_notimp() {
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (server, _state, _rx) = server_with_upstream(dead, &["example.com"]);
    for qtype in [rtype::AXFR, rtype::IXFR] {
        let query = build_test_dns_query("example.com", qtype);
        let r = server.handle_query(&query).await.unwrap();
        assert_eq!(rcode_of(&r), rcode::NOTIMP, "the query type {qtype}");
    }
    // The class CH (3) instead of IN.
    let mut query = build_test_dns_query("example.com", rtype::A);
    let last = query.len() - 1;
    query[last] = 0x03;
    let r = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&r), rcode::NOTIMP, "the class is not IN");
}

/// The response that the client gets is a server answer: QR and RA are
/// set, TC is not, the opcode stays 0, and RD comes from the query.
#[tokio::test]
async fn the_forwarded_response_has_the_flags_of_a_server_answer() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com", "two.example.com"]);
    let query = build_test_dns_query("example.com", rtype::A);
    let r = server.handle_query(&query).await.unwrap();
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
    assert_eq!(r[2] & 0x78, 0x00, "the opcode stays 0");
    assert_eq!(r[2] & 0x01, 0x01, "RD comes from the query");
    assert_eq!(r[2] & 0x02, 0x00, "TC is not set");
    assert_eq!(r[3] & 0x80, 0x80, "RA is set");
    assert_eq!(rcode_of(&r), rcode::NOERROR);

    let mut no_rd = build_test_dns_query("two.example.com", rtype::A);
    no_rd[2] = 0x00;
    let r = server.handle_query(&no_rd).await.unwrap();
    assert_eq!(
        r[2] & 0x01,
        0x00,
        "a query without RD gives a response without RD"
    );
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
}

/// An upstream server that answers SERVFAIL gives no answer: the
/// server asks the next upstream.
#[tokio::test]
async fn an_upstream_that_fails_is_not_the_answer() {
    let Some((bad, _t1)) = servfail_upstream().await else {
        return;
    };
    let Some((good, _t2)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        upstream: Some(vec![bad, good]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();
    let query = build_test_dns_query("example.com", rtype::A);
    let r = server.handle_query(&query).await.unwrap();
    assert_eq!(
        rcode_of(&r),
        rcode::NOERROR,
        "the server must ask the next upstream after SERVFAIL"
    );
    assert_eq!(
        u16::from_be_bytes([r[6], r[7]]),
        1,
        "the answer comes from the upstream that works"
    );
}

/// A fake upstream that answers SERVFAIL to each query.
async fn servfail_upstream() -> Option<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.ok()?);
    let addr = socket.local_addr().ok()?;
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, src)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let query = &buf[..len];
            let Ok(question) = read_question(query, Pointers::Forbidden) else {
                continue;
            };
            let mut reply = query[..2].to_vec();
            reply.extend_from_slice(&[0x81, 0x80 | rcode::SERVFAIL]);
            reply.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
            reply.extend_from_slice(&query[HEADER_LEN..question.end]);
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = socket.send_to(&reply, src).await;
        }
    });
    Some((addr, handle))
}

#[test]
fn test_clamp_ttl_bounds() {
    assert_eq!(clamp_ttl(5, (30, 300)), 30);
    assert_eq!(clamp_ttl(100, (30, 300)), 100);
    assert_eq!(clamp_ttl(100_000, (30, 300)), 300);
    // The maximum has priority if it is smaller than the minimum.
    assert_eq!(clamp_ttl(5, (30, 1)), 1);
}

/// The longest name in wire format is 255 bytes. The parser must
/// accept a name of exactly 255 bytes, and reject one byte more. A
/// wrong limit rejects a name that the allowlist permits.
#[test]
fn a_name_of_255_wire_bytes_is_accepted_and_256_is_not() {
    let wire_name = |lengths: &[usize]| -> Vec<u8> {
        let mut message = Vec::new();
        for &len in lengths {
            message.push(u8::try_from(len).unwrap());
            message.extend(std::iter::repeat_n(b'a', len));
        }
        message.push(0);
        message
    };

    // Each label takes its length byte too, and the name ends with
    // the byte of the root label. Three labels of 63 bytes and one
    // label of 61 bytes give 64 + 64 + 64 + 62 + 1 = 255.
    let longest = wire_name(&[63, 63, 63, 61]);
    let read = read_name(&longest, 0, Pointers::Forbidden, LabelBytes::Any);
    assert!(
        read.is_ok(),
        "a name of 255 bytes must be accepted: {read:?}"
    );

    let too_long = wire_name(&[63, 63, 63, 62]);
    assert_eq!(
        read_name(&too_long, 0, Pointers::Forbidden, LabelBytes::Any),
        Err(WireError::NameTooLong)
    );
}

/// The parser of an upstream reply takes the response code from the low
/// four bits of the second flag byte, and it takes the addresses from
/// the answer section only. A record of the authority section or of the
/// additional section must not reach the cache of the proxy.
#[test]
fn the_upstream_reply_gives_the_code_and_only_the_answer_addresses() {
    let query = build_dns_query(0x1234, "example.com", rtype::A);
    let question = read_question(&query, Pointers::Forbidden).unwrap();
    let record = |rr_type: u16, ttl: u32, rdata: &[u8]| {
        let mut r = vec![0xC0, 0x0C];
        r.extend_from_slice(&rr_type.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        r.extend_from_slice(rdata);
        r
    };

    let mut reply = query[..2].to_vec();
    reply.extend_from_slice(&[0x81, 0x80 | rcode::NOERROR]);
    reply.extend_from_slice(&[0, 1]); // one question
    reply.extend_from_slice(&[0, 1]); // one answer
    reply.extend_from_slice(&[0, 1]); // one record in the authority section
    reply.extend_from_slice(&[0, 0]); // no record in the additional section
    reply.extend_from_slice(&query[HEADER_LEN..question.end]);
    reply.extend_from_slice(&record(rtype::A, 60, &[93, 184, 216, 34]));
    reply.extend_from_slice(&record(rtype::A, 60, &[203, 0, 113, 9]));

    let result =
        process_upstream_response(reply.clone(), 0x1234, "example.com", rtype::A, (30, 300));
    let code = result.as_ref().ok().map(|reply| reply.rcode);
    assert_eq!(code, Some(rcode::NOERROR), "{result:?}");
    let addresses = result.as_ref().ok().map(|reply| reply.addresses.clone());
    assert_eq!(
        addresses,
        Some(vec!["93.184.216.34".parse::<IpAddr>().unwrap()]),
        "only the answer section gives addresses"
    );

    // A message with no QR bit is a query, not a response. The server
    // must not take it as an answer: an answer to a response can make
    // a loop, and a query of another host must not reach the cache.
    let mut not_a_response = reply;
    not_a_response[2] = 0x01;
    assert_eq!(
        process_upstream_response(not_a_response, 0x1234, "example.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );

    // A reply that holds only a header has no question. The length
    // guard accepts it, and the rule for one question rejects it.
    let header_only = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        process_upstream_response(header_only, 0x1234, "example.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );
    // A reply that is shorter than the header is truncated.
    assert_eq!(
        process_upstream_response(vec![0x12, 0x34], 0x1234, "example.com", rtype::A, (30, 300)),
        Err(WireError::Truncated)
    );
}

#[test]
fn test_upstream_response_with_wrong_id_rejected() {
    let query = build_dns_query(0x1234, "example.com", rtype::A);
    let answer = fake_answer(&query).unwrap();
    assert_eq!(
        process_upstream_response(answer.clone(), 0x4321, "example.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );
    assert_eq!(
        process_upstream_response(answer.clone(), 0x1234, "other.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );
    assert_eq!(
        process_upstream_response(answer, 0x1234, "example.com", rtype::AAAA, (30, 300)),
        Err(WireError::Mismatch)
    );
}

#[tokio::test]
async fn test_slow_upstream_does_not_block_other_queries() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let Some(server_socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let server_addr = server_socket.local_addr().unwrap();
    let (server, _state, _rx) = server_with_upstream(upstream, &["*.example.com"]);
    let run = tokio::spawn(async move { server.run_on(server_socket).await });

    let client = udp_bind_or_skip("127.0.0.1:0").await.unwrap();
    let mut slow = build_test_dns_query(SLOW_NAME, rtype::A);
    slow[0] = 0x01;
    let mut fast = build_test_dns_query("fast.example.com", rtype::A);
    fast[0] = 0x02;
    client.send_to(&slow, server_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    client.send_to(&fast, server_addr).await.unwrap();

    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(Duration::from_millis(700), client.recv_from(&mut buf))
        .await
        .expect("the fast query must not wait for the slow query")
        .unwrap();
    assert!(len > 12);
    assert_eq!(buf[0], 0x02, "the first answer is for the fast query");

    let (_, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[0], 0x01);
    run.abort();
}

// ========================================================================
// Watch Event Tests
// ========================================================================

fn dns_event(name: &str, qtype: &str, outcome: Outcome) -> WatchEvent {
    WatchEvent::Dns {
        name: name.to_string(),
        qtype: qtype.to_string(),
        outcome,
    }
}

/// A listed name gets the answer of the upstream and one event, with
/// the name in lowercase. The cache keeps the normalized name.
#[tokio::test]
async fn test_a_listed_name_gets_an_answer_and_one_event() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, mut rx) =
        server_with_upstream(upstream, &["allowed.example", "unlisted.example.com"]);
    let query = build_test_dns_query("Unlisted.Example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(
        state.cache.lookup(&ip),
        Some("unlisted.example.com".to_string())
    );
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("unlisted.example.com", "A", Outcome::Allowed)
    );
    assert!(rx.try_recv().is_err(), "exactly one event");

    let query = build_test_dns_query("unlisted.example.com", 65);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("unlisted.example.com", "HTTPS", Outcome::Allowed)
    );
}

#[tokio::test]
async fn test_enforce_emits_dns_events_with_outcome() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, mut rx) =
        server_with_upstream(upstream, &["example.com", "nx.example.com"]);

    let query = build_test_dns_query("blocked.test", rtype::AAAA);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("blocked.test", "AAAA", Outcome::Denied)
    );

    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("example.com", "A", Outcome::Allowed)
    );

    // An upstream NXDOMAIN does not change the policy outcome.
    let query = build_test_dns_query("nx.example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NXDOMAIN);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("nx.example.com", "A", Outcome::Allowed)
    );
}

// ========================================================================
// The decisions and the error paths that the coverage run found open.
// See docs/testing/fuzzing-and-coverage.md.
// ========================================================================

/// An upstream that answers with an error code is not an answer. The
/// server tries the next upstream. Without this rule one upstream that
/// answers REFUSED would block every name.
#[tokio::test]
async fn an_upstream_error_code_makes_the_server_try_the_next_one() {
    use crate::SharedState;
    // The first upstream answers REFUSED for every query.
    let Some(refusing) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let Ok(first) = refusing.local_addr() else {
        panic!("the socket of the test must have an address");
    };
    let refuse = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, src)) = refusing.recv_from(&mut buf).await else {
                return;
            };
            let query = &buf[..len];
            let Ok(question) = read_question(query, Pointers::Forbidden) else {
                continue;
            };
            let mut answer = query[..2].to_vec();
            answer.extend_from_slice(&[0x81, 0x80 | 5]); // REFUSED
            answer.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
            answer.extend_from_slice(&query[HEADER_LEN..question.end]);
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = refusing.send_to(&answer, src).await;
        }
    });
    let Some((second, _task)) = fake_upstream("127.0.0.1:0").await else {
        refuse.abort();
        return;
    };
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        upstream: Some(vec![first, second]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let Ok(server) = DnsServer::new(config, state) else {
        panic!("DnsServer::new must accept two upstream servers");
    };
    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    refuse.abort();
}

/// The TCP server closes a connection that sends nothing, and it
/// refuses a connection above the limit. Without the limit one client
/// could hold every connection slot.
#[tokio::test]
async fn the_tcp_server_closes_an_empty_connection_and_holds_its_limit() {
    use tokio::io::AsyncReadExt;
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
            return;
        }
        Err(err) => panic!("Failed to bind TCP listener for test: {err}"),
    };
    let Ok(bound) = listener.local_addr() else {
        panic!("the listener of the test must have an address");
    };
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]).with_question_limit(0));
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        // One connection at a time.
        max_concurrent_queries: 1,
        ..Default::default()
    };
    let Ok(server) = DnsServer::new(config, state) else {
        panic!("DnsServer::new must accept the configuration");
    };
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });

    // The first connection stays open and holds the only slot.
    let mut held = tokio::net::TcpStream::connect(bound).await.unwrap();
    // Wait until the server took the connection and the permit.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The second connection is above the limit: the server closes it.
    let mut extra = tokio::net::TcpStream::connect(bound).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "the server must close the connection above the limit: {read:?}"
    );

    // The first connection closes with no query, and the server frees
    // the slot, so a new connection gets served.
    drop(held);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let third = tokio::net::TcpStream::connect(bound).await;
    assert!(third.is_ok(), "the server must accept a new connection");
    held = third.unwrap();
    drop(held);
    run.abort();
}

/// Every query type has a text. The text goes into the watch event, so
/// a wrong or empty text makes the record of the run wrong.
#[test]
fn every_query_type_has_a_text() {
    let known = [
        (1u16, "A"),
        (2, "NS"),
        (5, "CNAME"),
        (6, "SOA"),
        (12, "PTR"),
        (15, "MX"),
        (16, "TXT"),
        (28, "AAAA"),
        (33, "SRV"),
        (64, "SVCB"),
        (65, "HTTPS"),
        (255, "ANY"),
    ];
    for (qtype, text) in known {
        assert_eq!(qtype_name(qtype), text, "the type {qtype} has another text");
    }
    // A type that the list does not hold keeps its number.
    assert_eq!(qtype_name(99), "TYPE99");
    assert_eq!(qtype_name(0), "TYPE0");
    assert_eq!(qtype_name(u16::MAX), "TYPE65535");
}

/// A query with an opcode that is not 0 gets NOTIMP, and the server
/// does not forward it. An UPDATE query (opcode 5) must never reach an
/// upstream server.
#[tokio::test]
async fn a_query_with_another_opcode_gets_notimp() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, mut rx) = server_with_upstream(upstream, &["example.com"]);
    let mut query = build_test_dns_query("example.com", rtype::A);
    // Opcode 5 (UPDATE) in the four bits above the recursion flag.
    query[2] = 0x28;
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOTIMP);
    // The response holds no question, so the client cannot read a name
    // that the server did not check.
    assert_eq!(u16::from_be_bytes([response[4], response[5]]), 0);
    assert!(response[2] & FLAG_QR != 0, "the answer has no QR bit");
    assert!(rx.try_recv().is_err(), "a NOTIMP query makes no event");
}

/// A zone transfer gets NOTIMP, also for a domain that the allowlist
/// holds. A zone transfer would give the program the whole zone.
#[tokio::test]
async fn a_zone_transfer_gets_notimp() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, mut rx) = server_with_upstream(upstream, &["example.com"]);
    for qtype in [rtype::AXFR, rtype::IXFR] {
        let query = build_test_dns_query("example.com", qtype);
        let response = server.handle_query(&query).await.unwrap();
        assert_eq!(
            rcode_of(&response),
            rcode::NOTIMP,
            "the query type {qtype} must get NOTIMP"
        );
        // The server repeats the question of the client.
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
        assert!(rx.try_recv().is_err(), "a zone transfer makes no event");
    }
}

/// A query in a class that is not IN gets NOTIMP. The allowlist has no
/// meaning in another class.
#[tokio::test]
async fn a_query_in_another_class_gets_notimp() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let mut query = build_test_dns_query("example.com", rtype::A);
    // The class CHAOS (3) in the last two bytes.
    let len = query.len();
    query[len - 2] = 0x00;
    query[len - 1] = 0x03;
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOTIMP);
}

/// A question whose name is not a valid host name gets REFUSED, and the
/// event holds the name in lowercase without the trailing dot, with the
/// outcome `Denied`.
#[tokio::test]
async fn a_name_that_is_not_a_host_name_is_blocked() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    // The allowlist holds "*", so only the shape of the name blocks it.
    let (server, _state, mut rx) = server_with_upstream(upstream, &["**"]);
    // A label with a character that a host name cannot hold.
    let query = build_test_dns_query("BAD$NAME.example", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
    assert_eq!(
        rx.try_recv().ok(),
        Some(dns_event("bad$name.example", "A", Outcome::Denied))
    );
}

/// The SERVFAIL answer of an internal error is a response, and it
/// repeats the question of the client.
#[test]
fn the_servfail_answer_repeats_the_question() {
    let query = build_test_dns_query("example.com", rtype::A);
    let response = DnsServer::build_servfail_response(&query);
    assert_eq!(rcode_of(&response), rcode::SERVFAIL);
    assert!(response[2] & FLAG_QR != 0, "the answer has no QR bit");
    assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
    assert_eq!(&response[HEADER_LEN..], &query[HEADER_LEN..]);
    // A query that holds no question gives a header with no question.
    let short = DnsServer::build_servfail_response(&query[..HEADER_LEN]);
    assert_eq!(u16::from_be_bytes([short[4], short[5]]), 0);
    assert_eq!(short.len(), HEADER_LEN);
}

/// With no upstream server the query fails with `DnsResolution`, and
/// the name of the domain is in the error.
#[tokio::test]
async fn a_server_without_an_upstream_cannot_resolve() {
    use crate::SharedState;
    let config = DnsServerConfig {
        upstream: Some(vec![]),
        ..Default::default()
    };
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let Ok(server) = DnsServer::new(config, state) else {
        panic!("DnsServer::new must accept an empty upstream list");
    };
    let query = build_test_dns_query("example.com", rtype::A);
    match server.handle_query(&query).await {
        Err(ProxyError::DnsResolution { domain, .. }) => {
            assert_eq!(domain, "example.com");
        }
        other => panic!("the server must report a resolution error: {other:?}"),
    }
}

/// The server ignores an upstream datagram that does not match the
/// query, and it takes the one that does. A remote host that guesses
/// the port must also guess the transaction ID and the question.
#[tokio::test]
async fn the_server_ignores_an_upstream_datagram_that_does_not_match() {
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let Ok(upstream) = socket.local_addr() else {
        panic!("the socket of the test must have an address");
    };
    // The fake upstream answers twice: first with a wrong transaction
    // ID, then with the right one.
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let Ok((len, src)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let query = buf[..len].to_vec();
        let mut spoof = query.clone();
        spoof[0] ^= 0xFF;
        spoof[2] = FLAG_QR;
        spoof[3] = 0;
        // A fake peer: the other side can be gone, and the test checks
        // what arrives, not this result.
        let _ = socket.send_to(&spoof, src).await;
        let Some(answer) = fake_answer(&query) else {
            return;
        };
        // A fake peer: the other side can be gone, and the test checks
        // what arrives, not this result.
        let _ = socket.send_to(&answer, src).await;
    });
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    task.abort();
}

/// The server never answers a message that already has the QR bit. An
/// answer to an answer makes a loop between two servers.
#[tokio::test]
async fn the_server_does_not_answer_a_response() {
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let Ok(bound) = socket.local_addr() else {
        panic!("the socket of the test must have an address");
    };
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_on(socket).await;
    });
    let Some(client) = udp_bind_or_skip("127.0.0.1:0").await else {
        run.abort();
        return;
    };
    // A message with the QR bit: the server must stay silent.
    let mut message = build_test_dns_query("example.com", rtype::A);
    message[2] = FLAG_QR;
    // A fake peer: the other side can be gone, and the test checks
    // what arrives, not this result.
    let _ = client.send_to(&message, bound).await;
    let mut buf = [0u8; 512];
    let answer = tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(answer.is_err(), "the server answered a response");
    // The same server still answers a real query, so the test proves
    // the rule and not a dead server.
    let query = build_test_dns_query("example.com", rtype::A);
    // A fake peer: the other side can be gone, and the test checks
    // what arrives, not this result.
    let _ = client.send_to(&query, bound).await;
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("the server must answer a query")
        .expect("the client must receive the answer");
    assert_eq!(rcode_of(&buf[..len]), rcode::NOERROR);
    run.abort();
}

/// The TCP server answers a query with the two-byte length prefix, and
/// it closes the connection when the client sends a response.
#[tokio::test]
async fn the_tcp_server_answers_and_closes_on_a_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
            return;
        }
        Err(err) => panic!("Failed to bind TCP listener for test: {err}"),
    };
    let Ok(bound) = listener.local_addr() else {
        panic!("the listener of the test must have an address");
    };
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });

    let query = build_test_dns_query("example.com", rtype::A);
    let mut stream = tokio::net::TcpStream::connect(bound).await.unwrap();
    let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    stream.write_all(&framed).await.unwrap();
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.unwrap();
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(rcode_of(&answer), rcode::NOERROR);

    // A message with the QR bit closes the connection.
    let mut response = build_test_dns_query("example.com", rtype::A);
    response[2] = FLAG_QR;
    let mut framed = u16::try_from(response.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(&response);
    stream.write_all(&framed).await.unwrap();
    let mut tail = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tail)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "the server must close the connection: {read:?}"
    );
    run.abort();
}
/// A client that closes the connection in the middle of the length
/// prefix must not stop the server, and it must not hold its place.
/// The next client gets its answer on a new connection.
///
/// The server of the test serves one connection at a time
/// (`max_concurrent_queries` is 1). Thus the test sees the end of the
/// broken connection: the next connection gets an answer only when the
/// server gave the place of the broken connection back.
#[tokio::test]
async fn a_broken_length_prefix_does_not_stop_the_tcp_server() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        crate::test_support::skip("this machine gives no address for a TCP listener");
        return;
    };
    let state = Arc::new(SharedState::new(vec!["allowed.com".to_string()]).with_question_limit(0));
    let config = DnsServerConfig {
        max_concurrent_queries: 1,
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();
    let task = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });

    // One byte of the two-byte length prefix, then the close.
    let mut broken = tokio::net::TcpStream::connect(addr).await.unwrap();
    broken.write_all(&[0x00]).await.unwrap();
    drop(broken);

    // A new connection with a complete query. The name is not on the
    // allowlist, thus the server answers REFUSED and asks no upstream.
    let query = build_test_dns_query("blocked.example", rtype::A);
    let mut request = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    request.extend_from_slice(&query);

    let mut answer = None;
    // The server ends the broken connection in its own task. The test
    // gives it up to two seconds for that.
    for _ in 0..20u32 {
        let Ok(mut client) = tokio::net::TcpStream::connect(addr).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if client.write_all(&request).await.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let mut len_buf = [0u8; 2];
        let read = client.read_exact(&mut len_buf);
        let complete = matches!(
            tokio::time::timeout(Duration::from_millis(100), read).await,
            Ok(Ok(_))
        );
        if !complete {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let mut response = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        let read = client.read_exact(&mut response);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), read)
                .await
                .is_ok(),
            "the answer is shorter than its length"
        );
        answer = Some(response);
        break;
    }

    let Some(response) = answer else {
        task.abort();
        panic!("the server gave no answer after the broken connection");
    };
    assert_eq!(rcode_of(&response), rcode::REFUSED);
    assert_eq!(response.get(..2), query.get(..2), "another transaction");

    task.abort();
}
