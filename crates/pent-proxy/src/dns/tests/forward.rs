//! The tests of the answer that the server forwards: the records and the
//! flags of the upstream answer, the TTL bounds, and the cache of the
//! addresses.

use super::*;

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
