//! The tests of the way to the upstream servers: the fallback when an
//! upstream fails or answers with an error, and a datagram that does not
//! match.

use super::*;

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
