//! The tests of the HTTP `CONNECT` request and of the plain HTTP proxy
//! request.

use super::*;

#[tokio::test]
async fn test_http_connect_forwards_trailing_bytes() {
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 5];
        socket.read_exact(&mut buf).await.unwrap();
        buf
    });

    let (state, mut rx) = watched_state(&["localhost"]);
    let config = TcpProxyConfig {
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };

    let mut client = TcpStream::connect(proxy).await.unwrap();
    let request = format!(
        "CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\nHELLO",
        port = dest.port()
    );
    client.write_all(request.as_bytes()).await.unwrap();

    let mut response = vec![0u8; 39];
    client.read_exact(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");

    let received = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"HELLO");

    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "localhost",
            dest.port(),
            NetProtocol::HttpConnect,
            Outcome::Allowed
        )
    );
    handle.abort();
}

#[tokio::test]
async fn test_http_connect_blocked_domain_reports_port_and_protocol() {
    let (state, mut rx) = watched_state(&["allowed.com"]);
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(b"CONNECT evil.com:8443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403"));
    assert_eq!(
        next_event(&mut rx).await,
        connect_event("evil.com", 8443, NetProtocol::HttpConnect, Outcome::Denied)
    );
    handle.abort();
}

/// An HTTP CONNECT to a port that refuses the connection gets 502.
/// The client must see that the destination refused, not that the
/// policy blocked the name.
#[tokio::test]
async fn an_http_connect_to_a_closed_port_gets_502() {
    // A port that nothing listens on: bind it, read the number, close.
    let Some(closed) = get_free_port().await else {
        return;
    };
    let (state, mut rx) = watched_state(&["localhost"]);
    let config = TcpProxyConfig {
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let request = format!(
        "CONNECT localhost:{port} HTTP/1.1\r\n\r\n",
        port = closed.port()
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 502"),
        "the client must see 502: {}",
        String::from_utf8_lossy(&response)
    );
    // The policy allowed the name; only the destination refused.
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "localhost",
            closed.port(),
            NetProtocol::HttpConnect,
            Outcome::Allowed
        ),
        "the policy must allow the name"
    );
    handle.abort();
}

#[test]
fn test_parse_http_connect_target_ip_literal() {
    let target = parse_http_connect_target("CONNECT [2001:db8::1]:443 HTTP/1.1").unwrap();
    assert_eq!(target, Target::Ip("[2001:db8::1]:443".parse().unwrap()));
    let target = parse_http_connect_target("CONNECT 1.2.3.4:80 HTTP/1.1").unwrap();
    assert_eq!(target, Target::Ip("1.2.3.4:80".parse().unwrap()));
    let target = parse_http_connect_target("CONNECT Example.com:443 HTTP/1.1").unwrap();
    assert_eq!(
        target,
        Target::Domain {
            host: "Example.com".to_string(),
            port: 443
        }
    );
    // The rules of `pent_rules::parse_authority`: a port is
    // necessary, from 1 to 65535, and an IPv6 address is in brackets.
    for line in [
        "CONNECT example.com HTTP/1.1",
        "CONNECT example.com: HTTP/1.1",
        "CONNECT example.com:0 HTTP/1.1",
        "CONNECT example.com:+443 HTTP/1.1",
        "CONNECT ::1:443 HTTP/1.1",
        "CONNECT [1.2.3.4]:443 HTTP/1.1",
        "CONNECT [example.com]:443 HTTP/1.1",
        "CONNECT :443 HTTP/1.1",
    ] {
        assert!(
            parse_http_connect_target(line).is_err(),
            "the proxy must refuse {line:?}"
        );
    }
}

/// DIFF-8. A client with `HTTP_PROXY` sends an `http://` URL as a
/// plain proxy request. The proxy must read the destination from the
/// absolute form, so the destination reaches the checks and each
/// refusal becomes a recorded event.
#[test]
fn a_plain_http_request_names_the_destination() {
    let target = parse_http_forward_target("GET http://example.com/a?b HTTP/1.1").unwrap();
    assert_eq!(
        target,
        Target::Domain {
            host: "example.com".to_string(),
            port: 80
        }
    );
    let target = parse_http_forward_target("POST http://example.com:8080/ HTTP/1.1").unwrap();
    assert_eq!(
        target,
        Target::Domain {
            host: "example.com".to_string(),
            port: 8080
        }
    );
    // No path at all, and the scheme in capitals.
    let target = parse_http_forward_target("HEAD HTTP://example.com HTTP/1.1").unwrap();
    assert_eq!(
        target,
        Target::Domain {
            host: "example.com".to_string(),
            port: 80
        }
    );
    // Userinfo is not part of the destination.
    let target = parse_http_forward_target("GET http://user:pw@10.0.0.1/ HTTP/1.1").unwrap();
    assert_eq!(target, Target::Ip("10.0.0.1:80".parse().unwrap()));
    let target = parse_http_forward_target("GET http://[2001:db8::1]/x HTTP/1.1").unwrap();
    assert_eq!(target, Target::Ip("[2001:db8::1]:80".parse().unwrap()));
    let target = parse_http_forward_target("GET http://[2001:db8::1]:8080/ HTTP/1.1").unwrap();
    assert_eq!(target, Target::Ip("[2001:db8::1]:8080".parse().unwrap()));
}

/// A line that is not an absolute-form `http` request keeps the old
/// answer of the proxy.
#[test]
fn a_request_that_the_proxy_cannot_forward_is_refused() {
    for line in [
        "CONNECT example.com:443 HTTP/1.1",
        "GET / HTTP/1.1",
        "GET https://example.com/ HTTP/1.1",
        "GET http:// HTTP/1.1",
        "GET http://example.com:x/ HTTP/1.1",
        "GET http://example.com:0/ HTTP/1.1",
        "GET http://[::1/ HTTP/1.1",
        "GET http://[example.com]/ HTTP/1.1",
        "GET http://user@/ HTTP/1.1",
        "",
    ] {
        assert!(
            parse_http_forward_target(line).is_err(),
            "the proxy must not forward {line:?}"
        );
    }
}

/// The proxy checks the destination one time, so the connection must
/// carry one request only.
#[test]
fn the_forwarded_head_asks_the_server_to_close() {
    let head = "GET http://example.com/ HTTP/1.1\r\n\
                    Host: example.com\r\n\
                    Proxy-Connection: Keep-Alive\r\n\
                    Connection: keep-alive\r\n\
                    X-Fold: a\r\n\
                    \tb\r\n\
                    \r\n";
    let out = forward_head(head);
    assert_eq!(
        out,
        "GET http://example.com/ HTTP/1.1\r\n\
             Host: example.com\r\n\
             X-Fold: a\r\n\
             \tb\r\n\
             Connection: close\r\n\r\n"
    );
    // A continuation line of a header that the proxy drops goes too.
    let head = "GET http://example.com/ HTTP/1.1\r\nConnection: a\r\n b\r\nHost: e\r\n\r\n";
    assert_eq!(
        forward_head(head),
        "GET http://example.com/ HTTP/1.1\r\nHost: e\r\nConnection: close\r\n\r\n"
    );
}

/// The limit of the HTTP CONNECT head is a maximum, not a threshold
/// that the head reaches. A head of exactly the limit stays, and one
/// byte more gets the 400 reply.
#[tokio::test]
async fn test_http_connect_rejects_a_head_above_the_limit_only() {
    let state = Arc::new(crate::SharedState::new(vec![]));
    let config = TcpProxyConfig {
        handshake_timeout: Duration::from_millis(300),
        ..Default::default()
    };
    let Some((proxy, _task)) = start_proxy(state, config).await else {
        return;
    };

    // A head of exactly the limit is not too long. It has no end, so
    // the proxy closes the connection at the time limit, with no reply.
    let mut head = b"CONNECT ".to_vec();
    head.resize(inspect::MAX_HTTP_HEAD_LEN, b'a');
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&head).await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "the proxy answered a head of the maximum length: {read:?} {:?}",
        String::from_utf8_lossy(&answer)
    );

    // One byte more is too long.
    let mut longer = head;
    longer.push(b'b');
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&longer).await.unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer)).await;
    assert!(
        read.is_ok(),
        "the proxy did not answer a head that is too long"
    );
    assert!(
        String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 400 "),
        "the proxy must answer 400 for a head that is too long: {:?}",
        String::from_utf8_lossy(&answer)
    );
}
