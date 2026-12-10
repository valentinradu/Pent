//! The tests of the watch event of a connection attempt.

use super::*;

#[tokio::test]
async fn test_ip_path_access_event_names_domain() {
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest = listener.local_addr().unwrap();
    let _server = tokio::spawn(async move {
        let _accepted = listener.accept().await;
    });
    let (state, mut rx) = watched_state(&["test.local"]);
    cache(&state, "test.local", dest.ip());
    let config = TcpProxyConfig {
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };
    let mut client = TcpStream::connect(proxy).await.unwrap();
    socks5_connect(&mut client, dest).await;
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "test.local",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );
    handle.abort();
}

// ========================================================================
// Watch Event Tests
// ========================================================================

/// A listed domain over SOCKS5 gets the connection, and the event names
/// the domain in lowercase.
#[tokio::test]
async fn test_enforce_allows_a_listed_domain_over_socks5() {
    if !localhost_resolves().await {
        return;
    }
    let Some((dest, _server)) = local_destination().await else {
        return;
    };
    let (state, mut rx) = watched_state(&["localhost"]);
    let Some((proxy, handle)) = start_proxy(state, private_allowed()).await else {
        return;
    };
    let request = socks5_domain_request("LocalHost", dest.port());
    assert_eq!(socks5_reply_code(proxy, &request).await, socks5::SUCCEEDED);
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "localhost",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );
    handle.abort();
}

/// A listed domain over HTTP CONNECT gets the connection and an event.
#[tokio::test]
async fn test_enforce_allows_a_listed_domain_over_http_connect() {
    if !localhost_resolves().await {
        return;
    }
    let Some((dest, _server)) = local_destination().await else {
        return;
    };
    let (state, mut rx) = watched_state(&["other.example", "localhost"]);
    let Some((proxy, handle)) = start_proxy(state, private_allowed()).await else {
        return;
    };
    let status = http_connect_status(proxy, &format!("localhost:{}", dest.port())).await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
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

/// A refused private destination is an event with `Denied`, so
/// `pent denials` shows it (DIFF-8). The proxy refuses the address
/// before it connects, so no server must listen.
#[tokio::test]
async fn test_enforce_reports_a_refused_private_destination() {
    let (state, mut rx) = watched_state(&[]);
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };
    let dest: SocketAddr = "10.0.0.1:9".parse().unwrap();
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::CONNECTION_NOT_ALLOWED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event("10.0.0.1", 9, NetProtocol::Socks5, Outcome::Denied)
    );
    handle.abort();
}

#[tokio::test]
async fn test_enforce_emits_denied_and_allowed() {
    if !localhost_resolves().await {
        return;
    }
    let Some((dest, _server)) = local_destination().await else {
        return;
    };
    let (state, mut rx) = watched_state(&["localhost"]);
    let Some((proxy, handle)) = start_proxy(state, private_allowed()).await else {
        return;
    };

    let status = http_connect_status(proxy, "evil.example:443").await;
    assert!(status.starts_with("HTTP/1.1 403"), "{status}");
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "evil.example",
            443,
            NetProtocol::HttpConnect,
            Outcome::Denied
        )
    );

    let request = socks5_domain_request("localhost", dest.port());
    assert_eq!(socks5_reply_code(proxy, &request).await, socks5::SUCCEEDED);
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "localhost",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );
    handle.abort();
}

#[tokio::test]
async fn test_enforce_ip_path_denied_event_uses_cache_domain() {
    // A private address: the proxy refuses it before it connects, so no
    // server must listen. A loopback address would get the port rule of
    // the loopback, and its event names the address.
    let dest: SocketAddr = "10.0.0.1:9".parse().unwrap();
    let (state, mut rx) = watched_state(&[]);
    cache(&state, "test.local", dest.ip());
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::CONNECTION_NOT_ALLOWED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "test.local",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Denied
        )
    );
    handle.abort();
}

#[tokio::test]
async fn test_sni_names_ip_connection() {
    use crate::inspect::tests::client_hello;
    let target = Target::Ip("93.184.216.34:443".parse().unwrap());
    let hello = client_hello(Some("Evil.Example"));

    // A listed SNI does not block, and it names the connection.
    let (state, mut rx) = watched_state(&["allowed.com", "evil.example"]);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), Arc::clone(&state)).unwrap();
    let peeked = proxy
        .check_requested_host(&target, Inspect::Tls, &hello)
        .await
        .unwrap();
    assert_eq!(peeked.as_deref(), Some("evil.example"));
    let mut record = ConnectRecord::new(&state, Protocol::Socks5, &target);
    record.cached = Some("cached.example".to_string());
    record.peeked = peeked;
    assert_eq!(record.host(), "evil.example");
    drop(record);
    assert_eq!(
        rx.try_recv().unwrap(),
        connect_event("evil.example", 443, NetProtocol::Socks5, Outcome::Allowed)
    );
    assert!(rx.try_recv().is_err(), "exactly one event");

    // The same SNI off the list blocks the connection.
    let (state, _rx) = watched_state(&["allowed.com"]);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &hello)
        .await
        .is_err());
}

#[test]
fn test_connect_record_sends_one_event() {
    let (state, mut rx) = watched_state(&[]);
    let target = Target::Domain {
        host: "Blocked.Example.".to_string(),
        port: 8443,
    };
    let mut record = ConnectRecord::new(&state, Protocol::HttpConnect, &target);
    record.finish(Outcome::Denied);
    record.finish(Outcome::Allowed);
    drop(record);
    assert_eq!(
        rx.try_recv().unwrap(),
        connect_event(
            "blocked.example",
            8443,
            NetProtocol::HttpConnect,
            Outcome::Denied
        )
    );
    assert!(rx.try_recv().is_err(), "exactly one event");
}

/// A name that the policy permits but that does not resolve is not a
/// policy decision. The event keeps the outcome `Allowed`, so the
/// summary does not show the name as a denial.
#[tokio::test]
async fn test_a_name_that_does_not_resolve_keeps_the_allowed_outcome() {
    // RFC 2606 reserves ".invalid". A resolver that answers it anyway
    // would give the proxy a destination, so the test stops there.
    const HOST: &str = "pent-no-such-host.invalid";
    if tokio::net::lookup_host((HOST, 443)).await.is_ok() {
        crate::test_support::skip("this machine resolves a name under \".invalid\"");
        return;
    }
    let (state, mut rx) = watched_state(&[HOST]);
    let Some((proxy, _task)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };

    let code = socks5_reply_code(proxy, &socks5_domain_request(HOST, 443)).await;
    assert_eq!(
        code,
        socks5::CONNECTION_NOT_ALLOWED,
        "the proxy cannot connect, so it reports a failure"
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(HOST, 443, NetProtocol::Socks5, Outcome::Allowed),
        "the policy permitted the name, so the outcome is Allowed"
    );
}
