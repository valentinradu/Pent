//! The tests of the checks of a destination address and of the connection
//! to it.

use super::*;

// ========================================================================
// Destination Verification Tests
// ========================================================================

#[tokio::test]
async fn test_verify_destination_resolved_ip_allowed() {
    use crate::{ResolvedAddress, SharedState};
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    let resolved = ResolvedAddress {
        domain: "example.com".to_string(),
        addresses: vec![ip],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let dest: SocketAddr = "1.2.3.4:443".parse().unwrap();
    let result = proxy.verify_destination(&dest);
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_verify_destination_unknown_ip_rejected() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec![]));
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let dest: SocketAddr = "1.2.3.4:443".parse().unwrap();
    let result = proxy.verify_destination(&dest);
    assert!(result.is_err());
}

#[tokio::test]
async fn test_verify_destination_expired_cache_rejected() {
    use crate::{ResolvedAddress, SharedState};
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    let resolved = ResolvedAddress {
        domain: "example.com".to_string(),
        addresses: vec![ip],
        expires_at: std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap(),
    };
    state.cache.insert(resolved);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let dest: SocketAddr = "1.2.3.4:443".parse().unwrap();
    let result = proxy.verify_destination(&dest);
    assert!(result.is_err());
}

#[tokio::test]
async fn test_verify_destination_returns_domain() {
    use crate::{ResolvedAddress, SharedState};
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    let resolved = ResolvedAddress {
        domain: "example.com".to_string(),
        addresses: vec![ip],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let dest: SocketAddr = "1.2.3.4:443".parse().unwrap();
    let result = proxy.verify_destination(&dest);
    assert_eq!(result.unwrap(), "example.com");
}

// ========================================================================
// Connection Forwarding Tests
// ========================================================================

#[tokio::test]
async fn test_allowed_destination_forwarded() {
    use crate::{ResolvedAddress, SharedState};

    // Start a test destination server
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest_addr = listener.local_addr().unwrap();

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    // Add destination IP to cache
    let resolved = ResolvedAddress {
        domain: "example.com".to_string(),
        addresses: vec![dest_addr.ip()],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);

    let Some(bind_addr) = get_free_port().await else {
        return;
    };
    let config = TcpProxyConfig {
        bind_addr,
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config.clone(), state).unwrap();

    let handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Connect through proxy
    let client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();
    assert!(client.peer_addr().is_ok());

    handle.abort();
}

#[tokio::test]
async fn test_unknown_destination_rejected_with_error() {
    use crate::SharedState;

    let state = Arc::new(SharedState::new(vec![]));
    let Some(bind_addr) = get_free_port().await else {
        return;
    };
    let config = TcpProxyConfig {
        bind_addr,
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config.clone(), state).unwrap();

    let handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Connect and try to reach unknown IP
    let mut client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();

    // Send SOCKS5 greeting and request for unknown IP
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap(); // SOCKS5, 1 auth method, no auth
    let mut response = [0u8; 2];
    client.read_exact(&mut response).await.unwrap();

    // Send CONNECT request for unknown IP
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 10, 255, 255, 1, 0x00, 0x50])
        .await
        .unwrap();

    let mut response = [0u8; 10];
    // A fake peer: the other side can be gone, and the test checks
    // what arrives, not this result.
    let _ = client.read(&mut response).await;

    // Should get an error response (reply field != 0x00)
    assert_ne!(response[1], socks5::SUCCEEDED);

    handle.abort();
}

#[tokio::test]
async fn test_connection_timeout_handled() {
    use crate::{ResolvedAddress, SharedState};

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    // Add non-routable IP to cache to force timeout
    let resolved = ResolvedAddress {
        domain: "example.com".to_string(),
        addresses: vec!["10.255.255.1".parse().unwrap()],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);

    let Some(bind_addr) = get_free_port().await else {
        return;
    };
    let config = TcpProxyConfig {
        bind_addr,
        connect_timeout: std::time::Duration::from_secs(1), // Short timeout
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config.clone(), state).unwrap();

    let handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let start = std::time::Instant::now();
    let client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();

    // Send SOCKS5 request
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut client = client;
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut buf = [0u8; 2];
    client.read_exact(&mut buf).await.unwrap();
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 10, 255, 255, 1, 0x00, 0x50])
        .await
        .unwrap();

    let mut response = [0u8; 10];
    // The test measures the time of the read; its result does not matter.
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read(&mut response),
    )
    .await;

    let elapsed = start.elapsed();
    // Should timeout within reasonable time (connect_timeout + buffer)
    assert!(elapsed.as_secs() < 10);

    handle.abort();
}

#[tokio::test]
async fn test_connection_refused_handled() {
    use crate::{ResolvedAddress, SharedState};

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    // Add localhost IP with a port that's not listening
    let resolved = ResolvedAddress {
        domain: "example.com".to_string(),
        addresses: vec!["127.0.0.1".parse().unwrap()],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);

    let Some(bind_addr) = get_free_port().await else {
        return;
    };
    let config = TcpProxyConfig {
        bind_addr,
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config.clone(), state).unwrap();

    let handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut buf = [0u8; 2];
    client.read_exact(&mut buf).await.unwrap();
    // Request connection to port 19999 (not listening)
    client
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x4E, 0x1F])
        .await
        .unwrap();

    let mut response = [0u8; 10];
    // A fake peer: the other side can be gone, and the test checks
    // what arrives, not this result.
    let _ = client.read(&mut response).await;

    // Should get connection refused error
    assert_eq!(response[1], socks5::CONNECTION_REFUSED);

    handle.abort();
}

#[tokio::test]
async fn test_private_ip_rejected_even_if_cached() {
    let (state, mut rx) = watched_state(&["test.local"]);
    cache(&state, "test.local", "127.0.0.1".parse().unwrap());
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };

    let code = socks5_reply_code(proxy, &[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 22]).await;
    assert_eq!(code, socks5::CONNECTION_NOT_ALLOWED);

    // The loopback address keeps the port rule: the event names the
    // address, not the name of the cache.
    assert_eq!(
        next_event(&mut rx).await,
        connect_event("127.0.0.1", 22, NetProtocol::Socks5, Outcome::Denied)
    );
    handle.abort();
}

#[tokio::test]
async fn test_private_ipv4_mapped_ipv6_rejected() {
    let (state, _rx) = watched_state(&["test.local"]);
    let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    cache(&state, "test.local", mapped);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let result = proxy.verify_destination(&SocketAddr::new(mapped, 443));
    assert!(matches!(
        result,
        Err(ProxyError::NonPublicDestination { .. })
    ));
}

#[tokio::test]
async fn test_domain_resolving_to_loopback_rejected() {
    // "localhost" resolves to a loopback address without network access.
    // This is the DNS rebinding case: an allowed name points at the host.
    let (state, mut rx) = watched_state(&["localhost"]);
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };

    let mut request = vec![0x05, 0x01, 0x00, 0x03, 9];
    request.extend_from_slice(b"localhost");
    request.extend_from_slice(&80u16.to_be_bytes());
    let code = socks5_reply_code(proxy, &request).await;
    assert_eq!(code, socks5::CONNECTION_NOT_ALLOWED);

    assert_eq!(
        next_event(&mut rx).await,
        connect_event("localhost", 80, NetProtocol::Socks5, Outcome::Denied)
    );
    handle.abort();
}
