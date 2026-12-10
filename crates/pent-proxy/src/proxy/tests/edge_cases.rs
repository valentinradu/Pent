//! The tests of unusual connections: an IPv6 destination, a client that
//! closes at once, no data, and a half close.

use super::*;

// ========================================================================
// Edge Cases
// ========================================================================

#[tokio::test]

async fn test_connection_to_ipv6_destination() {
    use crate::{ResolvedAddress, SharedState};

    let state = Arc::new(SharedState::new(vec!["test.local".to_string()]));
    let resolved = ResolvedAddress {
        domain: "test.local".to_string(),
        addresses: vec!["::1".parse().unwrap()],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);

    let config = TcpProxyConfig {
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config, state).unwrap();
    let dest: SocketAddr = "[::1]:80".parse().unwrap();

    // Should be able to verify IPv6 destination
    let result = proxy.verify_destination(&dest);
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_connection_rapid_open_close() {
    use crate::SharedState;
    use tokio::net::TcpStream;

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

    // Rapid open/close cycles
    for _ in 0..10 {
        if let Ok(stream) = TcpStream::connect(config.bind_addr).await {
            drop(stream); // Immediately close
        }
    }

    assert!(
        proxy_answers_greeting(config.bind_addr).await,
        "the proxy must still answer a SOCKS5 greeting after this traffic"
    );

    handle.abort();
    // The task ends with the test; its result does not matter here.
    let _ = handle.await;
}

#[tokio::test]
async fn test_connection_zero_byte_data() {
    use crate::SharedState;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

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

    if let Ok(mut stream) = TcpStream::connect(config.bind_addr).await {
        // Write zero bytes - should not crash
        let _ = stream.write(&[]).await;
        let _ = stream.flush().await;
    }

    assert!(
        proxy_answers_greeting(config.bind_addr).await,
        "the proxy must still answer a SOCKS5 greeting after this traffic"
    );

    handle.abort();
    // The task ends with the test; its result does not matter here.
    let _ = handle.await;
}

#[tokio::test]
async fn test_connection_half_close() {
    use crate::SharedState;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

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

    if let Ok(mut stream) = TcpStream::connect(config.bind_addr).await {
        // Half-close: shutdown write side
        let _ = stream.shutdown().await;
    }

    assert!(
        proxy_answers_greeting(config.bind_addr).await,
        "the proxy must still answer a SOCKS5 greeting after this traffic"
    );

    handle.abort();
    // The task ends with the test; its result does not matter here.
    let _ = handle.await;
}
