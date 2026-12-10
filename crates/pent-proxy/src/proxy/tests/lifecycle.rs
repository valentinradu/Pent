//! The tests of the configuration, of the life of the proxy, and of the
//! count of its connections.

use super::*;

// ========================================================================
// TcpProxyConfig Tests
// ========================================================================

#[test]
fn test_tcp_proxy_config_default() {
    let config = TcpProxyConfig::default();
    assert_eq!(config.bind_addr.port(), 9300);
    assert_eq!(config.connect_timeout, std::time::Duration::from_secs(30));
}

#[test]
fn test_tcp_proxy_config_default_idle_timeout() {
    let config = TcpProxyConfig::default();
    assert_eq!(config.idle_timeout, std::time::Duration::from_secs(300));
}

#[test]
fn test_tcp_proxy_config_default_max_connections() {
    let config = TcpProxyConfig::default();
    assert_eq!(config.max_connections, 1000);
}

#[test]
fn test_tcp_proxy_config_binds_localhost() {
    let config = TcpProxyConfig::default();
    assert!(config.bind_addr.ip().is_loopback());
}

// ========================================================================
// TcpProxy Creation Tests
// ========================================================================

// `TcpProxy::new` has no fallible step, so a test of its `Ok` cannot
// fail. `test_tcp_proxy_new_initializes_connection_count` covers the
// constructor.

#[test]
fn test_tcp_proxy_new_initializes_connection_count() {
    use crate::SharedState;
    let config = TcpProxyConfig::default();
    let state = Arc::new(SharedState::new(vec![]));
    let proxy = TcpProxy::new(config, state).unwrap();
    assert_eq!(proxy.connection_count(), 0);
}

// ========================================================================
// Connection Limits Tests
// ========================================================================

#[tokio::test]
async fn test_max_connections_enforced() {
    use crate::SharedState;
    use tokio::io::AsyncReadExt;

    let state = Arc::new(SharedState::new(vec![]).with_question_limit(0));
    let Some(bind_addr) = get_free_port().await else {
        return;
    };
    let config = TcpProxyConfig {
        bind_addr,
        max_connections: 2,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config.clone(), state).unwrap();

    let proxy_handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Open max connections without completing SOCKS5 so they stay counted
    let _conn1 = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();
    let _conn2 = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();

    // Give the accept loop time to count both connections
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Third connection: TCP handshake succeeds at OS level before proxy checks
    let mut conn3 = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();

    // Proxy drops conn3 because limit is reached; read must return EOF
    let mut buf = [0u8; 1];
    let result =
        tokio::time::timeout(std::time::Duration::from_millis(500), conn3.read(&mut buf)).await;

    assert!(result.is_ok(), "Should get a response before timeout");
    let n = result.unwrap().unwrap_or(0);
    assert_eq!(n, 0, "Third connection should be dropped by proxy (EOF)");

    proxy_handle.abort();
}

#[tokio::test]

async fn test_connection_count_increments() {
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
    let proxy = Arc::new(TcpProxy::new(config.clone(), state).unwrap());

    assert_eq!(proxy.connection_count(), 0);

    let proxy_clone = Arc::clone(&proxy);
    let proxy_handle = tokio::spawn(async move { proxy_clone.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let _conn = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(proxy.connection_count() >= 1);

    proxy_handle.abort();
}

#[tokio::test]

async fn test_connection_count_decrements_on_close() {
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
    let proxy = Arc::new(TcpProxy::new(config.clone(), state).unwrap());

    let proxy_clone = Arc::clone(&proxy);
    let proxy_handle = tokio::spawn(async move { proxy_clone.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    {
        let _conn = tokio::net::TcpStream::connect(config.bind_addr)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    } // Connection dropped here

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(proxy.connection_count(), 0);

    proxy_handle.abort();
}

// ========================================================================
// Server Lifecycle Tests
// ========================================================================

#[tokio::test]

async fn test_tcp_proxy_binds_to_port() {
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

    // Should be able to connect
    let conn = tokio::net::TcpStream::connect(config.bind_addr).await;
    assert!(conn.is_ok());

    handle.abort();
}

#[tokio::test]

async fn test_tcp_proxy_handles_concurrent_connections() {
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

    // Open multiple connections concurrently
    let mut handles = vec![];
    for _ in 0..10 {
        let addr = config.bind_addr;
        handles.push(tokio::spawn(async move {
            tokio::net::TcpStream::connect(addr).await.is_ok()
        }));
    }

    // Wait for all handles and collect results
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }

    // All connections should succeed
    assert!(results.iter().all(|&r| r));

    handle.abort();
}

#[tokio::test]
async fn test_tcp_proxy_graceful_shutdown() {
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
    let proxy = TcpProxy::new(config, state).unwrap();

    let handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    handle.abort();
    let result = handle.await;

    // Should have been cancelled
    assert!(result.is_err());
}

#[tokio::test]
async fn test_tcp_proxy_bind_address_in_use() {
    use crate::SharedState;

    // Bind to port first to get a free port
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound_addr = listener.local_addr().unwrap();
    // Keep listener bound to cause conflict

    let state = Arc::new(SharedState::new(vec![]));
    let config = TcpProxyConfig {
        bind_addr: bound_addr,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config, state).unwrap();

    let result = proxy.run().await;
    assert!(result.is_err());

    drop(listener);
}

// ========================================================================
// Connection Counter Safety Tests
// ========================================================================

/// The connection counter is an `Arc<AtomicUsize>` that the accept loop
/// shares with each connection task. An earlier version used a raw
/// pointer, which an abort of `run()` turned into a dangling reference.
///
/// The test asserts the count at each step:
/// 1. zero before the first connection;
/// 2. one for each open connection while the proxy runs;
/// 3. zero after the abort of `run()`, which ends each connection
///    task. The read of the counter after the abort is safe, because
///    each task holds its own `Arc`.
#[tokio::test]
async fn test_connection_counter_safe_with_arc() {
    use crate::SharedState;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let Some(bind_addr) = get_free_port().await else {
        return;
    };
    let config = TcpProxyConfig {
        bind_addr,
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };

    let proxy = TcpProxy::new(config.clone(), state).unwrap();
    // The counter of the proxy, so the test can read it after the
    // accept loop moves into its own task.
    let counter = Arc::clone(&proxy.connection_count);
    assert_eq!(counter.load(Ordering::Relaxed), 0);
    let handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Open five connections that start the SOCKS5 greeting and never
    // finish it. Each one keeps a task of the proxy busy.
    let mut streams = Vec::new();
    for _ in 0..5 {
        if let Ok(mut stream) = TcpStream::connect(config.bind_addr).await {
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(&[0x05, 0x01, 0x00]).await;
            streams.push(stream);
        }
    }
    assert_eq!(streams.len(), 5, "the test could not open the connections");
    wait_for_count(&counter, 5).await;
    assert_eq!(
        counter.load(Ordering::Relaxed),
        5,
        "the counter must hold one entry for each open connection"
    );

    // `run()` owns the task set, so the abort ends each connection
    // task. Every guard gives its entry back, and the counter is still
    // readable: each task holds its own `Arc`.
    handle.abort();
    // The task ends with the test; its result does not matter here.
    let _ = handle.await;
    wait_for_count(&counter, 0).await;
    assert_eq!(
        counter.load(Ordering::Relaxed),
        0,
        "an aborted connection task must give its entry back"
    );

    for mut stream in streams {
        // A fake peer: the other side can be gone, and the test checks
        // what arrives, not this result.
        let _ = stream.shutdown().await;
    }
}

/// Wait up to two seconds until `counter` holds `want`.
async fn wait_for_count(counter: &Arc<AtomicUsize>, want: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while counter.load(Ordering::Relaxed) != want && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn test_handshake_timeout_closes_silent_client() {
    let (state, _rx) = watched_state(&[]);
    let config = TcpProxyConfig {
        handshake_timeout: Duration::from_millis(200),
        ..Default::default()
    };
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let addr = listener.local_addr().unwrap();
    let proxy = Arc::new(TcpProxy::new(config, state).unwrap());
    let runner = Arc::clone(&proxy);
    let handle = tokio::spawn(async move { runner.run_on(listener).await });

    // A slowloris client: it sends one byte and then nothing.
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(&[0x05]).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf)).await;
    assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{read:?}");

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(proxy.connection_count(), 0);
    handle.abort();
}
