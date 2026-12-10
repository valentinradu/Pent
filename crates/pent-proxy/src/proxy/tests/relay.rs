//! The tests of the relay of data and of the idle timeout.

use super::*;

// ========================================================================
// Data Relay Tests
// ========================================================================

// A relay test needs more than one thread: a mutant that makes `pump`
// loop without end must fail the test, not stop the whole test binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_bidirectional_data() {
    use crate::{ResolvedAddress, SharedState};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Start echo server
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let echo_addr = listener.local_addr().unwrap();

    let echo_handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        loop {
            let n = socket.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            socket.write_all(&buf[..n]).await.unwrap();
        }
    });

    let state = Arc::new(SharedState::new(vec!["test.local".to_string()]));
    let resolved = ResolvedAddress {
        domain: "test.local".to_string(),
        addresses: vec![echo_addr.ip()],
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

    let proxy_handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();
    socks5_connect(&mut client, echo_addr).await;

    let test_data = b"Hello, World!";
    client.write_all(test_data).await.unwrap();

    let mut response = [0u8; 64];
    let n = read_in_time(&mut client, &mut response).await;

    assert_eq!(&response[..n], test_data);

    proxy_handle.abort();
    echo_handle.abort();
}

// A relay test needs more than one thread: a mutant that makes `pump`
// loop without end must fail the test, not stop the whole test binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_large_data_transfer() {
    use crate::{ResolvedAddress, SharedState};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest_addr = listener.local_addr().unwrap();

    // Server that receives all data and sends it back
    let server_handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        socket.read_to_end(&mut buf).await.unwrap();
        socket.write_all(&buf).await.unwrap();
    });

    let state = Arc::new(SharedState::new(vec!["test.local".to_string()]));
    let resolved = ResolvedAddress {
        domain: "test.local".to_string(),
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

    let proxy_handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 1MB of data
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let large_data: Vec<u8> = (0..1_000_000).map(|i| (i % 256) as u8).collect();

    let mut client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();
    socks5_connect(&mut client, dest_addr).await;

    client.write_all(&large_data).await.unwrap();
    // Half-close: tell the server we're done sending so it can echo back
    client.shutdown().await.unwrap();

    let mut response = Vec::new();
    read_to_end_in_time(&mut client, &mut response).await;

    assert_eq!(response.len(), large_data.len());

    proxy_handle.abort();
    server_handle.abort();
}

// A relay test needs more than one thread: a mutant that makes `pump`
// loop without end must fail the test, not stop the whole test binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_client_closes_first() {
    use crate::{ResolvedAddress, SharedState};
    use tokio::io::AsyncReadExt;

    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest_addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        // Relay must propagate client FIN to destination
        let n = socket.read(&mut buf).await.unwrap();
        assert_eq!(n, 0); // Client closed connection
    });

    let state = Arc::new(SharedState::new(vec!["test.local".to_string()]));
    let resolved = ResolvedAddress {
        domain: "test.local".to_string(),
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

    let proxy_handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();
    socks5_connect(&mut client, dest_addr).await;
    drop(client); // Close client connection

    // The assertion lives in the task of the server, so the test must
    // join it. A dropped join result hides a panic in the task.
    let joined = tokio::time::timeout(std::time::Duration::from_secs(5), server_handle).await;
    proxy_handle.abort();
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("the destination did not see the FIN of the client: {e}"),
        Err(_) => panic!("the destination did not see the FIN of the client after 5 s"),
    }
}

// A relay test needs more than one thread: a mutant that makes `pump`
// loop without end must fail the test, not stop the whole test binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_relay_destination_closes_first() {
    use crate::{ResolvedAddress, SharedState};

    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest_addr = listener.local_addr().unwrap();

    // Server that accepts and immediately closes
    let server_handle = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        drop(socket); // Close immediately
    });

    let state = Arc::new(SharedState::new(vec!["test.local".to_string()]));
    let resolved = ResolvedAddress {
        domain: "test.local".to_string(),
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

    let proxy_handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();
    socks5_connect(&mut client, dest_addr).await;

    // Relay must propagate destination FIN to client
    let mut buf = [0u8; 1024];
    let n = read_in_time(&mut client, &mut buf).await;
    assert_eq!(n, 0); // EOF

    // The task of the destination accepts the connection; a panic in
    // it must fail the test.
    let joined = tokio::time::timeout(std::time::Duration::from_secs(5), server_handle).await;
    proxy_handle.abort();
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("the destination task failed: {e}"),
        Err(_) => panic!("the destination task did not end after 5 s"),
    }
}

#[tokio::test]
async fn test_relay_idle_timeout() {
    use crate::{ResolvedAddress, SharedState};
    use tokio::io::AsyncReadExt;

    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest_addr = listener.local_addr().unwrap();

    let _server_handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        // Just keep connection open, don't send anything
        let mut buf = [0u8; 1024];
        // A fake peer: the other side can be gone, and the test checks
        // what arrives, not this result.
        let _ = socket.read(&mut buf).await;
    });

    let state = Arc::new(SharedState::new(vec!["test.local".to_string()]));
    let resolved = ResolvedAddress {
        domain: "test.local".to_string(),
        addresses: vec![dest_addr.ip()],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);

    let Some(bind_addr) = get_free_port().await else {
        return;
    };
    let config = TcpProxyConfig {
        bind_addr,
        idle_timeout: std::time::Duration::from_secs(1), // 1 second idle timeout
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config.clone(), state).unwrap();

    let proxy_handle = tokio::spawn(async move { proxy.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut client = tokio::net::TcpStream::connect(config.bind_addr)
        .await
        .unwrap();
    socks5_connect(&mut client, dest_addr).await;

    // Wait for idle timeout to fire (1 s) plus buffer
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    // Proxy should have closed the relay, sending FIN to client
    let mut buf = [0u8; 1024];
    let n = client.read(&mut buf).await.unwrap();
    assert_eq!(n, 0);

    proxy_handle.abort();
}

// A relay test needs more than one thread: a mutant that makes `pump`
// loop without end must fail the test, not stop the whole test binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_idle_timeout_resets_on_activity() {
    // The connection lives longer than the idle timeout while data flows,
    // and closes when the data stops.
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest = listener.local_addr().unwrap();
    let _server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (state, _rx) = watched_state(&["test.local"]);
    cache(&state, "test.local", dest.ip());
    let config = TcpProxyConfig {
        idle_timeout: Duration::from_millis(400),
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };
    let mut client = TcpStream::connect(proxy).await.unwrap();
    socks5_connect(&mut client, dest).await;

    // 8 x 150 ms = 1.2 s, three times the idle timeout.
    for _ in 0..8 {
        client.write_all(b"x").await.unwrap();
        let mut echo = [0u8; 1];
        read_exact_in_time(&mut client, &mut echo).await;
        assert_eq!(&echo, b"x");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // Now stay silent: the proxy must close the connection.
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf)).await;
    assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "{read:?}");
    handle.abort();
}

/// `pump` copies each block of data and stops at the end of the data.
/// A read of zero bytes is the end; every other read is data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_pump_copies_the_data_and_stops_at_the_end() {
    let (mut source, reader) = tokio::io::duplex(64);
    let (writer, mut sink) = tokio::io::duplex(64);
    source.write_all(b"hello").await.unwrap();
    drop(source); // The end of the data.

    let activity = Activity::new();
    let pumped = tokio::time::timeout(REPLY_LIMIT, pump(reader, writer, &activity)).await;
    assert!(
        matches!(pumped, Ok(Ok(()))),
        "pump must stop at the end of the data: {pumped:?}"
    );

    let mut copied = Vec::new();
    read_to_end_in_time(&mut sink, &mut copied).await;
    assert_eq!(copied, b"hello", "pump must copy each block");
}

#[tokio::test]
async fn test_relay_streams_reports_idle() {
    let (client_a, _client_b) = tokio::io::duplex(64);
    let (dest_a, _dest_b) = tokio::io::duplex(64);
    let (cr, cw) = tokio::io::split(client_a);
    let (dr, dw) = tokio::io::split(dest_a);
    let start = std::time::Instant::now();
    let end = relay_streams(cr, cw, dr, dw, Duration::from_millis(100)).await;
    assert!(matches!(end, RelayEnd::Idle), "{end:?}");
    assert!(start.elapsed() >= Duration::from_millis(100));
}
