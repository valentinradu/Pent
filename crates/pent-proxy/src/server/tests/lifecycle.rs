//! The tests of the life of the server: the start, the listeners that
//! another process gives, the state of the handle, and the shutdown.

use super::*;

/// Wait until `bind` on `addr` works, for at most two seconds.
///
/// The tests bind the port 0, so the OS chooses the port. After a
/// shutdown the port goes back to the pool, and another test of
/// another test binary can hold it for a moment. The retry removes
/// that race; the port of a server that did not stop never becomes
/// free.
async fn port_becomes_free(addr: SocketAddr, udp: bool) -> bool {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let free = if udp {
            tokio::net::UdpSocket::bind(addr).await.is_ok()
        } else {
            tokio::net::TcpListener::bind(addr).await.is_ok()
        };
        if free {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[tokio::test]

async fn test_proxy_handle_is_running_true() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Should report as running
    assert!(handle.is_running());

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]

async fn test_proxy_handle_is_running_false_after_shutdown() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    assert!(handle.is_running(), "the server runs before the shutdown");
    let proxy_addr = handle.proxy_addr();
    handle.shutdown().await?;

    // The shutdown takes the handle, so the proof is the port: after
    // the shutdown nothing accepts a connection on it.
    let addr = proxy_addr.ok_or("the proxy has no address")?;
    let after = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(addr),
    )
    .await;
    assert!(
        matches!(after, Ok(Err(_)) | Err(_)),
        "the port {addr} still accepts a connection after the shutdown"
    );
    Ok(())
}

#[tokio::test]

async fn test_proxy_handle_dns_addr() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    let dns_addr = handle.dns_addr().ok_or("no DNS address")?;
    assert_ne!(dns_addr.port(), 0, "the OS gave the DNS server a port");
    assert_eq!(dns_addr.ip().to_string(), "127.0.0.1");

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]

async fn test_proxy_handle_proxy_addr() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    let proxy_addr = handle.proxy_addr().ok_or("no proxy address")?;
    assert_ne!(proxy_addr.port(), 0, "the OS gave the proxy a port");
    assert_eq!(proxy_addr.ip().to_string(), "127.0.0.1");

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]

async fn test_proxy_server_start_returns_handle() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await;

    assert!(handle.is_ok());
    handle?.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn test_proxy_server_start_binds_dns() -> TestResult {
    skip_if_no_bind!();
    use tokio::net::UdpSocket;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Give the spawned server task time to actually bind
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Try to bind to same port - should fail (port in use)
    let dns_addr = handle.dns_addr().ok_or("the DNS server has no address")?;
    let result = UdpSocket::bind(dns_addr).await;
    assert!(result.is_err());

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn test_proxy_server_start_binds_tcp() -> TestResult {
    skip_if_no_bind!();
    use tokio::net::TcpListener;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Give the spawned server task time to actually bind
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Try to bind to same port - should fail (port in use)
    let proxy_addr = handle.proxy_addr().ok_or("the proxy has no address")?;
    let result = TcpListener::bind(proxy_addr).await;
    assert!(result.is_err());

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]

async fn test_proxy_server_shutdown_graceful() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Shutdown should complete without error
    let result = handle.shutdown().await;
    assert!(result.is_ok());
    Ok(())
}

#[tokio::test]
async fn test_proxy_server_shutdown_stops_dns() -> TestResult {
    skip_if_no_bind!();

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;
    let dns_addr = handle.dns_addr().ok_or("the DNS server has no address")?;
    handle.shutdown().await?;

    // After shutdown, port should be available again
    assert!(
        port_becomes_free(dns_addr, true).await,
        "the DNS port {dns_addr} stays in use after the shutdown"
    );
    Ok(())
}

#[tokio::test]
async fn test_proxy_server_shutdown_stops_tcp() -> TestResult {
    skip_if_no_bind!();

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;
    let proxy_addr = handle.proxy_addr().ok_or("the proxy has no address")?;
    handle.shutdown().await?;

    // After shutdown, port should be available again
    assert!(
        port_becomes_free(proxy_addr, false).await,
        "the proxy port {proxy_addr} stays in use after the shutdown"
    );
    Ok(())
}

/// An unbound proxy serves DNS (UDP and TCP) and the proxy port on
/// listeners that the caller attaches after the start.
#[tokio::test]
async fn test_attach_listeners_serves_dns_and_proxy() -> TestResult {
    skip_if_no_bind!();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let config = ProxyConfig::with_allowlist(vec!["allowed.com".to_string()]);
    let handle = ProxyServer::new(config)?.start_unbound()?;
    assert!(handle.proxy_addr().is_none());
    assert!(handle.dns_addr().is_none());
    assert!(handle.is_running());

    let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
    let dns_udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let dns_tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
    let proxy_addr = tcp.local_addr()?;
    let udp_addr = dns_udp.local_addr()?;
    let dns_tcp_addr = dns_tcp.local_addr()?;
    handle.attach_listeners(ExternalListeners {
        tcp: vec![tcp],
        dns_udp,
        dns_tcp: Some(dns_tcp),
    })?;
    let timeout = std::time::Duration::from_secs(2);

    // DNS over UDP: a blocked name gets REFUSED.
    let query = build_test_dns_query("blocked.com", 1);
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    socket.send_to(&query, udp_addr).await?;
    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(timeout, socket.recv_from(&mut buf)).await??;
    assert!(len > 12);
    assert_eq!(buf[3] & 0x0F, 5, "Expected REFUSED over UDP");

    // DNS over TCP: the same answer with a length prefix. Two queries on
    // one connection.
    let mut stream = tokio::net::TcpStream::connect(dns_tcp_addr).await?;
    for _ in 0..2 {
        let len = u16::try_from(query.len())?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(&query).await?;
        let mut len_buf = [0u8; 2];
        tokio::time::timeout(timeout, stream.read_exact(&mut len_buf)).await??;
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        tokio::time::timeout(timeout, stream.read_exact(&mut reply)).await??;
        assert!(reply.len() > 12);
        assert_eq!(reply[3] & 0x0F, 5, "Expected REFUSED over TCP");
    }

    // The proxy port: a SOCKS5 greeting gets the SOCKS5 answer.
    let mut client = tokio::net::TcpStream::connect(proxy_addr).await?;
    client.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    tokio::time::timeout(timeout, client.read_exact(&mut greeting)).await??;
    assert_eq!(greeting, [0x05, 0x00]);

    handle.shutdown().await?;
    Ok(())
}

/// The listeners of a stopped proxy do not answer, and the attached tasks
/// end at the shutdown.
#[tokio::test]
async fn test_attach_listeners_stop_at_shutdown() -> TestResult {
    skip_if_no_bind!();
    let handle = ProxyServer::new(ProxyConfig::default())?.start_unbound()?;
    let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = tcp.local_addr()?;
    handle.attach_listeners(ExternalListeners {
        tcp: vec![tcp],
        dns_udp: std::net::UdpSocket::bind("127.0.0.1:0")?,
        dns_tcp: None,
    })?;
    handle.shutdown().await?;
    // The listener closed with its task, so the port refuses.
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    Ok(())
}

#[tokio::test]
async fn test_start_dns_port_in_use() -> TestResult {
    skip_if_no_bind!();
    use tokio::net::UdpSocket;

    // Bind to DNS port first
    let blocker = UdpSocket::bind("127.0.0.1:0").await?;

    let config = ProxyConfig {
        dns_bind_addr: blocker.local_addr()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    // start() now pre-binds before spawning; bind error surfaces immediately.
    let result = server.start().await;
    assert!(
        result.is_err(),
        "start() should fail when DNS port is in use"
    );
    Ok(())
}

#[tokio::test]
async fn test_start_proxy_port_in_use() -> TestResult {
    skip_if_no_bind!();
    use tokio::net::TcpListener;

    // Bind to proxy port first
    let blocker = TcpListener::bind("127.0.0.1:0").await?;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: blocker.local_addr()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    // start() now pre-binds before spawning; bind error surfaces immediately.
    let result = server.start().await;
    assert!(
        result.is_err(),
        "start() should fail when proxy port is in use"
    );
    Ok(())
}

#[tokio::test]
async fn test_shutdown_closes_open_relays() -> TestResult {
    skip_if_no_bind!();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // The destination keeps its side open and never sends data.
    let dest_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dest = dest_listener.local_addr()?;
    let _dest_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = dest_listener.accept().await {
            let mut buf = [0u8; 16];
            while matches!(socket.read(&mut buf).await, Ok(n) if n > 0) {}
        }
    });

    let config = ProxyConfig {
        domain_allowlist: vec!["test.local".to_string()],
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    server.state.cache.insert(crate::ResolvedAddress {
        domain: "test.local".to_string(),
        addresses: vec![dest.ip()],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    });
    let handle = server.start().await?;

    let mut client = TcpStream::connect(handle.proxy_addr().ok_or("no proxy address")?).await?;
    client.write_all(&[0x05, 0x01, 0x00]).await?;
    let limit = std::time::Duration::from_secs(5);
    let mut greeting = [0u8; 2];
    tokio::time::timeout(limit, client.read_exact(&mut greeting)).await??;
    let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    request.extend_from_slice(&dest.port().to_be_bytes());
    client.write_all(&request).await?;
    let mut reply = [0u8; 10];
    tokio::time::timeout(limit, client.read_exact(&mut reply)).await??;
    assert_eq!(reply[1], 0x00, "the relay must start");

    handle.shutdown().await?;

    // The proxy must close the relay of the open connection.
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0) | Err(_))),
        "the relay is still open after shutdown: {read:?}"
    );
    Ok(())
}

/// The handle reports that it does not run after the stop signal.
#[tokio::test]
async fn test_is_running_is_false_after_the_stop_signal() -> TestResult {
    let handle = ProxyServer::new(ProxyConfig::default())?.start_unbound()?;
    assert!(handle.is_running(), "a new handle runs");
    handle.stop_tx.send_replace(true);
    assert!(!handle.is_running(), "the stop signal ends the proxy");
    Ok(())
}

/// The handle reports that it does not run after a server task ended.
/// A task ends on a fatal error, and the proxy then serves nothing.
#[tokio::test]
async fn test_is_running_is_false_when_a_server_task_ended() -> TestResult {
    let handle = ProxyServer::new(ProxyConfig::default())?.start_unbound()?;
    let mut task = handle.spawn_until_stop(async { Ok(()) });
    (&mut task)
        .await
        .map_err(|e| format!("the task failed: {e}"))??;
    lock(&handle.tasks).push(task);
    assert!(
        !handle.is_running(),
        "a handle with a task that ended does not run"
    );
    Ok(())
}

/// [`ProxyHandle::shutdown`] waits for the server tasks. When it
/// returns, the listener is closed, so the port is free at once.
#[tokio::test]
async fn test_shutdown_frees_the_port_before_it_returns() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let handle = ProxyServer::new(config)?.start().await?;
    let addr = handle.proxy_addr().ok_or("the proxy has no address")?;
    handle.shutdown().await?;

    // No sleep here: the port must be free when the shutdown returns.
    let listener = tokio::net::TcpListener::bind(addr).await;
    assert!(
        listener.is_ok(),
        "the port {addr} is not free when the shutdown returns: {listener:?}"
    );
    Ok(())
}
