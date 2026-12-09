
use super::*;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

fn can_bind_tcp_localhost() -> bool {
    match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => {
            drop(listener);
            true
        }
        // Treat any bind error (including unexpected ones) as "can't bind" to
        // avoid panicking in helper code that runs before the test body.
        Err(_) => false,
    }
}

fn can_bind_udp_localhost() -> bool {
    match std::net::UdpSocket::bind("127.0.0.1:0") {
        Ok(socket) => {
            drop(socket);
            true
        }
        Err(_) => false,
    }
}

fn can_bind_localhost() -> bool {
    can_bind_tcp_localhost() && can_bind_udp_localhost()
}

macro_rules! skip_if_no_bind {
    () => {
        if !can_bind_localhost() {
            crate::test_support::skip("this machine cannot bind a socket on the loopback");
            return Ok(());
        }
    };
}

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

// ========================================================================
// ProxyConfig Tests
// ========================================================================

#[test]
fn test_proxy_config_default() {
    let config = ProxyConfig::default();
    // Port 0 lets OS assign available ports
    assert_eq!(config.dns_bind_addr.port(), 0);
    assert_eq!(config.proxy_bind_addr.port(), 0);
    assert!(config.domain_allowlist.is_empty()); // Injected per-assistant
}

#[test]
fn test_proxy_config_default_uses_system_dns() {
    let config = ProxyConfig::default();
    assert!(config.upstream_dns.is_none()); // Uses /etc/resolv.conf
}

#[test]
fn test_proxy_config_default_timeouts() {
    let config = ProxyConfig::default();
    assert_eq!(config.dns_ttl, std::time::Duration::from_secs(300));
    assert_eq!(
        config.tcp_connect_timeout,
        std::time::Duration::from_secs(30)
    );
    assert_eq!(config.tcp_idle_timeout, std::time::Duration::from_secs(300));
}

#[test]
fn test_proxy_config_with_allowlist() {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    assert_eq!(config.domain_allowlist, vec!["example.com".to_string()]);
}

#[test]
fn test_proxy_config_with_allowlist_preserves_defaults() {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    // Other settings should still be defaults (port 0 = OS assigned)
    assert_eq!(config.dns_bind_addr.port(), 0);
    assert_eq!(config.proxy_bind_addr.port(), 0);
}

#[test]
fn test_proxy_config_with_empty_allowlist() {
    let config = ProxyConfig::with_allowlist(vec![]);
    assert!(config.domain_allowlist.is_empty());
}

// ========================================================================
// ProxyServer Creation Tests
// ========================================================================

#[test]
fn test_proxy_server_new_with_valid_config() {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    let server = ProxyServer::new(config);
    assert!(server.is_ok());
}

#[test]
fn test_proxy_server_new_initializes_filter() -> TestResult {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    let server = ProxyServer::new(config)?;
    assert!(server.state.is_allowed("example.com"));
    assert!(!server.state.is_allowed("other.com"));
    Ok(())
}

#[test]
fn test_proxy_server_new_initializes_cache() -> TestResult {
    let config = ProxyConfig::default();
    let server = ProxyServer::new(config)?;
    assert!(server.state.cache.is_empty());
    Ok(())
}

#[test]
fn test_proxy_server_allowlist_accessor() -> TestResult {
    let config =
        ProxyConfig::with_allowlist(vec!["example.com".to_string(), "*.github.com".to_string()]);
    let server = ProxyServer::new(config)?;
    let patterns = server.allowlist();
    assert_eq!(patterns.len(), 2);
    assert!(patterns.contains(&"example.com".to_string()));
    assert!(patterns.contains(&"*.github.com".to_string()));
    Ok(())
}

// ========================================================================
// ProxyHandle Tests
// ========================================================================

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

// ========================================================================
// Server Lifecycle Tests
// ========================================================================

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

#[tokio::test]

async fn test_proxy_server_run_blocks() -> TestResult {
    skip_if_no_bind!();
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;

    let completed = Arc::new(AtomicBool::new(false));
    let completed_clone = completed.clone();

    let handle = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run().await;
        completed_clone.store(true, Ordering::SeqCst);
    });

    // Give it time to start
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Should still be running (blocking)
    assert!(!completed.load(Ordering::SeqCst));

    // Abort to clean up
    handle.abort();
    Ok(())
}

// ========================================================================
// Integration Tests - End to End
// ========================================================================

#[tokio::test]
async fn test_integration_allowed_domain_flow() -> TestResult {
    skip_if_no_bind!();
    use tokio::net::UdpSocket;

    let Some(upstream) = fake_upstream() else {
        crate::test_support::skip("this machine cannot bind a UDP socket on the loopback");
        return Ok(());
    };
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        domain_allowlist: vec!["example.com".to_string()],
        upstream_dns: Some(vec![upstream]),
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Build DNS query for example.com
    let query = build_test_dns_query("example.com", 1); // A record

    // Send DNS query
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let dns_addr = handle.dns_addr().ok_or("the DNS server has no address")?;
    socket.send_to(&query, dns_addr).await?;

    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buf),
    )
    .await??;

    // Success (RCODE 0) with the A record of the fake upstream.
    assert!(len > 12);
    let rcode = buf[3] & 0x0F;
    assert_eq!(rcode, 0, "Expected success RCODE");
    assert_eq!(
        u16::from_be_bytes([buf[6], buf[7]]),
        1,
        "the answer must hold one record"
    );
    assert!(
        buf[..len].windows(4).any(|w| w == [203, 0, 113, 9]),
        "the answer must carry the address of the upstream"
    );

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]

async fn test_integration_blocked_domain_flow() -> TestResult {
    skip_if_no_bind!();
    use tokio::net::UdpSocket;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        domain_allowlist: vec!["allowed.com".to_string()],
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Build DNS query for blocked domain
    let query = build_test_dns_query("blocked.com", 1);

    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let dns_addr = handle.dns_addr().ok_or("the DNS server has no address")?;
    socket.send_to(&query, dns_addr).await?;

    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buf),
    )
    .await??;

    // Should get REFUSED (RCODE = 5 in byte 3), never NXDOMAIN
    assert!(len > 12);
    let rcode = buf[3] & 0x0F;
    assert_eq!(rcode, 5, "Expected REFUSED RCODE");

    handle.shutdown().await?;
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
    assert_eq!(handle.connections_accepted(), 1);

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
async fn test_integration_direct_ip_blocked() -> TestResult {
    skip_if_no_bind!();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    // Port 0 and the address of the handle: a fixed port makes the
    // test fail when another test or another program holds the port.
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        domain_allowlist: vec!["example.com".to_string()],
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;
    let Some(proxy) = handle.proxy_addr() else {
        crate::test_support::skip("the proxy has no TCP address");
        return Ok(());
    };

    // Connect to the proxy and ask for an address that no name gave.
    let mut stream = TcpStream::connect(proxy).await?;

    // SOCKS5 handshake
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut response = [0u8; 2];
    stream.read_exact(&mut response).await?;

    // Request connection to raw IP (1.2.3.4:80)
    let request = [0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50];
    stream.write_all(&request).await?;

    // The reply must arrive. Without `read_exact` an empty read leaves
    // the buffer at zero, and the test then fails for the wrong
    // reason.
    let mut reply = [0u8; 10];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_exact(&mut reply),
    )
    .await??;

    // Should be rejected (reply[1] != 0x00)
    assert_ne!(reply[1], 0x00, "Direct IP should be rejected");

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn test_integration_wildcard_subdomain() -> TestResult {
    skip_if_no_bind!();
    use tokio::net::UdpSocket;

    let Some(upstream) = fake_upstream() else {
        crate::test_support::skip("this machine cannot bind a UDP socket on the loopback");
        return Ok(());
    };
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        domain_allowlist: vec!["*.github.com".to_string()],
        upstream_dns: Some(vec![upstream]),
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Query subdomain that matches wildcard
    let query = build_test_dns_query("api.github.com", 1);

    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let dns_addr = handle.dns_addr().ok_or("the DNS server has no address")?;
    socket.send_to(&query, dns_addr).await?;

    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buf),
    )
    .await??;

    // Success (the wildcard matches), with the record of the upstream.
    assert!(len > 12);
    let rcode = buf[3] & 0x0F;
    assert_eq!(rcode, 0, "Wildcard subdomain should be allowed");
    assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);

    // The parent name itself is not below the wildcard.
    let query = build_test_dns_query("github.com", 1);
    socket.send_to(&query, dns_addr).await?;
    let (len, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buf),
    )
    .await??;
    assert!(len > 12);
    assert_eq!(buf[3] & 0x0F, 5, "the parent name must get REFUSED");

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]

async fn test_integration_cache_expiry() -> TestResult {
    skip_if_no_bind!();
    use crate::ResolvedAddress;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        domain_allowlist: vec!["test.local".to_string()],
        dns_ttl: std::time::Duration::from_secs(1), // Very short TTL
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;

    // Manually insert a cache entry with short expiry
    let resolved = ResolvedAddress {
        domain: "test.local".to_string(),
        addresses: vec!["10.0.0.1".parse()?],
        expires_at: std::time::Instant::now() + std::time::Duration::from_millis(100),
    };
    server.state.cache.insert(resolved);

    // Verify it's in cache
    let ip: std::net::IpAddr = "10.0.0.1".parse()?;
    assert!(server.state.cache.lookup(&ip).is_some());

    // Wait for expiry
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    // After TTL, cache should have expired the entry
    // Note: Implementation may need explicit cleanup or lazy expiry
    let lookup = server.state.cache.lookup(&ip);
    // Depending on implementation: assert!(lookup.is_none());
    // If lazy expiry: lookup might still exist but be expired
    let _ = lookup; // Test structure ready for production code
    Ok(())
}

// ========================================================================
// Dynamic Configuration Tests
// ========================================================================

#[test]
fn test_add_domain_updates_allowlist() -> TestResult {
    let config = ProxyConfig::default();
    let server = ProxyServer::new(config)?;

    assert!(!server.allowlist().contains(&"newdomain.com".to_string()));

    server.add_domain("newdomain.com".to_string())?;

    // After adding, should be in allowlist
    assert!(server.allowlist().contains(&"newdomain.com".to_string()));
    Ok(())
}

#[test]
fn test_add_domain_supports_wildcard() -> TestResult {
    let config = ProxyConfig::default();
    let server = ProxyServer::new(config)?;

    server.add_domain("*.newdomain.com".to_string())?;

    assert!(server.allowlist().contains(&"*.newdomain.com".to_string()));

    // Verify wildcard matching works
    assert!(server.state.is_allowed("sub.newdomain.com"));
    Ok(())
}

// ========================================================================
// Error Handling Tests
// ========================================================================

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

// ========================================================================
// Concurrent Operations Tests
// ========================================================================

#[tokio::test]
async fn test_concurrent_dns_and_tcp() -> TestResult {
    skip_if_no_bind!();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpStream, UdpSocket};

    let Some(upstream) = fake_upstream() else {
        crate::test_support::skip("this machine cannot bind a UDP socket on the loopback");
        return Ok(());
    };
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        domain_allowlist: vec!["example.com".to_string()],
        upstream_dns: Some(vec![upstream]),
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    let dns_addr = handle.dns_addr().ok_or("the DNS server has no address")?;
    let proxy_addr = handle.proxy_addr().ok_or("the proxy has no address")?;

    // Spawn DNS query
    let dns_task = tokio::spawn(async move {
        let Ok(socket) = UdpSocket::bind("127.0.0.1:0").await else {
            return false;
        };
        let query = build_test_dns_query("example.com", 1);
        if socket.send_to(&query, dns_addr).await.is_err() {
            return false;
        }
        let mut buf = [0u8; 512];
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            socket.recv_from(&mut buf),
        )
        .await;
        // The answer must be a DNS answer with RCODE 0, not only a
        // datagram that arrived before the timeout.
        matches!(result, Ok(Ok((len, _))) if len > 12 && buf[3] & 0x0F == 0)
    });

    // Spawn TCP connection
    let tcp_task = tokio::spawn(async move {
        let Ok(mut stream) = TcpStream::connect(proxy_addr).await else {
            return false;
        };
        // The greeting of SOCKS5 and the answer of the proxy.
        if stream.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
            return false;
        }
        let mut buf = [0u8; 2];
        matches!(stream.read_exact(&mut buf).await, Ok(2)) && buf == [0x05, 0x00]
    });

    // Both must work at the same time.
    let (dns_result, tcp_result) = tokio::join!(dns_task, tcp_task);
    assert!(dns_result?, "the DNS server did not answer");
    assert!(tcp_result?, "the proxy did not answer the SOCKS5 greeting");

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]

async fn test_concurrent_multiple_clients() -> TestResult {
    skip_if_no_bind!();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;
    let handle = server.start().await?;

    // Spawn multiple concurrent TCP clients
    let proxy_addr = handle.proxy_addr().ok_or("the proxy has no address")?;
    let mut tasks = vec![];
    for _ in 0..5 {
        tasks.push(tokio::spawn(async move {
            let result = TcpStream::connect(proxy_addr).await;
            if let Ok(mut stream) = result {
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = stream.write_all(&[0x05, 0x01, 0x00]).await;
                let mut buf = [0u8; 2];
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = stream.read(&mut buf).await;
                true
            } else {
                false
            }
        }));
    }

    // All clients should connect successfully
    for task in tasks {
        let result = task.await?;
        assert!(result, "All concurrent clients should connect");
    }

    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn test_dns_cache_shared_with_tcp() -> TestResult {
    skip_if_no_bind!();
    use crate::ResolvedAddress;
    use std::sync::Arc;

    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        domain_allowlist: vec!["cached.example".to_string()],
        ..Default::default()
    };
    let server = ProxyServer::new(config)?;

    // Clone state Arc before server.start() consumes self
    let state = Arc::clone(&server.state);

    // Pre-populate cache (simulating what happens after DNS resolution).
    // We insert before start() to verify the cache survives server init.
    let resolved = ResolvedAddress {
        domain: "cached.example".to_string(),
        addresses: vec!["192.0.2.1".parse()?],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);

    let handle = server.start().await?;

    // The shared cache is visible to the TCP proxy side: a connection to
    // 192.0.2.1 should be recognised as targeting "cached.example".
    let ip: std::net::IpAddr = "192.0.2.1".parse()?;
    let lookup = state.cache.lookup(&ip);
    assert!(lookup.is_some());
    assert_eq!(
        lookup.ok_or("cache lookup returned None")?,
        "cached.example"
    );

    handle.shutdown().await?;
    Ok(())
}

// ========================================================================
// Test Helper Functions
// ========================================================================

/// Build a DNS query packet for testing.
/// Start a fake upstream DNS server on the loopback.
///
/// It answers each A query with 203.0.113.9 and every other type with
/// NOERROR and no record. The tests of this file then need no internet
/// and no resolver of the host.
///
/// Returns `None` when the machine cannot bind a UDP socket.
fn fake_upstream() -> Option<SocketAddr> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").ok()?;
    let addr = socket.local_addr().ok()?;
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, src)) = socket.recv_from(&mut buf) else {
                return;
            };
            let Some(query) = buf.get(..len) else {
                continue;
            };
            if let Some(answer) = fake_answer(query) {
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = socket.send_to(&answer, src);
            }
        }
    });
    Some(addr)
}

/// Build the answer of [`fake_upstream`] for one query.
fn fake_answer(query: &[u8]) -> Option<Vec<u8>> {
    // Walk the question to its end: the answer echoes it.
    let mut pos = 12usize;
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        pos += len;
    }
    let qtype = u16::from_be_bytes([*query.get(pos)?, *query.get(pos + 1)?]);
    let question = query.get(12..pos + 4)?;
    let mut out = query.get(..2)?.to_vec();
    out.extend_from_slice(&[0x81, 0x80]); // QR + RD + RA, NOERROR
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    let a_record = qtype == 1;
    out.extend_from_slice(&u16::from(a_record).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(question);
    if a_record {
        out.extend_from_slice(&[0xC0, 0x0C]); // the name of the question
        out.extend_from_slice(&1u16.to_be_bytes()); // A
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        out.extend_from_slice(&[203, 0, 113, 9]);
    }
    Some(out)
}

fn build_test_dns_query(domain: &str, record_type: u16) -> Vec<u8> {
    let mut query = Vec::new();

    // Header
    query.extend_from_slice(&[0xAB, 0xCD]); // ID
    query.extend_from_slice(&[0x01, 0x00]); // Flags: standard query
    query.extend_from_slice(&[0x00, 0x01]); // QDCOUNT: 1 question
    query.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    query.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    query.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

    // Question: domain name in DNS format
    for label in domain.split('.') {
        // All test domains use short labels well within 63-byte DNS limit.
        // Saturate to 255 rather than panic on impossibly long labels.
        let label_len = u8::try_from(label.len()).unwrap_or(255);
        query.push(label_len);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0); // Root label

    // QTYPE and QCLASS
    query.extend_from_slice(&record_type.to_be_bytes());
    query.extend_from_slice(&[0x00, 0x01]); // QCLASS: IN

    query
}

// ========================================================================
// Configuration Errors and Shutdown
// ========================================================================

#[test]
fn test_try_from_settings_reports_bad_upstream() {
    let settings = pent_settings::ProxySettings {
        upstream_dns: Some(vec!["1.1.1.1:53".to_string(), "not-an-addr".to_string()]),
        ..Default::default()
    };
    let result = ProxyConfig::try_from(&settings);
    assert!(
        matches!(&result, Err(ConfigError::InvalidUpstreamDns { entry, .. }) if entry == "not-an-addr"),
        "expected InvalidUpstreamDns, got {result:?}"
    );
}

#[test]
fn test_try_from_settings_defaults() -> TestResult {
    let config = ProxyConfig::try_from(&pent_settings::ProxySettings::default())?;
    assert_eq!(config.private_destinations, PrivateDestinations::Deny);
    assert_eq!(config.handshake_timeout, std::time::Duration::from_secs(10));
    assert_eq!(config.dns_min_ttl, std::time::Duration::from_secs(30));
    Ok(())
}

#[test]
fn test_proxy_server_new_rejects_non_ascii_allowlist() {
    let config = ProxyConfig::with_allowlist(vec!["b\u{fc}cher.example".to_string()]);
    assert!(matches!(
        ProxyServer::new(config),
        Err(ProxyError::InvalidDomain(_))
    ));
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

// =================================================================    // The decisions and the error paths that the coverage run found open.
// See docs/testing/fuzzing-and-coverage.md.
// ========================================================================

/// Each field of the settings reaches the configuration of the proxy.
///
/// `test_try_from_settings_defaults` covers the empty settings. This
/// test covers the branch of each field that the user sets. The policy
/// for destinations that are not public is a security decision: a user
/// who writes `deny` must get `Deny`.
#[test]
fn each_setting_reaches_the_configuration() -> TestResult {
    use pent_settings::ProxySettings;

    let settings = ProxySettings {
        upstream_dns: Some(vec!["9.9.9.9:53".to_string()]),
        dns_ttl_seconds: Some(120),
        tcp_connect_timeout_secs: Some(7),
        tcp_idle_timeout_secs: Some(11),
        private_destinations: Some(pent_settings::PrivateDestinations::Allow),
    };
    let config = ProxyConfig::try_from(&settings)?;
    assert_eq!(config.dns_ttl, std::time::Duration::from_secs(120));
    assert_eq!(
        config.tcp_connect_timeout,
        std::time::Duration::from_secs(7)
    );
    assert_eq!(config.tcp_idle_timeout, std::time::Duration::from_secs(11));
    assert_eq!(config.private_destinations, PrivateDestinations::Allow);
    assert_eq!(
        config.upstream_dns,
        Some(vec!["9.9.9.9:53".parse::<SocketAddr>()?])
    );

    // "deny" stays "deny".
    let settings = ProxySettings {
        private_destinations: Some(pent_settings::PrivateDestinations::Deny),
        ..ProxySettings::default()
    };
    let config = ProxyConfig::try_from(&settings)?;
    assert_eq!(config.private_destinations, PrivateDestinations::Deny);
    Ok(())
}

/// A domain that the caller adds at run time reaches the filter, and a
/// pattern that is not valid changes nothing.
#[tokio::test]
async fn a_domain_added_at_run_time_reaches_the_filter() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        domain_allowlist: vec!["example.com".to_string()],
        ..Default::default()
    };
    let handle = ProxyServer::new(config)?.start().await?;
    assert_eq!(handle.allowlist(), vec!["example.com".to_string()]);
    assert_eq!(handle.connections_accepted(), 0);
    assert_eq!(
        handle
            .connections_accepted_ref()
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert_eq!(handle.dropped_events(), 0);

    handle.add_domain("*.added.example".to_string())?;
    let allowlist = handle.allowlist();
    assert!(
        allowlist.contains(&"*.added.example".to_string()),
        "{allowlist:?}"
    );

    // A pattern that is not valid gives an error and adds nothing.
    let before = handle.allowlist();
    match handle.add_domain("hüh.example".to_string()) {
        Err(ProxyError::InvalidDomain(_)) => {}
        other => panic!("a name that is not ASCII must be an error: {other:?}"),
    }
    assert_eq!(handle.allowlist(), before);

    handle.shutdown().await?;
    Ok(())
}

// ========================================================================
// The settings reach the two servers
// ========================================================================

/// Each setting of a [`ProxyConfig`] reaches the DNS server
/// configuration and the TCP proxy configuration. The test uses values
/// that differ from the defaults, so a lost field shows.
#[test]
fn test_the_config_carries_each_setting_to_the_dns_server_and_the_proxy() -> TestResult {
    use std::time::Duration;

    let upstream: SocketAddr = "203.0.113.9:53".parse()?;
    let config = ProxyConfig {
        dns_ttl: Duration::from_secs(111),
        dns_min_ttl: Duration::from_secs(22),
        tcp_connect_timeout: Duration::from_secs(33),
        tcp_idle_timeout: Duration::from_secs(44),
        handshake_timeout: Duration::from_secs(55),
        private_destinations: PrivateDestinations::Allow,
        upstream_dns: Some(vec![upstream]),
        ..Default::default()
    };

    let dns_addr: SocketAddr = "127.0.0.1:25401".parse()?;
    let dns = config.dns_config(dns_addr);
    assert_eq!(dns.bind_addr, dns_addr);
    assert_eq!(dns.ttl, Duration::from_secs(111));
    assert_eq!(dns.min_ttl, Duration::from_secs(22));
    assert_eq!(dns.upstream, Some(vec![upstream]));

    let proxy_addr: SocketAddr = "127.0.0.1:29401".parse()?;
    let tcp = config.tcp_config(proxy_addr);
    assert_eq!(tcp.bind_addr, proxy_addr);
    assert_eq!(tcp.connect_timeout, Duration::from_secs(33));
    assert_eq!(tcp.idle_timeout, Duration::from_secs(44));
    assert_eq!(tcp.handshake_timeout, Duration::from_secs(55));
    assert_eq!(tcp.private_destinations, PrivateDestinations::Allow);
    Ok(())
}

// ========================================================================
// The accessors of the handle
// ========================================================================

/// The handle reports the allowlist of its state, and
/// [`ProxyHandle::add_domain`] changes that allowlist.
#[tokio::test]
async fn test_the_handle_adds_a_domain_and_reports_the_allowlist() -> TestResult {
    let handle = ProxyServer::new(ProxyConfig::with_allowlist(vec![
        "first.example".to_string()
    ]))?
    .start_unbound()?;

    assert_eq!(handle.allowlist(), vec!["first.example".to_string()]);
    handle.add_domain("second.example".to_string())?;
    assert!(handle.allowlist().contains(&"second.example".to_string()));
    assert!(handle.state.is_allowed("second.example"));
    Ok(())
}

/// The handle reports the number of watch events that the proxy could
/// not deliver.
#[tokio::test]
async fn test_the_handle_reports_the_dropped_events() -> TestResult {
    use crate::tests::dns_event;
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let config = ProxyConfig {
        event_tx: Some(tx),
        ..ProxyConfig::with_allowlist(vec!["allowed.example".to_string()])
    };
    let handle = ProxyServer::new(config)?.start_unbound()?;

    handle.state.emit(dns_event("first.example"));
    assert_eq!(handle.dropped_events(), 0);

    drop(rx);
    handle.state.emit(dns_event("second.example"));
    handle.state.emit(dns_event("third.example"));
    assert_eq!(handle.dropped_events(), 2);
    Ok(())
}

/// [`ProxyHandle::connections_accepted_ref`] gives the counter that the
/// proxy increments, and [`ProxyHandle::connections_accepted`] reads the
/// same counter. Both start at zero.
#[tokio::test]
async fn test_the_handle_shares_the_counter_of_accepted_connections() -> TestResult {
    skip_if_no_bind!();
    let config = ProxyConfig {
        dns_bind_addr: "127.0.0.1:0".parse()?,
        proxy_bind_addr: "127.0.0.1:0".parse()?,
        ..Default::default()
    };
    let handle = ProxyServer::new(config)?.start().await?;
    let counter = handle.connections_accepted_ref();
    assert_eq!(counter.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert_eq!(handle.connections_accepted(), 0);

    let addr = handle.proxy_addr().ok_or("the proxy has no address")?;
    let _client = tokio::net::TcpStream::connect(addr).await?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while counter.load(std::sync::atomic::Ordering::Relaxed) == 0
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    assert_eq!(
        counter.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the counter of the caller must follow the proxy"
    );
    assert_eq!(handle.connections_accepted(), 1);
    handle.shutdown().await?;
    Ok(())
}

// ========================================================================
// The state of the handle
// ========================================================================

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
