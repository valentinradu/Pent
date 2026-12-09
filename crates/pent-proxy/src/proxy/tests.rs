
use super::*;
use std::num::NonZeroU16;

async fn tcp_listener_or_skip(addr: &str) -> Option<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => Some(listener),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
            None
        }
        Err(err) => panic!("Failed to bind TCP listener for test: {err}"),
    }
}

/// Return true if the proxy still speaks SOCKS5 on `addr`.
///
/// The tests that send odd traffic use this to prove that the proxy
/// survives it. Without this check such a test asserts nothing.
async fn proxy_answers_greeting(addr: std::net::SocketAddr) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(Ok(mut stream)) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    else {
        return false;
    };
    // The greeting of SOCKS5: version 5, one method, "no authentication".
    if stream.write_all(&[0x05, 0x01, 0x00]).await.is_err() {
        return false;
    }
    let mut answer = [0u8; 2];
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_exact(&mut answer),
    )
    .await;
    matches!(read, Ok(Ok(2))) && answer == [0x05, 0x00]
}

/// Get a free port by binding to port 0.
async fn get_free_port() -> Option<SocketAddr> {
    let listener = tcp_listener_or_skip("127.0.0.1:0").await?;
    Some(listener.local_addr().unwrap())
}

/// Perform a SOCKS5 handshake with the proxy, requesting a tunnel to `dest`.
///
/// After this returns, the stream is tunnelled to `dest` and application
/// data can flow freely in both directions.
/// The time that a test waits for data from the proxy.
const REPLY_LIMIT: Duration = Duration::from_secs(5);

/// Read exactly `buf.len()` bytes, with a time limit.
///
/// A test that waits for a reply that the proxy does not send must
/// fail. Without the limit the whole test binary stops.
async fn read_exact_in_time<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) {
    match tokio::time::timeout(REPLY_LIMIT, stream.read_exact(buf)).await {
        Ok(Ok(n)) => assert_eq!(n, buf.len(), "the proxy sent too few bytes"),
        Ok(Err(e)) => panic!("the read from the proxy failed: {e}"),
        Err(_) => panic!("the proxy sent no reply in {REPLY_LIMIT:?}"),
    }
}

/// Read one block of data, with a time limit. Returns the number of
/// bytes; zero is the end of the data.
async fn read_in_time<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut [u8]) -> usize {
    match tokio::time::timeout(REPLY_LIMIT, stream.read(buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => panic!("the read from the proxy failed: {e}"),
        Err(_) => panic!("the proxy sent nothing in {REPLY_LIMIT:?}"),
    }
}

/// Read until the end of the data, with a time limit.
async fn read_to_end_in_time<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) {
    match tokio::time::timeout(REPLY_LIMIT, stream.read_to_end(buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => panic!("the read from the proxy failed: {e}"),
        Err(_) => panic!("the proxy did not close the connection in {REPLY_LIMIT:?}"),
    }
}

async fn socks5_connect(stream: &mut tokio::net::TcpStream, dest: std::net::SocketAddr) {
    use tokio::io::AsyncWriteExt;

    // Greeting: SOCKS5, one method, no-auth
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();

    let mut resp = [0u8; 2];
    read_exact_in_time(stream, &mut resp).await;
    assert_eq!(resp, [0x05, 0x00], "Expected NO_AUTH method selected");

    // CONNECT request
    let mut req = match dest.ip() {
        std::net::IpAddr::V4(ip) => {
            let mut r = vec![0x05, 0x01, 0x00, 0x01];
            r.extend_from_slice(&ip.octets());
            r
        }
        std::net::IpAddr::V6(ip) => {
            let mut r = vec![0x05, 0x01, 0x00, 0x04];
            r.extend_from_slice(&ip.octets());
            r
        }
    };
    req.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();

    // Read reply header
    let mut header = [0u8; 4];
    read_exact_in_time(stream, &mut header).await;
    assert_eq!(header[0], 0x05, "Expected SOCKS5 version in reply");
    assert_eq!(header[1], 0x00, "Expected SUCCEEDED reply");

    // Consume bound address
    let remaining = match header[3] {
        0x01 => 4 + 2,  // IPv4 + port
        0x04 => 16 + 2, // IPv6 + port
        t => panic!("Unexpected ATYP in CONNECT reply: {t}"),
    };
    let mut buf = vec![0u8; remaining];
    read_exact_in_time(stream, &mut buf).await;
}

/// Parse a SOCKS5 request from a byte slice.
async fn parse_request(data: &[u8]) -> Result<SocketAddr> {
    let mut reader = data;
    match read_socks5_request(&mut reader).await {
        Ok(Socks5Request {
            cmd: socks5::CMD_CONNECT,
            target: Target::Ip(addr),
        }) => Ok(addr),
        Ok(other) => Err(ProxyError::Internal(format!(
            "unexpected request {other:?}"
        ))),
        Err(e) => Err(e.error),
    }
}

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
// SOCKS5 Constants Tests
// ========================================================================

#[test]
fn test_socks5_constants_valid() {
    assert_eq!(socks5::SUCCEEDED, 0x00);
    assert_eq!(socks5::GENERAL_FAILURE, 0x01);
    assert_eq!(socks5::CONNECTION_NOT_ALLOWED, 0x02);
    assert_eq!(socks5::NETWORK_UNREACHABLE, 0x03);
    assert_eq!(socks5::HOST_UNREACHABLE, 0x04);
    assert_eq!(socks5::CONNECTION_REFUSED, 0x05);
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
// The decider of a domain that the allowlist does not hold
// ========================================================================

/// A decider that gives one decision and keeps each name and deadline
/// that it got.
#[derive(Debug)]
struct FixedDecider {
    decision: crate::DomainVerdict,
    known: Option<crate::DomainVerdict>,
    asked: std::sync::Mutex<Vec<(String, Duration)>>,
}

impl FixedDecider {
    fn new(decision: crate::DomainVerdict) -> Arc<Self> {
        Arc::new(Self {
            decision,
            known: None,
            asked: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn knowing(known: crate::DomainVerdict) -> Arc<Self> {
        Arc::new(Self {
            decision: crate::DomainVerdict::Deny,
            known: Some(known),
            asked: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<(String, Duration)> {
        self.asked.lock().unwrap().clone()
    }
}

impl crate::DomainDecider for FixedDecider {
    fn known(&self, _name: &pent_rules::DomainName) -> Option<crate::DomainVerdict> {
        self.known
    }

    fn decide<'a>(
        &'a self,
        name: &'a pent_rules::DomainName,
        deadline: Duration,
    ) -> crate::DecisionFuture<'a> {
        self.asked
            .lock()
            .unwrap()
            .push((name.to_string(), deadline));
        Box::pin(std::future::ready(self.decision))
    }
}

fn decided_proxy(allowlist: &[&str], decider: &Arc<FixedDecider>) -> TcpProxy {
    let decider: Arc<dyn crate::DomainDecider> = Arc::clone(decider) as _;
    let state = crate::SharedState::new(allowlist.iter().map(|s| (*s).to_string()).collect())
        .with_decider(Some(decider));
    TcpProxy::new(TcpProxyConfig::default(), Arc::new(state)).unwrap()
}

fn domain_target(host: &str) -> Target {
    Target::Domain {
        host: host.to_string(),
        port: 443,
    }
}

#[tokio::test]
async fn a_name_off_the_allowlist_waits_for_the_decider() {
    use crate::DomainVerdict as Decision;
    // `.invalid` never resolves, so a name that the policy permits
    // ends with a DNS error, and a refused name with `DomainBlocked`.
    let target = domain_target("new.invalid");
    let deny = FixedDecider::new(Decision::Deny);
    let proxy = decided_proxy(&[], &deny);
    let mut record = ConnectRecord::new(&proxy.state, Protocol::Socks5, &target);
    let result = proxy.check_target(&target, &mut record).await;
    record.discard();
    assert!(
        matches!(result, Err(ProxyError::DomainBlocked { .. })),
        "{result:?}"
    );
    assert_eq!(
        deny.asked(),
        vec![("new.invalid".to_string(), pent_rules::PROXY_DEADLINE)]
    );

    let allow = FixedDecider::new(Decision::Allow);
    let proxy = decided_proxy(&[], &allow);
    let mut record = ConnectRecord::new(&proxy.state, Protocol::Socks5, &target);
    let result = proxy.check_target(&target, &mut record).await;
    record.discard();
    assert!(
        matches!(result, Err(ProxyError::DnsResolution { .. })),
        "{result:?}"
    );
    assert_eq!(allow.asked().len(), 1);
}

#[tokio::test]
async fn the_allowlist_does_not_ask() {
    use crate::DomainVerdict as Decision;
    let target = domain_target("listed.invalid");
    let decider = FixedDecider::new(Decision::Deny);
    let proxy = decided_proxy(&["listed.invalid"], &decider);
    let mut record = ConnectRecord::new(&proxy.state, Protocol::Socks5, &target);
    let result = proxy.check_target(&target, &mut record).await;
    record.discard();
    assert!(
        matches!(result, Err(ProxyError::DnsResolution { .. })),
        "{result:?}"
    );
    assert!(decider.asked().is_empty());
}

/// A TLS SNI name never waits for a question: the tunnel is open, and
/// the client waits. The name of the request, or a name that DNS
/// resolved to the address, has its decision. Another name needs the
/// list or a decision that the chain knows.
#[tokio::test]
async fn a_sni_name_never_waits_for_a_question() {
    use crate::inspect::tests::client_hello;
    use crate::DomainVerdict as Decision;
    let target = domain_target("a.example");
    let same = client_hello(Some("a.example"));
    let other = client_hello(Some("b.example"));
    // A decider that would allow on a question.
    let decider = FixedDecider::new(Decision::Allow);
    let proxy = decided_proxy(&[], &decider);
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &same)
        .await
        .is_ok());
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &other)
        .await
        .is_err());
    assert!(decider.asked().is_empty(), "a SNI name asked");

    // A known answer for the other name permits it.
    let knowing = FixedDecider::knowing(Decision::Allow);
    let proxy = decided_proxy(&[], &knowing);
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &other)
        .await
        .is_ok());

    // An address whose name DNS resolved: the same name is decided.
    let proxy = decided_proxy(&[], &decider);
    let ip: std::net::IpAddr = "93.184.216.34".parse().unwrap();
    proxy.state.insert_resolved(crate::ResolvedAddress {
        domain: "b.example".to_string(),
        addresses: vec![ip],
        expires_at: std::time::Instant::now() + Duration::from_secs(60),
    });
    let by_ip = Target::Ip(SocketAddr::new(ip, 443));
    assert!(proxy
        .check_requested_host(&by_ip, Inspect::Tls, &other)
        .await
        .is_ok());
    assert!(proxy
        .check_requested_host(&by_ip, Inspect::Tls, &same)
        .await
        .is_err());
    assert!(decider.asked().is_empty());
}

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

// ========================================================================
// SOCKS5 Protocol Tests
// ========================================================================

#[tokio::test]
async fn test_socks5_request_parsing_ipv4() {
    // SOCKS5 CONNECT request: VER=5, CMD=1, RSV=0, ATYP=1 (IPv4), IP, PORT
    let request = [0x05, 0x01, 0x00, 0x01, 192, 168, 1, 1, 0x00, 0x50]; // 192.168.1.1:80
    let addr = parse_request(&request).await.unwrap();

    assert_eq!(addr.ip().to_string(), "192.168.1.1");
    assert_eq!(addr.port(), 80);
}

#[tokio::test]
async fn test_socks5_request_parsing_ipv6() {
    // SOCKS5 CONNECT request with IPv6: ATYP=4
    let mut request = vec![0x05, 0x01, 0x00, 0x04];
    // ::1 in 16 bytes
    request.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    request.extend_from_slice(&[0x01, 0xBB]); // Port 443

    let addr = parse_request(&request).await.unwrap();
    assert!(addr.ip().is_ipv6());
    assert_eq!(addr.port(), 443);
}

#[tokio::test]
async fn test_socks5_request_parsing_domain() {
    // SOCKS5 CONNECT request with domain: ATYP=3
    let mut request = vec![0x05, 0x01, 0x00, 0x03];
    let domain = b"example.com";
    #[allow(clippy::cast_possible_truncation)]
    request.push(domain.len() as u8);
    request.extend_from_slice(domain);
    request.extend_from_slice(&[0x01, 0xBB]); // Port 443

    // The parser gives the host name as the client sent it. The proxy
    // resolves the name later, after the allowlist permits it.
    let mut reader = request.as_slice();
    let parsed = read_socks5_request(&mut reader).await;
    let Ok(parsed) = parsed else {
        panic!("the parser must accept a request with a domain");
    };
    assert_eq!(parsed.cmd, socks5::CMD_CONNECT);
    assert_eq!(
        parsed.target,
        Target::Domain {
            host: "example.com".to_string(),
            port: 443,
        }
    );
}

#[tokio::test]
async fn test_socks5_request_parsing_invalid_version() {
    // SOCKS4 request (version 4 instead of 5)
    let request = [0x04, 0x01, 0x00, 0x50, 192, 168, 1, 1, 0x00];
    let result = parse_request(&request).await;

    assert!(result.is_err());
}

#[tokio::test]
async fn test_socks5_request_parsing_unsupported_command() {
    // SOCKS5 BIND request (CMD=2) - not supported
    let request = [0x05, 0x02, 0x00, 0x01, 192, 168, 1, 1, 0x00, 0x50];
    let result = parse_request(&request).await;

    assert!(result.is_err());
}

#[tokio::test]
async fn test_socks5_request_parsing_truncated() {
    // Truncated request (missing port)
    let request = [0x05, 0x01, 0x00, 0x01, 192, 168, 1, 1];
    let result = parse_request(&request).await;

    assert!(result.is_err());
}

#[test]

fn test_socks5_response_success() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec![]));
    let _proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();

    let bound_addr: SocketAddr = "127.0.0.1:12345".parse().unwrap();
    let response = build_socks5_response(bound_addr);

    // Check SOCKS5 response format
    assert_eq!(response[0], 0x05); // VER
    assert_eq!(response[1], socks5::SUCCEEDED); // REP = success
    assert_eq!(response[2], 0x00); // RSV
    assert_eq!(response[3], 0x01); // ATYP = IPv4
    assert_eq!(response.len(), 10); // Fixed size for IPv4
}

#[test]

fn test_socks5_response_error_codes() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec![]));
    let _proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();

    let response = build_socks5_error(socks5::CONNECTION_REFUSED);
    assert_eq!(response[0], 0x05); // VER
    assert_eq!(response[1], socks5::CONNECTION_REFUSED); // REP

    let response = build_socks5_error(socks5::HOST_UNREACHABLE);
    assert_eq!(response[1], socks5::HOST_UNREACHABLE);

    let response = build_socks5_error(socks5::COMMAND_NOT_SUPPORTED);
    assert_eq!(response[1], socks5::COMMAND_NOT_SUPPORTED);
}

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

// ========================================================================
// Hardening Tests
// ========================================================================

/// Start a proxy on a free port. Returns `None` if the test cannot bind.
async fn start_proxy(
    state: Arc<crate::SharedState>,
    config: TcpProxyConfig,
) -> Option<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
    let listener = tcp_listener_or_skip("127.0.0.1:0").await?;
    let addr = listener.local_addr().unwrap();
    let proxy = TcpProxy::new(config, state).unwrap();
    let handle = tokio::spawn(async move { proxy.run_on(listener).await });
    Some((addr, handle))
}

fn cache(state: &crate::SharedState, domain: &str, ip: IpAddr) {
    state.cache.insert(crate::ResolvedAddress {
        domain: domain.to_string(),
        addresses: vec![ip],
        expires_at: std::time::Instant::now() + Duration::from_secs(300),
    });
}

/// Send a SOCKS5 greeting and a raw request, and return the reply code.
async fn socks5_reply_code(proxy: SocketAddr, request: &[u8]) -> u8 {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await.unwrap();
    client.write_all(request).await.unwrap();
    let mut reply = [0u8; 10];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply[1]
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

#[tokio::test]
async fn test_socks5_bind_and_udp_associate_rejected() {
    let (state, _rx) = watched_state(&["example.com"]);
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };

    // BIND on the domain path.
    let mut bind = vec![0x05, 0x02, 0x00, 0x03, 11];
    bind.extend_from_slice(b"example.com");
    bind.extend_from_slice(&443u16.to_be_bytes());
    assert_eq!(
        socks5_reply_code(proxy, &bind).await,
        socks5::COMMAND_NOT_SUPPORTED
    );

    // UDP ASSOCIATE on the IP path.
    let udp = [0x05, 0x03, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x35];
    assert_eq!(
        socks5_reply_code(proxy, &udp).await,
        socks5::COMMAND_NOT_SUPPORTED
    );

    // An unknown address type.
    let bad_atyp = [0x05, 0x01, 0x00, 0x09, 0, 0];
    assert_eq!(
        socks5_reply_code(proxy, &bad_atyp).await,
        socks5::ADDRESS_TYPE_NOT_SUPPORTED
    );
    handle.abort();
}

#[tokio::test]
async fn test_socks5_no_acceptable_method() {
    let (state, _rx) = watched_state(&[]);
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };
    let mut client = TcpStream::connect(proxy).await.unwrap();
    // Offer only username/password authentication (0x02).
    client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0x05, 0xFF]);
    handle.abort();
}

#[tokio::test]
async fn test_read_socks5_request_from_split_reads() {
    // The request arrives in many small pieces.
    let mut request = vec![0x05, 0x01, 0x00, 0x03, 11];
    request.extend_from_slice(b"example.com");
    request.extend_from_slice(&443u16.to_be_bytes());

    let (mut writer, mut reader) = tokio::io::duplex(8);
    let bytes = request.clone();
    let feeder = tokio::spawn(async move {
        for byte in bytes {
            writer.write_all(&[byte]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        writer
    });
    let Ok(parsed) = read_socks5_request(&mut reader).await else {
        panic!("split request did not parse");
    };
    assert_eq!(
        parsed,
        Socks5Request {
            cmd: socks5::CMD_CONNECT,
            target: Target::Domain {
                host: "example.com".to_string(),
                port: 443
            },
        }
    );
    drop(feeder.await.unwrap());
}

// A relay test needs more than one thread: a mutant that makes `pump`
// loop without end must fail the test, not stop the whole test binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_split_socks5_request_through_proxy() {
    let Some(listener) = tcp_listener_or_skip("127.0.0.1:0").await else {
        return;
    };
    let dest = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(&buf).await.unwrap();
    });

    let (state, _rx) = watched_state(&["test.local"]);
    cache(&state, "test.local", dest.ip());
    let config = TcpProxyConfig {
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };

    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.set_nodelay(true).unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    read_exact_in_time(&mut client, &mut greeting).await;

    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(ip) = dest.ip() {
        request.extend_from_slice(&ip.octets());
    }
    request.extend_from_slice(&dest.port().to_be_bytes());
    for byte in request {
        client.write_all(&[byte]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut reply = [0u8; 10];
    read_exact_in_time(&mut client, &mut reply).await;
    assert_eq!(reply[1], socks5::SUCCEEDED);

    client.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    read_exact_in_time(&mut client, &mut echo).await;
    assert_eq!(&echo, b"ping");

    handle.abort();
    server.await.unwrap();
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

#[tokio::test]
async fn test_non_ascii_socks5_domain_rejected() {
    // The Kelvin sign lowercases to "k" with Unicode rules.
    let (state, mut rx) = watched_state(&["kelvin.com"]);
    let Some((proxy, handle)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };
    let name = "\u{212a}elvin.com".as_bytes();
    let mut request = vec![0x05, 0x01, 0x00, 0x03, u8::try_from(name.len()).unwrap()];
    request.extend_from_slice(name);
    request.extend_from_slice(&443u16.to_be_bytes());
    assert_eq!(
        socks5_reply_code(proxy, &request).await,
        socks5::CONNECTION_NOT_ALLOWED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            &"\u{212a}elvin.com".to_ascii_lowercase(),
            443,
            NetProtocol::Socks5,
            Outcome::Denied
        )
    );
    handle.abort();
}

#[tokio::test]
async fn test_check_requested_host_sni() {
    use crate::inspect::tests::client_hello;
    let (state, _rx) = watched_state(&["allowed.com", "cdn.allowed.com"]);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let target = Target::Ip("93.184.216.34:443".parse().unwrap());

    let ok = client_hello(Some("cdn.allowed.com"));
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &ok)
        .await
        .is_ok());

    // No SNI (for example ECH): only the IP-cache check applies.
    let none = client_hello(None);
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &none)
        .await
        .is_ok());

    // Domain fronting: an allowed IP with a SNI that is not allowed.
    let fronted = client_hello(Some("evil.example"));
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &fronted)
        .await
        .is_err());
}

#[tokio::test]
async fn test_check_requested_host_http() {
    let (state, _rx) = watched_state(&["allowed.com"]);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let target = Target::Ip("93.184.216.34:80".parse().unwrap());
    let ok = b"GET / HTTP/1.1\r\nHost: Allowed.com\r\n\r\n";
    let bad = b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n";
    assert!(proxy
        .check_requested_host(&target, Inspect::Http, ok)
        .await
        .is_ok());
    assert!(proxy
        .check_requested_host(&target, Inspect::Http, bad)
        .await
        .is_err());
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

/// A state with a watch event channel.
fn watched_state(
    allowlist: &[&str],
) -> (
    Arc<crate::SharedState>,
    tokio::sync::mpsc::UnboundedReceiver<WatchEvent>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let state = crate::SharedState::new(allowlist.iter().map(|s| (*s).to_string()).collect())
        .with_event_tx(Some(tx));
    (Arc::new(state), rx)
}

/// A proxy configuration that permits private destinations, so that the
/// tests can use a local listener as the destination.
fn private_allowed() -> TcpProxyConfig {
    TcpProxyConfig {
        private_destinations: PrivateDestinations::Allow,
        ..Default::default()
    }
}

/// Start a local destination that accepts connections and keeps them
/// open. Returns `None` if the test cannot bind.
async fn local_destination() -> Option<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = tcp_listener_or_skip("127.0.0.1:0").await?;
    let addr = listener.local_addr().ok()?;
    let handle = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            open.push(stream);
        }
    });
    Some((addr, handle))
}

/// True if the system resolver resolves "localhost" without the network.
async fn localhost_resolves() -> bool {
    tokio::net::lookup_host(("localhost", 0))
        .await
        .is_ok_and(|mut addrs| addrs.next().is_some())
}

/// A SOCKS5 CONNECT request for a domain (ATYP=3).
fn socks5_domain_request(host: &str, port: u16) -> Vec<u8> {
    let mut request = vec![0x05, 0x01, 0x00, 0x03, u8::try_from(host.len()).unwrap()];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

/// A SOCKS5 CONNECT request for an IPv4 address.
fn socks5_ipv4_request(addr: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = addr.ip() else {
        panic!("the test needs an IPv4 address");
    };
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&addr.port().to_be_bytes());
    request
}

/// Send an HTTP CONNECT request and return the status line.
async fn http_connect_status(proxy: SocketAddr, authority: &str) -> String {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(format!("CONNECT {authority} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Wait for the next watch event.
async fn next_event(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>) -> WatchEvent {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("no watch event in time")
        .expect("the watch channel closed")
}

fn connect_event(host: &str, port: u16, protocol: NetProtocol, outcome: Outcome) -> WatchEvent {
    WatchEvent::Connect {
        host: host.to_string(),
        port,
        protocol,
        outcome,
    }
}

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

/// The program reaches a port on the loopback of the host only when the
/// port is in the list, by address and by the name `localhost` in any
/// case, with the default settings. The domain allowlist does not need
/// the name `localhost`.
#[tokio::test]
async fn test_enforce_allows_only_the_listed_loopback_ports() {
    let Some((dest, _server)) = local_destination().await else {
        return;
    };
    let Some(port) = NonZeroU16::new(dest.port()) else {
        return;
    };
    let (state, mut rx) = watched_state(&[]);
    let config = TcpProxyConfig {
        localhost_ports: LocalhostPorts::new([port]),
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::SUCCEEDED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );
    let status = http_connect_status(proxy, &format!("localhost:{}", dest.port())).await;
    assert!(status.contains("200"), "{status}");
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "localhost",
            dest.port(),
            NetProtocol::HttpConnect,
            Outcome::Allowed
        )
    );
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

    // Another port on the loopback stays closed, and the event carries
    // the port.
    let other = SocketAddr::new(dest.ip(), dest.port().wrapping_add(1).max(1));
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(other)).await,
        socks5::CONNECTION_NOT_ALLOWED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
            other.port(),
            NetProtocol::Socks5,
            Outcome::Denied
        )
    );
    handle.abort();
}

/// A port in the list opens only a target that names the loopback
/// itself. A domain that resolves to the loopback (DNS rebinding) and
/// the NAT64 form of a loopback address go through the other checks.
#[test]
fn test_only_a_loopback_name_or_address_gets_the_port_rule() {
    let port = NonZeroU16::MIN.saturating_add(5431);
    let (state, _rx) = watched_state(&["rebound.example"]);
    let config = TcpProxyConfig {
        localhost_ports: LocalhostPorts::new([port]),
        ..Default::default()
    };
    let proxy = TcpProxy::new(config, state).unwrap();
    let domain = |host: &str, port: u16| Target::Domain {
        host: host.to_string(),
        port,
    };
    let ip = |text: &str| Target::Ip(text.parse().unwrap());
    let open = |proxy: &TcpProxy, target: &Target| {
        matches!(proxy.local_grant(target), LocalTarget::Open(_))
    };
    let other =
        |proxy: &TcpProxy, target: &Target| matches!(proxy.local_grant(target), LocalTarget::Other);
    let refused = |proxy: &TcpProxy, target: &Target| {
        matches!(proxy.local_grant(target), LocalTarget::Refused(_))
    };
    for target in [
        domain("localhost", 5432),
        domain("LOCALHOST.", 5432),
        domain("api.localhost", 5432),
        ip("127.0.0.1:5432"),
        ip("127.1.2.3:5432"),
        ip("[::1]:5432"),
        ip("[::ffff:127.0.0.1]:5432"),
    ] {
        assert!(open(&proxy, &target), "{target}");
    }
    // Not the loopback: the other checks decide.
    for target in [
        domain("rebound.example", 5432),
        domain("localhost.example", 5432),
        ip("10.0.0.1:5432"),
        ip("[64:ff9b::7f00:1]:5432"),
    ] {
        assert!(other(&proxy, &target), "{target}");
    }
    // The loopback, but a port that the list does not have.
    for target in [domain("localhost", 5433), ip("127.0.0.1:5433")] {
        assert!(refused(&proxy, &target), "{target}");
    }

    // With `private_destinations = "allow"`, the settings still decide
    // a port that the list does not have, as before the port rules.
    let (state, _rx) = watched_state(&["localhost"]);
    let allow = TcpProxy::new(private_allowed(), state).unwrap();
    assert!(other(&allow, &domain("localhost", 5433)));
}

/// The proxy never connects to its own listener, also when the list
/// names its port. A control port of the guard list that the list
/// names is open, as each other listed port; an unlisted one is not.
#[test]
fn test_the_list_opens_each_listed_port_but_the_own_ports() {
    let (state, _rx) = watched_state(&[]);
    let listed = [4321, 5353, 5432, 2375]
        .into_iter()
        .filter_map(NonZeroU16::new)
        .collect();
    let config = TcpProxyConfig {
        bind_addr: "127.0.0.1:4321".parse().unwrap(),
        own_ports: vec![5353],
        localhost_ports: listed,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config, state).unwrap();
    let at = |port: u16| Target::Ip(SocketAddr::from(([127, 0, 0, 1], port)));
    // The listener of the proxy and the DNS server of pent.
    for port in [4321, 5353] {
        assert!(
            matches!(proxy.local_grant(&at(port)), LocalTarget::Own(_)),
            "{port}"
        );
    }
    for port in [2375, 5432] {
        assert!(
            matches!(proxy.local_grant(&at(port)), LocalTarget::Open(_)),
            "{port}"
        );
    }
    for port in [2376, 9222, 5433] {
        assert!(
            matches!(proxy.local_grant(&at(port)), LocalTarget::Refused(_)),
            "{port}"
        );
    }
}

/// A request for a listener of pent gives no watch event, also when
/// the list names its port: no rule can open such a port, so no
/// question must propose it.
#[tokio::test]
async fn test_a_request_for_a_listener_of_pent_gives_no_event() {
    let (state, mut rx) = watched_state(&[]);
    let config = TcpProxyConfig {
        own_ports: vec![9],
        localhost_ports: NonZeroU16::new(9).into_iter().collect(),
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };
    let own: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(own)).await,
        socks5::CONNECTION_NOT_ALLOWED
    );
    let event = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(event.is_err(), "the proxy sent an event: {event:?}");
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
async fn test_ip_path_event_names_a_loopback_address() {
    let Some((dest, _server)) = local_destination().await else {
        return;
    };
    let (state, mut rx) = watched_state(&[]);
    let config = TcpProxyConfig {
        localhost_ports: NonZeroU16::new(dest.port()).into_iter().collect(),
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(Arc::clone(&state), config).await else {
        return;
    };

    // No cache entry: the event names the IP address.
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::SUCCEEDED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );

    // A cache entry for a loopback address: the event still names the
    // address. The port rule of the loopback applies to it, not the
    // domain. `test_enforce_ip_path_denied_event_uses_cache_domain`
    // checks the name from the cache.
    cache(&state, "api.example", dest.ip());
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::SUCCEEDED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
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

/// A name below `localhost` from the SNI or the `Host` header of a
/// connection to a public address does not name the event: the address
/// does. A loopback address may keep the name.
#[test]
fn a_peeked_localhost_name_never_names_a_public_address() {
    let (state, _rx) = watched_state(&["allowed.com"]);
    let public = Target::Ip("203.0.113.5:443".parse().unwrap());
    let mut record = ConnectRecord::new(&state, Protocol::Socks5, &public);
    record.peeked = Some("x.localhost".to_string());
    assert_eq!(record.host(), "203.0.113.5");
    record.peeked = Some("localhost".to_string());
    assert_eq!(record.host(), "203.0.113.5");
    record.peeked = Some("api.example".to_string());
    assert_eq!(record.host(), "api.example");
    // A localhost name does not hide the name of the cache.
    record.peeked = Some("x.localhost".to_string());
    record.cached = Some("api.example.com".to_string());
    assert_eq!(record.host(), "api.example.com");
    record.discard();
    let local = Target::Ip("127.0.0.1:5432".parse().unwrap());
    let mut record = ConnectRecord::new(&state, Protocol::Socks5, &local);
    record.peeked = Some("db.localhost".to_string());
    assert_eq!(record.host(), "db.localhost");
    record.discard();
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
