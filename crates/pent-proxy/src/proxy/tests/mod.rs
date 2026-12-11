//! The unit tests of the TCP proxy, with one file for each topic. This
//! file holds the helpers that the topics share.

use super::check::LocalTarget;
use super::handshake::{Protocol, Target};
use super::http::{forward_head, parse_http_connect_target, parse_http_forward_target};
use super::record::ConnectRecord;
use super::relay::{pump, relay_streams, Activity, RelayEnd};
use super::socks5::{
    build_socks5_error, build_socks5_response, read_socks5_request, Socks5Request,
};
use super::*;
use pent_rules::{NetProtocol, WatchEvent};
use std::net::IpAddr;
use std::num::NonZeroU16;
use tokio::io::{AsyncRead, AsyncReadExt};

mod destination;
mod edge_cases;
mod events;
mod http;
mod lifecycle;
mod loopback;
mod policy;
mod relay;
mod socks;
mod wait;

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
