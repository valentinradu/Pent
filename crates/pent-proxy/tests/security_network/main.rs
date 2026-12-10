#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // integration test: a setup failure should abort the test loudly
//! Security tests for the network containment of pent.
//!
//! These tests drive the real `ProxyServer` on a loopback listener, with a
//! fake upstream DNS server (no internet needed). Each test asserts the
//! secure behaviour. A test that passes proves a defense; it stays as a
//! regression test. A test with `#[ignore = "OPEN VULN NET-<n>"]` keeps a
//! failing assertion that proves the vulnerability.
//!
//! A test named `inherent_*` documents a limit that the design cannot fix.
//! It asserts the current behaviour so that a later change is visible.
//!
//! The harness is here: the fake upstream DNS server, the proxy on a
//! loopback listener, and the SOCKS5 and HTTP CONNECT clients. The tests
//! are in one file for each topic.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pent_proxy::{PrivateDestinations, ProxyConfig, ProxyHandle, ProxyServer};

mod destinations;
mod dns;
mod domains;

/// A fake upstream DNS server. It records each queried name and answers A
/// queries with a configured address and TXT queries with a short string.
struct FakeUpstream {
    addr: SocketAddr,
    queried: Arc<Mutex<Vec<String>>>,
}

/// Parse the single question name (lowercase, no trailing dot) and qtype.
fn parse_question(msg: &[u8]) -> Option<(String, u16)> {
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        let label = msg.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += len;
    }
    let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
    Some((labels.join("."), qtype))
}

/// Build a DNS answer. `answer_ip` gives the A record; TXT gets "exfil".
fn build_answer(query: &[u8], qtype: u16, answer_ip: Ipv4Addr) -> Option<Vec<u8>> {
    // Find the end of the question for the echo.
    let mut pos = 12usize;
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        pos += len;
    }
    let q_end = pos + 4; // qtype + qclass
    let question = query.get(12..q_end)?;

    let mut out = Vec::new();
    out.extend_from_slice(query.get(..2)?); // ID
    out.extend_from_slice(&[0x81, 0x80]); // QR + RD + RA, NOERROR
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    let have_answer = qtype == 1 || qtype == 16;
    out.extend_from_slice(&(u16::from(have_answer)).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS + AR
    out.extend_from_slice(question);
    if qtype == 1 {
        out.extend_from_slice(&[0xC0, 0x0C]); // name pointer
        out.extend_from_slice(&1u16.to_be_bytes()); // A
        out.extend_from_slice(&1u16.to_be_bytes()); // IN
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLEN
        out.extend_from_slice(&answer_ip.octets());
    } else if qtype == 16 {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&16u16.to_be_bytes()); // TXT
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&6u16.to_be_bytes()); // RDLEN
        out.push(5);
        out.extend_from_slice(b"exfil");
    }
    Some(out)
}

fn spawn_upstream(answer_ip: Ipv4Addr) -> std::io::Result<FakeUpstream> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    let queried = Arc::new(Mutex::new(Vec::new()));
    let queried_c = Arc::clone(&queried);
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, src)) = socket.recv_from(&mut buf) else {
                return;
            };
            let msg = buf[..len].to_vec();
            let Some((name, qtype)) = parse_question(&msg) else {
                continue;
            };
            if let Ok(mut q) = queried_c.lock() {
                q.push(name);
            }
            if let Some(answer) = build_answer(&msg, qtype, answer_ip) {
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = socket.send_to(&answer, src);
            }
        }
    });
    Ok(FakeUpstream { addr, queried })
}

struct Harness {
    handle: ProxyHandle,
    proxy_addr: SocketAddr,
    upstream: FakeUpstream,
}

/// Start the proxy with a fake upstream.
///
/// Every step must work: the test proves nothing without a proxy, so a
/// failure here fails the test instead of a silent return.
async fn start(allowlist: &[&str], answer_ip: Ipv4Addr, private: PrivateDestinations) -> Harness {
    let upstream = spawn_upstream(answer_ip).expect("the fake upstream must bind on the loopback");
    let config = ProxyConfig {
        dns_bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        proxy_bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        upstream_dns: Some(vec![upstream.addr]),
        domain_allowlist: allowlist.iter().map(|s| (*s).to_string()).collect(),
        private_destinations: private,
        handshake_timeout: Duration::from_secs(3),
        tcp_connect_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let handle = ProxyServer::new(config)
        .expect("the proxy configuration is valid")
        .start()
        .await
        .expect("the proxy must start on the loopback");
    let proxy_addr = handle.proxy_addr().expect("the proxy has a TCP address");
    Harness {
        handle,
        proxy_addr,
        upstream,
    }
}

/// Perform the SOCKS5 greeting and send a CONNECT for a domain target.
/// Returns the connected stream and the SOCKS5 reply code.
fn socks5_connect_domain(
    proxy: SocketAddr,
    host: &str,
    port: u16,
) -> std::io::Result<(TcpStream, u8)> {
    let mut s = TcpStream::connect(proxy)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[0x05, 0x01, 0x00])?; // VER, 1 method, NO_AUTH
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet)?;
    let mut req = vec![
        0x05,
        0x01,
        0x00,
        0x03,
        u8::try_from(host.len()).unwrap_or(0),
    ];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply)?;
    Ok((s, reply[1]))
}

/// SOCKS5 CONNECT for an IPv4 literal target.
fn socks5_connect_ipv4(
    proxy: SocketAddr,
    ip: Ipv4Addr,
    port: u16,
) -> std::io::Result<(TcpStream, u8)> {
    let mut s = TcpStream::connect(proxy)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet)?;
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply)?;
    Ok((s, reply[1]))
}

/// Send a raw HTTP CONNECT request and return the status line.
fn http_connect(proxy: SocketAddr, target: &str) -> std::io::Result<(TcpStream, String)> {
    let mut s = TcpStream::connect(proxy)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())?;
    let mut buf = [0u8; 256];
    // A read error gives an error, not an empty status: an empty status
    // would let a timeout look like a refusal.
    let n = s.read(&mut buf)?;
    Ok((s, String::from_utf8_lossy(&buf[..n]).into_owned()))
}

/// A victim TCP server on loopback. It sends a banner to each client.
fn spawn_victim(banner: &'static [u8]) -> std::io::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(banner);
        }
    });
    Ok(addr)
}

const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34); // documentation IP

fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&[0x12, 0x34]); // ID
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        q.push(u8::try_from(label.len()).unwrap_or(0));
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}
