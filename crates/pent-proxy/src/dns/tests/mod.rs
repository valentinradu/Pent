//! The unit tests of the DNS server, with one file for each topic. This
//! file holds the helpers that the topics share: the fake upstream server,
//! the builder of a test query and the readers of a response.

use super::config::*;
use super::upstream::*;
use super::wire::*;
use super::*;
use std::net::{IpAddr, Ipv6Addr};

mod config;
mod events;
mod forward;
mod policy;
mod protocol;
mod serve;
mod upstream;
mod wait;
mod wire;

async fn udp_bind_or_skip(addr: &str) -> Option<tokio::net::UdpSocket> {
    match tokio::net::UdpSocket::bind(addr).await {
        Ok(socket) => Some(socket),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::test_support::skip("this machine cannot bind a UDP socket on the loopback");
            None
        }
        Err(err) => panic!("Failed to bind UDP socket for test: {err}"),
    }
}

/// Build a test DNS query packet for a domain.
fn build_test_dns_query(domain: &str, record_type: u16) -> Vec<u8> {
    let mut query = Vec::new();

    // Header (12 bytes)
    query.extend_from_slice(&[0xAB, 0xCD]); // ID
    query.extend_from_slice(&[0x01, 0x00]); // Flags: standard query
    query.extend_from_slice(&[0x00, 0x01]); // QDCOUNT: 1 question
    query.extend_from_slice(&[0x00, 0x00]); // ANCOUNT: 0
    query.extend_from_slice(&[0x00, 0x00]); // NSCOUNT: 0
    query.extend_from_slice(&[0x00, 0x00]); // ARCOUNT: 0

    // Question section
    for label in domain.split('.') {
        #[allow(clippy::cast_possible_truncation)]
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0); // Root label

    // QTYPE
    query.extend_from_slice(&record_type.to_be_bytes());
    // QCLASS: IN (1)
    query.extend_from_slice(&[0x00, 0x01]);

    query
}

/// The name for which the fake upstream waits before it answers.
const SLOW_NAME: &str = "slow.example.com";

/// The name for which the fake upstream gives two A records.
const MULTI_NAME: &str = "multi.example.com";

/// Build the answer of the fake upstream for one query.
fn fake_answer(query: &[u8]) -> Option<Vec<u8>> {
    let question = read_question(query, Pointers::Forbidden).ok()?;
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut code = rcode::NOERROR;
    let record = |rr_type: u16, ttl: u32, rdata: &[u8]| {
        let mut r = vec![0xC0, 0x0C];
        r.extend_from_slice(&rr_type.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        r.extend_from_slice(rdata);
        r
    };
    if question.name.eq_ignore_ascii_case("nx.example.com") {
        code = rcode::NXDOMAIN;
    } else if question.name.eq_ignore_ascii_case(MULTI_NAME) {
        if question.qtype == rtype::A {
            records.push(record(rtype::A, 60, &[198, 51, 100, 1]));
            records.push(record(rtype::A, 60, &[198, 51, 100, 2]));
        }
    } else {
        match question.qtype {
            rtype::A => records.push(record(rtype::A, 5, &[93, 184, 216, 34])),
            rtype::AAAA => {
                let ip: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
                records.push(record(rtype::AAAA, 100_000, &ip.octets()));
            }
            16 => records.push(record(16, 60, b"\x05hello")),
            _ => {}
        }
    }
    let mut response = query.get(..2)?.to_vec();
    response.extend_from_slice(&[0x81, 0x80 | code]);
    response.extend_from_slice(&[0, 1]);
    response.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&[0, 0, 0, 0]);
    response.extend_from_slice(query.get(HEADER_LEN..question.end)?);
    for r in records {
        response.extend_from_slice(&r);
    }
    Some(response)
}

/// Start a fake upstream DNS server on `bind`. Returns `None` if the
/// test cannot bind the address.
async fn fake_upstream(bind: &str) -> Option<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = Arc::new(tokio::net::UdpSocket::bind(bind).await.ok()?);
    let addr = socket.local_addr().ok()?;
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, src)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let query = buf[..len].to_vec();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                let slow =
                    read_question(&query, Pointers::Forbidden).is_ok_and(|q| q.name == SLOW_NAME);
                if slow {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                if let Some(answer) = fake_answer(&query) {
                    // A fake peer: the other side can be gone, and the test checks
                    // what arrives, not this result.
                    let _ = socket.send_to(&answer, src).await;
                }
            });
        }
    });
    Some((addr, handle))
}

/// A server with the upstream `upstream`, and the channel of its watch
/// events.
fn server_with_upstream(
    upstream: SocketAddr,
    allowlist: &[&str],
) -> (
    DnsServer,
    Arc<SharedState>,
    tokio::sync::mpsc::UnboundedReceiver<WatchEvent>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let state = Arc::new(
        SharedState::new(allowlist.iter().map(|s| (*s).to_string()).collect())
            .with_event_tx(Some(tx)),
    );
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let server = DnsServer::new(config, Arc::clone(&state)).unwrap();
    (server, state, rx)
}

/// Return `(type, ttl)` of the first answer record of a response.
fn first_answer(response: &[u8]) -> (u16, u32) {
    let question = read_question(response, Pointers::Allowed).unwrap();
    let (_, pos) = read_name(response, question.end, Pointers::Allowed, LabelBytes::Any).unwrap();
    (
        read_u16(response, pos).unwrap(),
        read_u32(response, pos + 4).unwrap(),
    )
}

fn rcode_of(response: &[u8]) -> u8 {
    response[3] & 0x0F
}

fn dns_event(name: &str, qtype: &str, outcome: Outcome) -> WatchEvent {
    WatchEvent::Dns {
        name: name.to_string(),
        qtype: qtype.to_string(),
        outcome,
    }
}
