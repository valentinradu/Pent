//! The unit tests of the combined proxy server, with one file for each
//! topic. This file holds the helpers that the topics share.

use super::*;
use crate::PrivateDestinations;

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

mod config;
mod flows;
mod lifecycle;
