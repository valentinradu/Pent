//! The tests of the queries that the server does not forward: a malformed
//! message, a count or a label that is not valid, another opcode or class,
//! a zone transfer, and a response.

use super::*;

#[tokio::test]

async fn test_dns_query_malformed_packet() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    // Malformed packet (too short)
    let malformed = vec![0u8; 5];
    let result = server.handle_query(&malformed).await;

    // Should handle gracefully (error or FORMERR response)
    assert!(result.is_err() || (result.as_ref().unwrap()[3] & 0x0F) == 1);
}

#[tokio::test]

async fn test_dns_query_truncated_packet() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    // Start of valid query but truncated
    let truncated = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01];
    let result = server.handle_query(&truncated).await;

    // Should not panic, may return error or FORMERR
    assert!(result.is_err() || !result.unwrap().is_empty());
}

#[tokio::test]
async fn test_dns_query_unsupported_record_type() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    // An MX query (type 15) for an allowed name goes upstream like any
    // other type. The fake upstream has no MX record, so the answer is
    // NOERROR with no record, and nothing reaches the address cache.
    let query = build_test_dns_query("example.com", 15);
    let Ok(response) = server.handle_query(&query).await else {
        panic!("the server must answer an MX query, not fail");
    };
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert!(state.cache.is_empty());

    // The same type for a name that the allowlist does not have gets
    // REFUSED, like every other type.
    let query = build_test_dns_query("other.example", 15);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
}

#[tokio::test]
async fn test_dns_query_very_long_domain() {
    use crate::SharedState;
    // Max label is 63 chars, max domain is 253 chars
    // This tests long domain parsing, not resolution
    let long_label = "a".repeat(63);
    let domain = format!("{long_label}.example.com");
    let state = Arc::new(SharedState::new(vec![])); // Empty allowlist - test parsing only
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query(&domain, 1);
    let result = server.handle_query(&query).await;

    // Should parse long domain and return REFUSED (blocked)
    assert!(result.is_ok());
    let response = result.unwrap();
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

#[tokio::test]
async fn test_dns_query_punycode_domain() {
    use crate::SharedState;
    // xn--nxasmq5b is punycode for a Greek word
    // This tests punycode domain parsing, not resolution
    // We use a blocked domain to verify parsing works without needing external DNS
    let state = Arc::new(SharedState::new(vec![])); // Empty allowlist
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("xn--nxasmq5b.example.com", 1);
    let result = server.handle_query(&query).await;

    // Should parse punycode and return REFUSED (blocked)
    assert!(result.is_ok());
    let response = result.unwrap();
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

#[tokio::test]
async fn test_qdcount_not_one_gets_formerr() {
    let (server, _state, _rx) = server_with_upstream("127.0.0.1:9".parse().unwrap(), &[]);
    let mut two = build_test_dns_query("example.com", rtype::A);
    two[5] = 2;
    let response = server.handle_query(&two).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::FORMERR);
    assert_eq!(&response[4..6], &[0, 0]);

    let mut zero = build_test_dns_query("example.com", rtype::A);
    zero[5] = 0;
    let response = server.handle_query(&zero).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::FORMERR);
}

#[tokio::test]
async fn test_bad_labels_get_formerr() {
    let (server, _state, _rx) =
        server_with_upstream("127.0.0.1:9".parse().unwrap(), &["*.example.com"]);
    let header = [0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let tail = [0, 0, 1, 0, 1]; // root, QTYPE A, QCLASS IN
    let cases: [&[u8]; 5] = [
        &[0x41, b'a'],                    // length byte with 0x40 set
        &[0x81, b'a'],                    // length byte with 0x80 set
        &[3, b'a', b'.', b'b'],           // '.' inside a label
        &[3, b'a', 0x01, b'b'],           // byte that is not printable
        &[3, b'w', b'w', b'w', 0xC0, 12], // pointer in the question
    ];
    for case in cases {
        let mut query = header.to_vec();
        query.extend_from_slice(case);
        query.extend_from_slice(&tail);
        let response = server.handle_query(&query).await.unwrap();
        assert_eq!(rcode_of(&response), rcode::FORMERR, "case {case:?}");
    }
}

/// A query with a header and no question is a malformed query, not an
/// internal error. A query shorter than the header is an error.
#[test]
fn a_header_without_a_question_gets_formerr() {
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (server, _state, _rx) = server_with_upstream(dead, &["example.com"]);
    let header_only = vec![0xAB, 0xCD, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = runtime
        .block_on(server.handle_query(&header_only))
        .expect("a malformed query gets a response");
    assert_eq!(rcode_of(&r), rcode::FORMERR);
    assert!(
        runtime
            .block_on(server.handle_query(&header_only[..11]))
            .is_err(),
        "a query shorter than the header is an error"
    );
}

/// A zone transfer, and a class other than IN, get NOTIMP. The proxy
/// does not forward them.
#[tokio::test]
async fn zone_transfers_and_other_classes_get_notimp() {
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let (server, _state, _rx) = server_with_upstream(dead, &["example.com"]);
    for qtype in [rtype::AXFR, rtype::IXFR] {
        let query = build_test_dns_query("example.com", qtype);
        let r = server.handle_query(&query).await.unwrap();
        assert_eq!(rcode_of(&r), rcode::NOTIMP, "the query type {qtype}");
    }
    // The class CH (3) instead of IN.
    let mut query = build_test_dns_query("example.com", rtype::A);
    let last = query.len() - 1;
    query[last] = 0x03;
    let r = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&r), rcode::NOTIMP, "the class is not IN");
}

/// A query with an opcode that is not 0 gets NOTIMP, and the server
/// does not forward it. An UPDATE query (opcode 5) must never reach an
/// upstream server.
#[tokio::test]
async fn a_query_with_another_opcode_gets_notimp() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, mut rx) = server_with_upstream(upstream, &["example.com"]);
    let mut query = build_test_dns_query("example.com", rtype::A);
    // Opcode 5 (UPDATE) in the four bits above the recursion flag.
    query[2] = 0x28;
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOTIMP);
    // The response holds no question, so the client cannot read a name
    // that the server did not check.
    assert_eq!(u16::from_be_bytes([response[4], response[5]]), 0);
    assert!(response[2] & FLAG_QR != 0, "the answer has no QR bit");
    assert!(rx.try_recv().is_err(), "a NOTIMP query makes no event");
}

/// A zone transfer gets NOTIMP, also for a domain that the allowlist
/// holds. A zone transfer would give the program the whole zone.
#[tokio::test]
async fn a_zone_transfer_gets_notimp() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, mut rx) = server_with_upstream(upstream, &["example.com"]);
    for qtype in [rtype::AXFR, rtype::IXFR] {
        let query = build_test_dns_query("example.com", qtype);
        let response = server.handle_query(&query).await.unwrap();
        assert_eq!(
            rcode_of(&response),
            rcode::NOTIMP,
            "the query type {qtype} must get NOTIMP"
        );
        // The server repeats the question of the client.
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
        assert!(rx.try_recv().is_err(), "a zone transfer makes no event");
    }
}

/// A query in a class that is not IN gets NOTIMP. The allowlist has no
/// meaning in another class.
#[tokio::test]
async fn a_query_in_another_class_gets_notimp() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let mut query = build_test_dns_query("example.com", rtype::A);
    // The class CHAOS (3) in the last two bytes.
    let len = query.len();
    query[len - 2] = 0x00;
    query[len - 1] = 0x03;
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOTIMP);
}

/// The server never answers a message that already has the QR bit. An
/// answer to an answer makes a loop between two servers.
#[tokio::test]
async fn the_server_does_not_answer_a_response() {
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let Ok(bound) = socket.local_addr() else {
        panic!("the socket of the test must have an address");
    };
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_on(socket).await;
    });
    let Some(client) = udp_bind_or_skip("127.0.0.1:0").await else {
        run.abort();
        return;
    };
    // A message with the QR bit: the server must stay silent.
    let mut message = build_test_dns_query("example.com", rtype::A);
    message[2] = FLAG_QR;
    // A fake peer: the other side can be gone, and the test checks
    // what arrives, not this result.
    let _ = client.send_to(&message, bound).await;
    let mut buf = [0u8; 512];
    let answer = tokio::time::timeout(Duration::from_millis(300), client.recv_from(&mut buf)).await;
    assert!(answer.is_err(), "the server answered a response");
    // The same server still answers a real query, so the test proves
    // the rule and not a dead server.
    let query = build_test_dns_query("example.com", rtype::A);
    // A fake peer: the other side can be gone, and the test checks
    // what arrives, not this result.
    let _ = client.send_to(&query, bound).await;
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("the server must answer a query")
        .expect("the client must receive the answer");
    assert_eq!(rcode_of(&buf[..len]), rcode::NOERROR);
    run.abort();
}
