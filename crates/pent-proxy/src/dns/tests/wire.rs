//! The tests of the wire format: the reader of a name, the error
//! responses, the TTL bounds and the check of an upstream response.

use super::*;

#[test]

fn test_build_refused_response_preserves_query_id() {
    // Query with ID 0x1234
    let mut query = build_test_dns_query("test.com", 1);
    query[0] = 0x12;
    query[1] = 0x34;

    let response = DnsServer::build_refused_response(&query);

    // Response ID should match query ID
    assert_eq!(response[0], 0x12);
    assert_eq!(response[1], 0x34);
}

#[test]

fn test_build_refused_response_has_correct_rcode() {
    let query = build_test_dns_query("test.com", 1);
    let response = DnsServer::build_refused_response(&query);

    // RCODE is in the lower 4 bits of byte 3
    let rcode = response[3] & 0x0F;
    assert_eq!(rcode, rcode::REFUSED);
}

#[test]
fn test_read_name_rejects_forward_pointer_loop() {
    // A pointer to itself.
    let msg = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 12];
    assert_eq!(
        read_name(&msg, 12, Pointers::Allowed, LabelBytes::Any),
        Err(WireError::BadPointer)
    );
}

/// A compression pointer must point backwards. A pointer that points
/// forward lets a message send the parser ahead in the message.
#[test]
fn read_name_rejects_a_pointer_that_points_forward() {
    let mut msg = vec![0x01, b'a', 0x00]; // offset 0: the name "a"
    msg.extend_from_slice(&[0xC0, 0x08]); // offset 3: a pointer to 8
    msg.extend_from_slice(&[0x00, 0x00, 0x00]); // offsets 5, 6, 7
    msg.extend_from_slice(&[0x01, b'b', 0x00]); // offset 8: the name "b"
    assert_eq!(
        read_name(&msg, 3, Pointers::Allowed, LabelBytes::Any),
        Err(WireError::BadPointer)
    );
    // The same name, read without the pointer, is valid. Thus the
    // rejection comes from the direction of the pointer.
    assert_eq!(
        read_name(&msg, 8, Pointers::Allowed, LabelBytes::Any),
        Ok(("b".to_string(), 11))
    );
}

/// The parser follows at most `MAX_POINTER_HOPS` pointers. The limit
/// stops a chain that is long but has no loop.
#[test]
fn read_name_follows_at_most_the_permitted_number_of_pointers() {
    // The name "a" at offset 0, then a chain of backward pointers: the
    // pointer at offset p points to p - 2, and the first one points to 0.
    let mut msg = vec![0x01, b'a', 0x00];
    for i in 0..=MAX_POINTER_HOPS {
        let target = if i == 0 { 0 } else { 1 + 2 * i };
        msg.push(0xC0);
        msg.push(u8::try_from(target).unwrap());
    }
    let last = 3 + 2 * MAX_POINTER_HOPS;
    // From the second-last pointer the chain has exactly
    // `MAX_POINTER_HOPS` pointers, which is permitted.
    assert_eq!(
        read_name(&msg, last - 2, Pointers::Allowed, LabelBytes::Any),
        Ok(("a".to_string(), last))
    );
    // One pointer more is not permitted.
    assert_eq!(
        read_name(&msg, last, Pointers::Allowed, LabelBytes::Any),
        Err(WireError::BadPointer)
    );
}

/// A pointer can name an offset above 255, so the parser must use the
/// low six bits of the first byte as the high bits of the offset.
#[test]
fn read_name_follows_a_pointer_above_offset_255() {
    let mut msg = vec![0u8; 300];
    msg.extend_from_slice(&[0x04, b'd', b'e', b'e', b'p', 0x00]); // offset 300
    msg.extend_from_slice(&[0xC1, 0x2C]); // offset 306: a pointer to 0x012C
    assert_eq!(
        read_name(&msg, 306, Pointers::Allowed, LabelBytes::Any),
        Ok(("deep".to_string(), 308))
    );
}

/// The transaction ID of an upstream query must not be the same each
/// time. A fixed ID lets a remote host answer before the real server.
#[test]
fn the_upstream_transaction_id_changes() {
    let seen: std::collections::HashSet<u16> = (0..1000).map(|_| random_id()).collect();
    assert!(
        seen.len() > 1,
        "the transaction ID is always the same: {seen:?}"
    );
}

/// An error response is a server answer: it repeats the ID, it sets QR
/// and RA, it keeps the opcode and the RD bit of the query, and it
/// carries the response code.
#[test]
fn an_error_response_has_the_flags_of_a_server_answer() {
    let query = build_test_dns_query("example.com", rtype::A); // RD = 1
    let r = build_error_response(&query, None, rcode::NXDOMAIN);
    assert_eq!(&r[..2], &[0xAB, 0xCD], "the ID of the query");
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
    assert_eq!(r[2] & 0x78, 0x00, "the opcode stays 0");
    assert_eq!(r[2] & 0x01, 0x01, "RD comes from the query");
    assert_eq!(r[2] & 0x02, 0x00, "TC is not set");
    assert_eq!(r[3] & 0x80, 0x80, "RA is set");
    assert_eq!(rcode_of(&r), rcode::NXDOMAIN);

    let mut no_rd = query.clone();
    no_rd[2] = 0x00;
    let r = build_error_response(&no_rd, None, rcode::NXDOMAIN);
    assert_eq!(
        r[2] & 0x01,
        0x00,
        "a query without RD gives a response without RD"
    );
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
}

/// A SERVFAIL response is a real response: the ID of the query, the QR
/// bit, the code and the question.
#[test]
fn a_servfail_response_answers_the_query() {
    let query = build_test_dns_query("example.com", rtype::A);
    let r = DnsServer::build_servfail_response(&query);
    assert_eq!(&r[..2], &[0xAB, 0xCD], "the ID of the query");
    assert_eq!(r[2] & 0x80, 0x80, "QR is set");
    assert_eq!(rcode_of(&r), rcode::SERVFAIL);
    assert_eq!(
        u16::from_be_bytes([r[4], r[5]]),
        1,
        "the response repeats the question"
    );
}

#[test]
fn test_clamp_ttl_bounds() {
    assert_eq!(clamp_ttl(5, (30, 300)), 30);
    assert_eq!(clamp_ttl(100, (30, 300)), 100);
    assert_eq!(clamp_ttl(100_000, (30, 300)), 300);
    // The maximum has priority if it is smaller than the minimum.
    assert_eq!(clamp_ttl(5, (30, 1)), 1);
}

/// The longest name in wire format is 255 bytes. The parser must
/// accept a name of exactly 255 bytes, and reject one byte more. A
/// wrong limit rejects a name that the allowlist permits.
#[test]
fn a_name_of_255_wire_bytes_is_accepted_and_256_is_not() {
    let wire_name = |lengths: &[usize]| -> Vec<u8> {
        let mut message = Vec::new();
        for &len in lengths {
            message.push(u8::try_from(len).unwrap());
            message.extend(std::iter::repeat_n(b'a', len));
        }
        message.push(0);
        message
    };

    // Each label takes its length byte too, and the name ends with
    // the byte of the root label. Three labels of 63 bytes and one
    // label of 61 bytes give 64 + 64 + 64 + 62 + 1 = 255.
    let longest = wire_name(&[63, 63, 63, 61]);
    let read = read_name(&longest, 0, Pointers::Forbidden, LabelBytes::Any);
    assert!(
        read.is_ok(),
        "a name of 255 bytes must be accepted: {read:?}"
    );

    let too_long = wire_name(&[63, 63, 63, 62]);
    assert_eq!(
        read_name(&too_long, 0, Pointers::Forbidden, LabelBytes::Any),
        Err(WireError::NameTooLong)
    );
}

/// The parser of an upstream reply takes the response code from the low
/// four bits of the second flag byte, and it takes the addresses from
/// the answer section only. A record of the authority section or of the
/// additional section must not reach the cache of the proxy.
#[test]
fn the_upstream_reply_gives_the_code_and_only_the_answer_addresses() {
    let query = build_dns_query(0x1234, "example.com", rtype::A);
    let question = read_question(&query, Pointers::Forbidden).unwrap();
    let record = |rr_type: u16, ttl: u32, rdata: &[u8]| {
        let mut r = vec![0xC0, 0x0C];
        r.extend_from_slice(&rr_type.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        r.extend_from_slice(rdata);
        r
    };

    let mut reply = query[..2].to_vec();
    reply.extend_from_slice(&[0x81, 0x80 | rcode::NOERROR]);
    reply.extend_from_slice(&[0, 1]); // one question
    reply.extend_from_slice(&[0, 1]); // one answer
    reply.extend_from_slice(&[0, 1]); // one record in the authority section
    reply.extend_from_slice(&[0, 0]); // no record in the additional section
    reply.extend_from_slice(&query[HEADER_LEN..question.end]);
    reply.extend_from_slice(&record(rtype::A, 60, &[93, 184, 216, 34]));
    reply.extend_from_slice(&record(rtype::A, 60, &[203, 0, 113, 9]));

    let result =
        process_upstream_response(reply.clone(), 0x1234, "example.com", rtype::A, (30, 300));
    let code = result.as_ref().ok().map(|reply| reply.rcode);
    assert_eq!(code, Some(rcode::NOERROR), "{result:?}");
    let addresses = result.as_ref().ok().map(|reply| reply.addresses.clone());
    assert_eq!(
        addresses,
        Some(vec!["93.184.216.34".parse::<IpAddr>().unwrap()]),
        "only the answer section gives addresses"
    );

    // A message with no QR bit is a query, not a response. The server
    // must not take it as an answer: an answer to a response can make
    // a loop, and a query of another host must not reach the cache.
    let mut not_a_response = reply;
    not_a_response[2] = 0x01;
    assert_eq!(
        process_upstream_response(not_a_response, 0x1234, "example.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );

    // A reply that holds only a header has no question. The length
    // guard accepts it, and the rule for one question rejects it.
    let header_only = vec![0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        process_upstream_response(header_only, 0x1234, "example.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );
    // A reply that is shorter than the header is truncated.
    assert_eq!(
        process_upstream_response(vec![0x12, 0x34], 0x1234, "example.com", rtype::A, (30, 300)),
        Err(WireError::Truncated)
    );
}

#[test]
fn test_upstream_response_with_wrong_id_rejected() {
    let query = build_dns_query(0x1234, "example.com", rtype::A);
    let answer = fake_answer(&query).unwrap();
    assert_eq!(
        process_upstream_response(answer.clone(), 0x4321, "example.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );
    assert_eq!(
        process_upstream_response(answer.clone(), 0x1234, "other.com", rtype::A, (30, 300)),
        Err(WireError::Mismatch)
    );
    assert_eq!(
        process_upstream_response(answer, 0x1234, "example.com", rtype::AAAA, (30, 300)),
        Err(WireError::Mismatch)
    );
}

/// Every query type has a text. The text goes into the watch event, so
/// a wrong or empty text makes the record of the run wrong.
#[test]
fn every_query_type_has_a_text() {
    let known = [
        (1u16, "A"),
        (2, "NS"),
        (5, "CNAME"),
        (6, "SOA"),
        (12, "PTR"),
        (15, "MX"),
        (16, "TXT"),
        (28, "AAAA"),
        (33, "SRV"),
        (64, "SVCB"),
        (65, "HTTPS"),
        (255, "ANY"),
    ];
    for (qtype, text) in known {
        assert_eq!(qtype_name(qtype), text, "the type {qtype} has another text");
    }
    // A type that the list does not hold keeps its number.
    assert_eq!(qtype_name(99), "TYPE99");
    assert_eq!(qtype_name(0), "TYPE0");
    assert_eq!(qtype_name(u16::MAX), "TYPE65535");
}

/// The SERVFAIL answer of an internal error is a response, and it
/// repeats the question of the client.
#[test]
fn the_servfail_answer_repeats_the_question() {
    let query = build_test_dns_query("example.com", rtype::A);
    let response = DnsServer::build_servfail_response(&query);
    assert_eq!(rcode_of(&response), rcode::SERVFAIL);
    assert!(response[2] & FLAG_QR != 0, "the answer has no QR bit");
    assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
    assert_eq!(&response[HEADER_LEN..], &query[HEADER_LEN..]);
    // A query that holds no question gives a header with no question.
    let short = DnsServer::build_servfail_response(&query[..HEADER_LEN]);
    assert_eq!(u16::from_be_bytes([short[4], short[5]]), 0);
    assert_eq!(short.len(), HEADER_LEN);
}
