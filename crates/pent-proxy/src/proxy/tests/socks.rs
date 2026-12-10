//! The tests of the SOCKS5 handshake and of its replies.

use super::*;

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
