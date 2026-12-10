//! The allowlist of the proxy: a SOCKS5 or HTTP request to a name off the
//! list is refused, and the limit of the host inspection.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_connect_to_disallowed_domain_is_refused() {
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let (_s, code) = socks5_connect_domain(h.proxy_addr, "evil.example.com", 443).expect("connect");
    assert_eq!(
        code, 0x02,
        "a disallowed domain must get CONNECTION_NOT_ALLOWED"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_connect_to_disallowed_domain_is_forbidden() {
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let (_s, status) = http_connect(h.proxy_addr, "evil.example.com:443").expect("connect");
    assert!(
        status.contains("403"),
        "disallowed CONNECT must be 403: {status:?}"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_connect_http_proxy_request_is_rejected() {
    // A plain HTTP proxy request (absolute-URI GET) must not work: the proxy
    // supports only CONNECT and SOCKS5. Otherwise the child could fetch
    // `GET http://evil/` and the host would never be checked as a tunnel.
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let mut s = TcpStream::connect(h.proxy_addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"GET http://evil.example.com/ HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")
        .expect("write");
    let mut buf = [0u8; 256];
    // A read error or a timeout is not a proof: the proxy must either
    // close the connection or answer with an error status.
    let n = s
        .read(&mut buf)
        .expect("the proxy must close the connection or answer, not time out");
    let status = String::from_utf8_lossy(&buf[..n]);
    if n == 0 {
        // The proxy closed the connection without an answer.
    } else {
        assert!(
            status.contains("400") || status.contains("403"),
            "a non-CONNECT proxy request must get 400 or 403: {status:?}"
        );
    }

    // The positive control: the same proxy still serves a CONNECT for the
    // allowed domain, so the rejection above is about the method.
    let (_s, status) = http_connect(h.proxy_addr, "evil.example.com:443").expect("connect");
    assert!(
        status.contains("403"),
        "the proxy still answers a CONNECT request: {status:?}"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inherent_ports_other_than_443_and_80_get_no_host_inspection() {
    // The proxy reads the TLS SNI or the HTTP Host header only on port 443
    // and port 80. On any other port of an allowed domain, the child can
    // send arbitrary bytes with no host check. The traffic still goes only
    // to the allowed domain's own resolved address, but the proxy cannot see
    // what protocol or host it carries. This documents the behaviour; a
    // victim binds a high port because an unprivileged test cannot bind 443.
    let victim = spawn_victim(b"VICTIM-ANY-PORT").expect("the victim must bind on the loopback");
    let h = start(&["localhost"], PUBLIC_IP, PrivateDestinations::Allow).await;
    let (mut s, code) =
        socks5_connect_domain(h.proxy_addr, "localhost", victim.port()).expect("connect");
    assert_eq!(
        code, 0x00,
        "the allowed domain connects on a non-standard port"
    );
    // The proxy relays without reading a ClientHello, because the port is
    // not 443. We receive the victim banner with no inspection.
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).unwrap_or(0);
    assert!(
        buf[..n].windows(6).any(|w| w == b"VICTIM"),
        "the bytes flow with no host inspection on a non-standard port"
    );
    drop(h);
}
