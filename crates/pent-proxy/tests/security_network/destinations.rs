//! The destinations that are not public: the cloud metadata address, the
//! loopback, the private ranges, and an IP literal that no allowed name
//! resolved to.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_ip_literal_to_cloud_metadata_is_blocked() {
    // The cloud metadata address 169.254.169.254 is link-local. A direct IP
    // connect to it must be refused, also for an allowed allowlist.
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let meta = Ipv4Addr::new(169, 254, 169, 254);
    let (_s, code) = socks5_connect_ipv4(h.proxy_addr, meta, 80).expect("connect");
    assert_eq!(code, 0x02, "the metadata address must be blocked");
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_name_that_resolves_to_loopback_is_blocked() {
    // The TCP proxy resolves a domain target through the OS resolver, so the
    // test uses "localhost", which resolves to 127.0.0.1. With an allowed
    // allowlist that holds "localhost", the non-public rule must still block
    // the connection, because the resolved address is loopback. This proves
    // the defense against a DNS rebinding to the host.
    let h = start(&["localhost"], PUBLIC_IP, PrivateDestinations::Deny).await;
    let (_s, code) = socks5_connect_domain(h.proxy_addr, "localhost", 80).expect("connect");
    assert_eq!(
        code, 0x02,
        "a name that resolves to loopback must be blocked"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_ip_literal_to_private_is_blocked() {
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let (_s, code) =
        socks5_connect_ipv4(h.proxy_addr, Ipv4Addr::new(10, 0, 0, 1), 80).expect("connect");
    assert_eq!(code, 0x02, "a private IP literal must be blocked");
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_ipv6_mapped_loopback_literal_is_blocked() {
    // ::ffff:127.0.0.1 is an IPv4-mapped IPv6 address that reaches loopback.
    // The classifier must map it to the IPv4 form and block it.
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let mut s = TcpStream::connect(h.proxy_addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(&[0x05, 0x01, 0x00]).expect("greet");
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).expect("greet reply");
    let mapped = std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001);
    let mut req = vec![0x05, 0x01, 0x00, 0x04];
    req.extend_from_slice(&mapped.octets());
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).expect("request");
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).expect("reply");
    assert_eq!(
        reply[1], 0x02,
        "an IPv4-mapped loopback literal must be blocked"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn socks5_ip_literal_not_in_cache_is_blocked() {
    // A public IP literal that no allowed name resolved to has no domain in
    // the cache, so enforce mode must refuse it.
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let (_s, code) =
        socks5_connect_ipv4(h.proxy_addr, Ipv4Addr::new(203, 0, 113, 7), 443).expect("connect");
    assert_eq!(
        code, 0x02,
        "an uncached public IP must be blocked in enforce mode"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_connect_decimal_ip_form_is_not_resolved_to_loopback() {
    // `2130706433` is the decimal form of 127.0.0.1. The proxy must not
    // treat it as that IP. It becomes a one-label name, which the allowlist
    // refuses.
    let h = start(
        &["allowed.example.com"],
        Ipv4Addr::LOCALHOST,
        PrivateDestinations::Allow,
    )
    .await;
    let (_s, status) = http_connect(h.proxy_addr, "2130706433:80").expect("connect");
    assert!(
        !status.contains("200"),
        "a decimal IP string must not reach loopback: {status:?}"
    );
    drop(h);
}
