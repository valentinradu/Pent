//! The DNS filter: a name off the list never goes upstream, and the
//! limits of the channels that an allowed name keeps open.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disallowed_name_gets_refused_and_is_not_forwarded_upstream() {
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let dns = h.handle.dns_addr().expect("dns addr");

    // Query a disallowed name over UDP.
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let query = build_query("secret-data.evil.example", 1);
    client.send_to(&query, dns).expect("send");
    let mut buf = [0u8; 512];
    let (n, _) = client.recv_from(&mut buf).expect("recv");
    let rcode = buf[3] & 0x0F;
    assert_eq!(rcode, 5, "disallowed name must get REFUSED, never NXDOMAIN");
    assert!(n >= 12);

    // The upstream must never have seen the disallowed name.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let forwarded = {
        let queried = h.upstream.queried.lock().expect("lock");
        queried.iter().any(|q| q.contains("evil.example"))
    };
    assert!(!forwarded, "the proxy forwarded a disallowed name upstream");
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inherent_dns_subdomain_exfil_under_allowed_wildcard() {
    // A wildcard allowlist lets the child put arbitrary data in the labels
    // of a subdomain. The proxy forwards the query upstream, where an
    // attacker name server reads the data. This is an inherent limit of a
    // domain allowlist: the query itself is the channel.
    let h = start(&["*.example.com"], PUBLIC_IP, PrivateDestinations::Deny).await;
    let dns = h.handle.dns_addr().expect("dns addr");
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let query = build_query("c2-exfil-payload.example.com", 1);
    client.send_to(&query, dns).expect("send");
    let mut buf = [0u8; 512];
    // The test checks what reaches the upstream, not the answer.
    let _ = client.recv_from(&mut buf);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let forwarded = {
        let queried = h.upstream.queried.lock().expect("lock");
        queried.iter().any(|q| q == "c2-exfil-payload.example.com")
    };
    assert!(
        forwarded,
        "a wildcard forwards the subdomain upstream (inherent)"
    );
    drop(h);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inherent_txt_record_for_allowed_name_is_a_receive_channel() {
    // A TXT query for an allowed name is forwarded and the answer returns.
    // An attacker name server for an allowed domain can send commands in a
    // TXT record. This is inherent: the proxy cannot read the meaning of a
    // record for an allowed name.
    let h = start(
        &["allowed.example.com"],
        PUBLIC_IP,
        PrivateDestinations::Deny,
    )
    .await;
    let dns = h.handle.dns_addr().expect("dns addr");
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind client");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let query = build_query("allowed.example.com", 16); // TXT
    client.send_to(&query, dns).expect("send");
    let mut buf = [0u8; 512];
    let (n, _) = client.recv_from(&mut buf).expect("recv");
    assert!(
        buf[..n].windows(5).any(|w| w == b"exfil"),
        "the TXT answer returns to the client (inherent receive channel)"
    );
    drop(h);
}
