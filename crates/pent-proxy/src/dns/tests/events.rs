//! The tests of the watch events of the DNS server.

use super::*;

/// A listed name gets the answer of the upstream and one event, with
/// the name in lowercase. The cache keeps the normalized name.
#[tokio::test]
async fn test_a_listed_name_gets_an_answer_and_one_event() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, mut rx) =
        server_with_upstream(upstream, &["allowed.example", "unlisted.example.com"]);
    let query = build_test_dns_query("Unlisted.Example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(
        state.cache.lookup(&ip),
        Some("unlisted.example.com".to_string())
    );
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("unlisted.example.com", "A", Outcome::Allowed)
    );
    assert!(rx.try_recv().is_err(), "exactly one event");

    let query = build_test_dns_query("unlisted.example.com", 65);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("unlisted.example.com", "HTTPS", Outcome::Allowed)
    );
}

#[tokio::test]
async fn test_enforce_emits_dns_events_with_outcome() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, mut rx) =
        server_with_upstream(upstream, &["example.com", "nx.example.com"]);

    let query = build_test_dns_query("blocked.test", rtype::AAAA);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("blocked.test", "AAAA", Outcome::Denied)
    );

    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("example.com", "A", Outcome::Allowed)
    );

    // An upstream NXDOMAIN does not change the policy outcome.
    let query = build_test_dns_query("nx.example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NXDOMAIN);
    assert_eq!(
        rx.try_recv().unwrap(),
        dns_event("nx.example.com", "A", Outcome::Allowed)
    );
}
