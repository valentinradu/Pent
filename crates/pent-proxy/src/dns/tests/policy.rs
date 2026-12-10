//! The tests of the policy: a name on the allowlist gets an answer, a name
//! off it gets REFUSED, and a decider decides before anything goes
//! upstream.

use super::*;

#[tokio::test]
async fn test_dns_query_allowed_domain_exact_match() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    assert_eq!(first_answer(&response).0, rtype::A);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
}

#[tokio::test]
async fn test_dns_query_allowed_domain_wildcard_match() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["*.example.com"]);

    // The wildcard allows a subdomain, and the cache keeps the name of
    // the subdomain, not the name of the rule.
    let query = build_test_dns_query("api.example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(first_answer(&response).0, rtype::A);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("api.example.com".to_string()));

    // The wildcard does not allow the parent name itself.
    let query = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
}

#[tokio::test]
async fn test_dns_query_case_insensitive() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, state, _rx) = server_with_upstream(upstream, &["example.com"]);

    // The allowlist folds the case of the name of the query.
    let query = build_test_dns_query("ExAmPlE.COM", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(first_answer(&response).0, rtype::A);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
}

#[tokio::test]

async fn test_dns_query_blocked_domain_returns_refused() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["allowed.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("blocked.com", 1);
    let response = server.handle_query(&query).await.unwrap();

    // A refusal is REFUSED, never NXDOMAIN.
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

#[tokio::test]

async fn test_dns_query_blocked_domain_no_upstream_query() {
    use crate::SharedState;
    use std::time::Instant;

    let state = Arc::new(SharedState::new(vec!["allowed.com".to_string()]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("blocked.com", 1);
    let start = Instant::now();
    let _response = server.handle_query(&query).await.unwrap();
    let elapsed = start.elapsed();

    // Should be fast (no upstream query) - less than 10ms
    assert!(elapsed.as_millis() < 10);
}

#[tokio::test]

async fn test_dns_query_empty_allowlist_blocks_all() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec![]));
    let config = DnsServerConfig::default();
    let server = DnsServer::new(config, state).unwrap();

    let query = build_test_dns_query("any-domain.com", 1);
    let response = server.handle_query(&query).await.unwrap();

    // A refusal is REFUSED, never NXDOMAIN.
    assert_eq!(response[3] & 0x0F, rcode::REFUSED);
}

/// A decider that gives one verdict and counts its calls.
#[derive(Debug)]
struct CountingDecider {
    verdict: crate::DomainVerdict,
    calls: std::sync::Mutex<Vec<(String, Duration)>>,
}

impl crate::DomainDecider for CountingDecider {
    fn known(&self, _name: &pent_rules::DomainName) -> Option<crate::DomainVerdict> {
        None
    }

    fn decide<'a>(
        &'a self,
        name: &'a pent_rules::DomainName,
        deadline: Duration,
    ) -> crate::DecisionFuture<'a> {
        self.calls
            .lock()
            .unwrap()
            .push((name.to_string(), deadline));
        Box::pin(std::future::ready(self.verdict))
    }
}

/// A decider that knows nothing and holds each question until its
/// deadline, as a human who does not answer.
#[derive(Debug)]
struct SilentDecider {
    calls: std::sync::atomic::AtomicUsize,
}

impl crate::DomainDecider for SilentDecider {
    fn known(&self, _name: &pent_rules::DomainName) -> Option<crate::DomainVerdict> {
        None
    }

    fn decide<'a>(
        &'a self,
        _name: &'a pent_rules::DomainName,
        deadline: Duration,
    ) -> crate::DecisionFuture<'a> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(deadline).await;
            crate::DomainVerdict::Deadline
        })
    }
}

/// The queries that wait for a question have their own limit: a query
/// above it gets SERVFAIL at once and asks nothing. A name of the
/// allowlist needs no slot.
#[tokio::test]
async fn the_waiting_questions_have_their_own_limit() {
    use std::sync::atomic::Ordering;
    let (upstream, _count) = counting_upstream().await;
    let decider = Arc::new(SilentDecider {
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let shared: Arc<dyn crate::DomainDecider> = Arc::clone(&decider) as _;
    let state = Arc::new(
        SharedState::new(vec!["example.com".to_string()])
            .with_decider(Some(shared))
            .with_question_limit(1),
    );
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    let server = Arc::new(DnsServer::new(config, state).unwrap());
    let first = {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let query = build_test_dns_query("first.example", rtype::A);
            server.handle_query(&query).await
        })
    };
    while decider.calls.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let begin = std::time::Instant::now();
    let second = build_test_dns_query("second.example", rtype::A);
    let response = server.handle_query(&second).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::SERVFAIL);
    assert!(begin.elapsed() < Duration::from_secs(1), "the query waited");
    assert_eq!(decider.calls.load(Ordering::SeqCst), 1, "the query asked");
    let allowed = build_test_dns_query("example.com", rtype::A);
    let response = server.handle_query(&allowed).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    first.abort();
}

/// A fake upstream that answers each query and counts them.
async fn counting_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, src)) = socket.recv_from(&mut buf).await {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(answer) = fake_answer(&buf[..len]) {
                // A fake peer: the other side can be gone, and the test checks
                // what arrives, not this result.
                let _ = socket.send_to(&answer, src).await;
            }
        }
    });
    (addr, count)
}

/// A server with the upstream `upstream`, no allowlist, and a decider
/// that gives `verdict`.
fn decided_server(
    upstream: SocketAddr,
    verdict: crate::DomainVerdict,
) -> (DnsServer, Arc<CountingDecider>) {
    let decider = Arc::new(CountingDecider {
        verdict,
        calls: std::sync::Mutex::new(Vec::new()),
    });
    let shared: Arc<dyn crate::DomainDecider> = Arc::clone(&decider) as _;
    let state = Arc::new(SharedState::new(Vec::new()).with_decider(Some(shared)));
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    (DnsServer::new(config, state).unwrap(), decider)
}

/// Nothing goes upstream before an "allow": a "deny" gets REFUSED, the
/// deadline gets SERVFAIL, and the upstream sees no query in both
/// cases. The decider gets the DNS deadline.
#[tokio::test]
async fn a_name_off_the_allowlist_goes_upstream_only_after_an_allow() {
    use crate::DomainVerdict;
    use std::sync::atomic::Ordering;
    let (upstream, count) = counting_upstream().await;
    let query = build_test_dns_query("asked.example", rtype::A);
    for (verdict, code) in [
        (DomainVerdict::Deny, rcode::REFUSED),
        (DomainVerdict::Deadline, rcode::SERVFAIL),
    ] {
        let (server, decider) = decided_server(upstream, verdict);
        let response = server.handle_query(&query).await.unwrap();
        assert_eq!(rcode_of(&response), code, "{verdict:?}");
        assert_eq!(
            decider.calls.lock().unwrap().clone(),
            vec![("asked.example".to_string(), pent_rules::DNS_DEADLINE)]
        );
    }
    assert_eq!(count.load(Ordering::SeqCst), 0, "a query went upstream");

    let (server, _decider) = decided_server(upstream, DomainVerdict::Allow);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::NOERROR);
    assert_eq!(first_answer(&response).0, rtype::A);
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// A question whose name is not a valid host name gets REFUSED, and the
/// event holds the name in lowercase without the trailing dot, with the
/// outcome `Denied`.
#[tokio::test]
async fn a_name_that_is_not_a_host_name_is_blocked() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    // The allowlist holds "*", so only the shape of the name blocks it.
    let (server, _state, mut rx) = server_with_upstream(upstream, &["**"]);
    // A label with a character that a host name cannot hold.
    let query = build_test_dns_query("BAD$NAME.example", rtype::A);
    let response = server.handle_query(&query).await.unwrap();
    assert_eq!(rcode_of(&response), rcode::REFUSED);
    assert_eq!(
        rx.try_recv().ok(),
        Some(dns_event("bad$name.example", "A", Outcome::Denied))
    );
}
