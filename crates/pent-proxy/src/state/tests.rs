//! The unit tests of the shared state.

use super::*;
use crate::{DecisionFuture, DomainNameError};

/// A decider that knows nothing and never answers.
#[derive(Debug)]
struct NeverDecider;

impl DomainDecider for NeverDecider {
    fn known(&self, name: &pent_rules::DomainName) -> Option<DomainVerdict> {
        (name.to_string() == "known.example").then_some(DomainVerdict::Deny)
    }

    fn decide<'a>(&'a self, _name: &'a pent_rules::DomainName) -> DecisionFuture<'a> {
        Box::pin(std::future::pending())
    }
}

/// DNS and the proxy share one limit of questions that wait. An access
/// above it is `Busy` at once; a known verdict and the allowlist need
/// no slot.
#[tokio::test]
async fn the_questions_that_wait_have_one_shared_limit() -> std::result::Result<(), DomainNameError>
{
    let name = |s: &str| s.parse::<DomainName>();
    let (first, second, third, known, listed) = (
        name("first.example")?,
        name("second.example")?,
        name("third.example")?,
        name("known.example")?,
        name("listed.example")?,
    );
    let state = Arc::new(
        SharedState::new(vec!["listed.example".to_string()])
            .with_decider(Some(Arc::new(NeverDecider)))
            .with_question_limit(1),
    );
    let waiting = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.permits_connection(&first).await })
    };
    let started = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while state.questions.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(started.is_ok(), "the first access took no slot");
    let second = state.decide_domain(&second).await;
    assert_eq!(second, DomainVerdict::Busy);
    assert!(!state.permits_connection(&third).await);
    let known = state.decide_domain(&known).await;
    assert_eq!(known, DomainVerdict::Deny);
    assert!(state.permits_connection(&listed).await);
    waiting.abort();
    // The aborted access gives its slot back.
    let _ = waiting.await;
    assert_eq!(state.questions.available_permits(), 1);
    Ok(())
}

/// A resolver can send each try of one name with a new ID (Go), and a
/// client opens many connections to one name (npm). The waits for one
/// name share one slot of the names, so they never take the slots of the
/// other names, and each of them waits. The waits of all names together
/// have their own limit, below the slots of a server: above it an access
/// gets `Busy`. The slot of a name goes free with its last wait.
#[tokio::test]
async fn the_waits_for_one_name_share_one_slot() -> std::result::Result<(), DomainNameError> {
    let (one, other) = (
        "one.example".parse::<DomainName>()?,
        "other.example".parse::<DomainName>()?,
    );
    // Two names, and 8 waits in all.
    let state = Arc::new(
        SharedState::new(Vec::new())
            .with_decider(Some(Arc::new(NeverDecider)))
            .with_question_limit(2),
    );
    let waits: Vec<_> = (0..7)
        .map(|_| {
            let (state, one) = (Arc::clone(&state), one.clone());
            tokio::spawn(async move { state.decide_domain(&one).await })
        })
        .collect();
    let started = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while state.waits.available_permits() > 1 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(started.is_ok(), "the waits did not start");
    assert!(waits.iter().all(|w| !w.is_finished()), "a wait ended");
    assert_eq!(
        state.questions.available_permits(),
        1,
        "a wait took a second slot"
    );
    let other_wait = {
        let state = Arc::clone(&state);
        tokio::spawn(async move { state.decide_domain(&other).await })
    };
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(!other_wait.is_finished(), "the other name did not wait");
    assert_eq!(state.questions.available_permits(), 0);
    // Each place of the waits is taken: one more access gets `Busy`.
    assert_eq!(state.decide_domain(&one).await, DomainVerdict::Busy);
    other_wait.abort();
    // The aborted wait gives its slot back; its result does not matter.
    let _ = other_wait.await;
    for (i, wait) in waits.into_iter().enumerate() {
        assert_eq!(state.questions.available_permits(), 1, "after {i} ends");
        wait.abort();
        // The aborted wait ends; its result does not matter.
        let _ = wait.await;
    }
    assert_eq!(state.questions.available_permits(), 2);
    assert_eq!(state.waits.available_permits(), 8);
    Ok(())
}

#[test]
fn a_server_needs_more_slots_than_the_questions() {
    let state = SharedState::new(Vec::new());
    assert_eq!(state.question_limit(), MAX_WAITING_QUESTIONS);
    // The waits of all names together must stay below the slots.
    let waits = MAX_WAITS;
    assert!(state.check_question_limit("DNS queries", waits + 1).is_ok());
    assert!(matches!(
        state.check_question_limit("DNS queries", waits),
        Err(crate::server::ConfigError::QuestionLimit { .. })
    ));
    let config = crate::dns::DnsServerConfig {
        max_concurrent_queries: waits,
        ..Default::default()
    };
    assert!(crate::dns::DnsServer::new(config, Arc::new(SharedState::new(Vec::new()))).is_err());
    let config = crate::proxy::TcpProxyConfig {
        max_connections: waits,
        ..Default::default()
    };
    assert!(crate::proxy::TcpProxy::new(config, Arc::new(SharedState::new(Vec::new()))).is_err());
}

#[test]
fn test_shared_state_new_with_empty_allowlist() {
    let state = SharedState::new(vec![]);
    assert!(!state.is_allowed("any.com"));
    assert!(state.cache.is_empty());
}

#[test]
fn test_shared_state_new_with_domains() {
    let state = SharedState::new(vec!["example.com".to_string(), "*.github.com".to_string()]);
    assert!(state.is_allowed("example.com"));
    assert!(state.is_allowed("api.github.com"));
    assert!(!state.is_allowed("other.com"));
}

#[test]
fn test_shared_state_filter_and_cache_connected() {
    let state = SharedState::new(vec!["example.com".to_string()]);
    assert!(state.is_allowed("example.com"));
    let ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    let resolved = ResolvedAddress {
        domain: "example.com".to_string(),
        addresses: vec![ip],
        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
    };
    state.cache.insert(resolved);
    assert_eq!(state.cache.lookup(&ip), Some("example.com".to_string()));
}

/// `SharedState::lookup_resolved_all` gives each domain that the DNS
/// server resolved to an address. The check of a destination
/// (`proxy/check.rs`) uses it.
#[test]
fn test_shared_state_reports_each_domain_of_an_address() {
    let state = SharedState::new(vec!["a.example".to_string(), "b.example".to_string()]);
    let shared: std::net::IpAddr = "203.0.113.9"
        .parse()
        .expect("the test builds a valid IPv4 address");
    let other: std::net::IpAddr = "203.0.113.10"
        .parse()
        .expect("the test builds a valid IPv4 address");
    for domain in ["a.example", "b.example"] {
        state.insert_resolved(ResolvedAddress {
            domain: domain.to_string(),
            addresses: vec![shared],
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        });
    }
    let mut found = state.lookup_resolved_all(&shared);
    found.sort();
    assert_eq!(
        found,
        vec!["a.example".to_string(), "b.example".to_string()]
    );
    assert!(state.lookup_resolved_all(&other).is_empty());
}
