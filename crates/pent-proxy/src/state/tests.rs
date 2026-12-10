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

    fn decide<'a>(
        &'a self,
        _name: &'a pent_rules::DomainName,
        _deadline: std::time::Duration,
    ) -> DecisionFuture<'a> {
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
    let second = state
        .decide_domain(&second, std::time::Duration::from_secs(60))
        .await;
    assert_eq!(second, DomainVerdict::Busy);
    assert!(!state.permits_connection(&third).await);
    let known = state
        .decide_domain(&known, std::time::Duration::from_secs(60))
        .await;
    assert_eq!(known, DomainVerdict::Deny);
    assert!(state.permits_connection(&listed).await);
    waiting.abort();
    // The aborted access gives its slot back.
    let _ = waiting.await;
    assert_eq!(state.questions.available_permits(), 1);
    Ok(())
}

#[test]
fn a_server_needs_more_slots_than_the_questions() {
    let state = SharedState::new(Vec::new());
    assert_eq!(state.question_limit(), MAX_WAITING_QUESTIONS);
    assert!(state
        .check_question_limit("DNS queries", MAX_WAITING_QUESTIONS + 1)
        .is_ok());
    assert!(matches!(
        state.check_question_limit("DNS queries", MAX_WAITING_QUESTIONS),
        Err(crate::server::ConfigError::QuestionLimit { .. })
    ));
    let config = crate::dns::DnsServerConfig {
        max_concurrent_queries: MAX_WAITING_QUESTIONS,
        ..Default::default()
    };
    assert!(crate::dns::DnsServer::new(config, Arc::new(SharedState::new(Vec::new()))).is_err());
    let config = crate::proxy::TcpProxyConfig {
        max_connections: MAX_WAITING_QUESTIONS,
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
