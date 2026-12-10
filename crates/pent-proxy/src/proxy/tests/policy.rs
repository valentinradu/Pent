//! The tests of the decision for a name: the allowlist, the decider, and
//! the name in the TLS SNI or the HTTP `Host` header.

use super::*;

// ========================================================================
// The decider of a domain that the allowlist does not hold
// ========================================================================

/// A decider that gives one decision and keeps each name and deadline
/// that it got.
#[derive(Debug)]
struct FixedDecider {
    decision: crate::DomainVerdict,
    known: Option<crate::DomainVerdict>,
    asked: std::sync::Mutex<Vec<(String, Duration)>>,
}

impl FixedDecider {
    fn new(decision: crate::DomainVerdict) -> Arc<Self> {
        Arc::new(Self {
            decision,
            known: None,
            asked: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn knowing(known: crate::DomainVerdict) -> Arc<Self> {
        Arc::new(Self {
            decision: crate::DomainVerdict::Deny,
            known: Some(known),
            asked: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<(String, Duration)> {
        self.asked.lock().unwrap().clone()
    }
}

impl crate::DomainDecider for FixedDecider {
    fn known(&self, _name: &pent_rules::DomainName) -> Option<crate::DomainVerdict> {
        self.known
    }

    fn decide<'a>(
        &'a self,
        name: &'a pent_rules::DomainName,
        deadline: Duration,
    ) -> crate::DecisionFuture<'a> {
        self.asked
            .lock()
            .unwrap()
            .push((name.to_string(), deadline));
        Box::pin(std::future::ready(self.decision))
    }
}

fn decided_proxy(allowlist: &[&str], decider: &Arc<FixedDecider>) -> TcpProxy {
    let decider: Arc<dyn crate::DomainDecider> = Arc::clone(decider) as _;
    let state = crate::SharedState::new(allowlist.iter().map(|s| (*s).to_string()).collect())
        .with_decider(Some(decider));
    TcpProxy::new(TcpProxyConfig::default(), Arc::new(state)).unwrap()
}

fn domain_target(host: &str) -> Target {
    Target::Domain {
        host: host.to_string(),
        port: 443,
    }
}

#[tokio::test]
async fn a_name_off_the_allowlist_waits_for_the_decider() {
    use crate::DomainVerdict as Decision;
    // `.invalid` never resolves, so a name that the policy permits
    // ends with a DNS error, and a refused name with `DomainBlocked`.
    let target = domain_target("new.invalid");
    let deny = FixedDecider::new(Decision::Deny);
    let proxy = decided_proxy(&[], &deny);
    let mut record = ConnectRecord::new(&proxy.state, Protocol::Socks5, &target);
    let result = proxy.check_target(&target, &mut record).await;
    record.discard();
    assert!(
        matches!(result, Err(ProxyError::DomainBlocked { .. })),
        "{result:?}"
    );
    assert_eq!(
        deny.asked(),
        vec![("new.invalid".to_string(), pent_rules::PROXY_DEADLINE)]
    );

    let allow = FixedDecider::new(Decision::Allow);
    let proxy = decided_proxy(&[], &allow);
    let mut record = ConnectRecord::new(&proxy.state, Protocol::Socks5, &target);
    let result = proxy.check_target(&target, &mut record).await;
    record.discard();
    assert!(
        matches!(result, Err(ProxyError::DnsResolution { .. })),
        "{result:?}"
    );
    assert_eq!(allow.asked().len(), 1);
}

#[tokio::test]
async fn the_allowlist_does_not_ask() {
    use crate::DomainVerdict as Decision;
    let target = domain_target("listed.invalid");
    let decider = FixedDecider::new(Decision::Deny);
    let proxy = decided_proxy(&["listed.invalid"], &decider);
    let mut record = ConnectRecord::new(&proxy.state, Protocol::Socks5, &target);
    let result = proxy.check_target(&target, &mut record).await;
    record.discard();
    assert!(
        matches!(result, Err(ProxyError::DnsResolution { .. })),
        "{result:?}"
    );
    assert!(decider.asked().is_empty());
}

/// A TLS SNI name never waits for a question: the tunnel is open, and
/// the client waits. The name of the request, or a name that DNS
/// resolved to the address, has its decision. Another name needs the
/// list or a decision that the chain knows.
#[tokio::test]
async fn a_sni_name_never_waits_for_a_question() {
    use crate::inspect::tests::client_hello;
    use crate::DomainVerdict as Decision;
    let target = domain_target("a.example");
    let same = client_hello(Some("a.example"));
    let other = client_hello(Some("b.example"));
    // A decider that would allow on a question.
    let decider = FixedDecider::new(Decision::Allow);
    let proxy = decided_proxy(&[], &decider);
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &same)
        .await
        .is_ok());
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &other)
        .await
        .is_err());
    assert!(decider.asked().is_empty(), "a SNI name asked");

    // A known answer for the other name permits it.
    let knowing = FixedDecider::knowing(Decision::Allow);
    let proxy = decided_proxy(&[], &knowing);
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &other)
        .await
        .is_ok());

    // An address whose name DNS resolved: the same name is decided.
    let proxy = decided_proxy(&[], &decider);
    let ip: std::net::IpAddr = "93.184.216.34".parse().unwrap();
    proxy.state.insert_resolved(crate::ResolvedAddress {
        domain: "b.example".to_string(),
        addresses: vec![ip],
        expires_at: std::time::Instant::now() + Duration::from_secs(60),
    });
    let by_ip = Target::Ip(SocketAddr::new(ip, 443));
    assert!(proxy
        .check_requested_host(&by_ip, Inspect::Tls, &other)
        .await
        .is_ok());
    assert!(proxy
        .check_requested_host(&by_ip, Inspect::Tls, &same)
        .await
        .is_err());
    assert!(decider.asked().is_empty());
}

#[tokio::test]
async fn test_check_requested_host_sni() {
    use crate::inspect::tests::client_hello;
    let (state, _rx) = watched_state(&["allowed.com", "cdn.allowed.com"]);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let target = Target::Ip("93.184.216.34:443".parse().unwrap());

    let ok = client_hello(Some("cdn.allowed.com"));
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &ok)
        .await
        .is_ok());

    // No SNI (for example ECH): only the IP-cache check applies.
    let none = client_hello(None);
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &none)
        .await
        .is_ok());

    // Domain fronting: an allowed IP with a SNI that is not allowed.
    let fronted = client_hello(Some("evil.example"));
    assert!(proxy
        .check_requested_host(&target, Inspect::Tls, &fronted)
        .await
        .is_err());
}

#[tokio::test]
async fn test_check_requested_host_http() {
    let (state, _rx) = watched_state(&["allowed.com"]);
    let proxy = TcpProxy::new(TcpProxyConfig::default(), state).unwrap();
    let target = Target::Ip("93.184.216.34:80".parse().unwrap());
    let ok = b"GET / HTTP/1.1\r\nHost: Allowed.com\r\n\r\n";
    let bad = b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n";
    assert!(proxy
        .check_requested_host(&target, Inspect::Http, ok)
        .await
        .is_ok());
    assert!(proxy
        .check_requested_host(&target, Inspect::Http, bad)
        .await
        .is_err());
}
