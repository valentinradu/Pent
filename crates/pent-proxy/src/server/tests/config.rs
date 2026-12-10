//! The tests of the configuration: the defaults, the conversion of the
//! settings, and the way of each setting to the two servers.

use super::*;

#[test]
fn test_proxy_config_default() {
    let config = ProxyConfig::default();
    // Port 0 lets OS assign available ports
    assert_eq!(config.dns_bind_addr.port(), 0);
    assert_eq!(config.proxy_bind_addr.port(), 0);
    assert!(config.domain_allowlist.is_empty()); // Injected per-assistant
}

#[test]
fn test_proxy_config_default_uses_system_dns() {
    let config = ProxyConfig::default();
    assert!(config.upstream_dns.is_none()); // Uses /etc/resolv.conf
}

#[test]
fn test_proxy_config_default_timeouts() {
    let config = ProxyConfig::default();
    assert_eq!(config.dns_ttl, std::time::Duration::from_secs(300));
    assert_eq!(
        config.tcp_connect_timeout,
        std::time::Duration::from_secs(30)
    );
    assert_eq!(config.tcp_idle_timeout, std::time::Duration::from_secs(300));
}

#[test]
fn test_proxy_config_with_allowlist() {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    assert_eq!(config.domain_allowlist, vec!["example.com".to_string()]);
}

#[test]
fn test_proxy_config_with_allowlist_preserves_defaults() {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    // Other settings should still be defaults (port 0 = OS assigned)
    assert_eq!(config.dns_bind_addr.port(), 0);
    assert_eq!(config.proxy_bind_addr.port(), 0);
}

#[test]
fn test_proxy_config_with_empty_allowlist() {
    let config = ProxyConfig::with_allowlist(vec![]);
    assert!(config.domain_allowlist.is_empty());
}

#[test]
fn test_proxy_server_new_with_valid_config() {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    let server = ProxyServer::new(config);
    assert!(server.is_ok());
}

#[test]
fn test_proxy_server_new_initializes_filter() -> TestResult {
    let config = ProxyConfig::with_allowlist(vec!["example.com".to_string()]);
    let server = ProxyServer::new(config)?;
    assert!(server.state.is_allowed("example.com"));
    assert!(!server.state.is_allowed("other.com"));
    Ok(())
}

#[test]
fn test_proxy_server_new_initializes_cache() -> TestResult {
    let config = ProxyConfig::default();
    let server = ProxyServer::new(config)?;
    assert!(server.state.cache.is_empty());
    Ok(())
}

#[test]
fn test_try_from_settings_reports_bad_upstream() {
    let settings = pent_settings::ProxySettings {
        upstream_dns: Some(vec!["1.1.1.1:53".to_string(), "not-an-addr".to_string()]),
        ..Default::default()
    };
    let result = ProxyConfig::try_from(&settings);
    assert!(
        matches!(&result, Err(ConfigError::InvalidUpstreamDns { entry, .. }) if entry == "not-an-addr"),
        "expected InvalidUpstreamDns, got {result:?}"
    );
}

#[test]
fn test_try_from_settings_defaults() -> TestResult {
    let config = ProxyConfig::try_from(&pent_settings::ProxySettings::default())?;
    assert_eq!(config.private_destinations, PrivateDestinations::Deny);
    assert_eq!(config.handshake_timeout, std::time::Duration::from_secs(10));
    assert_eq!(config.dns_min_ttl, std::time::Duration::from_secs(30));
    Ok(())
}

#[test]
fn test_proxy_server_new_rejects_non_ascii_allowlist() {
    let config = ProxyConfig::with_allowlist(vec!["b\u{fc}cher.example".to_string()]);
    assert!(matches!(
        ProxyServer::new(config),
        Err(ProxyError::InvalidDomain(_))
    ));
}

/// Each field of the settings reaches the configuration of the proxy.
///
/// `test_try_from_settings_defaults` covers the empty settings. This
/// test covers the branch of each field that the user sets. The policy
/// for destinations that are not public is a security decision: a user
/// who writes `deny` must get `Deny`.
#[test]
fn each_setting_reaches_the_configuration() -> TestResult {
    use pent_settings::ProxySettings;

    let settings = ProxySettings {
        upstream_dns: Some(vec!["9.9.9.9:53".to_string()]),
        dns_ttl_seconds: Some(120),
        tcp_connect_timeout_secs: Some(7),
        tcp_idle_timeout_secs: Some(11),
        private_destinations: Some(pent_settings::PrivateDestinations::Allow),
    };
    let config = ProxyConfig::try_from(&settings)?;
    assert_eq!(config.dns_ttl, std::time::Duration::from_secs(120));
    assert_eq!(
        config.tcp_connect_timeout,
        std::time::Duration::from_secs(7)
    );
    assert_eq!(config.tcp_idle_timeout, std::time::Duration::from_secs(11));
    assert_eq!(config.private_destinations, PrivateDestinations::Allow);
    assert_eq!(
        config.upstream_dns,
        Some(vec!["9.9.9.9:53".parse::<SocketAddr>()?])
    );

    // "deny" stays "deny".
    let settings = ProxySettings {
        private_destinations: Some(pent_settings::PrivateDestinations::Deny),
        ..ProxySettings::default()
    };
    let config = ProxyConfig::try_from(&settings)?;
    assert_eq!(config.private_destinations, PrivateDestinations::Deny);
    Ok(())
}

/// Each setting of a [`ProxyConfig`] reaches the DNS server
/// configuration and the TCP proxy configuration. The test uses values
/// that differ from the defaults, so a lost field shows.
#[test]
fn test_the_config_carries_each_setting_to_the_dns_server_and_the_proxy() -> TestResult {
    use std::time::Duration;

    let upstream: SocketAddr = "203.0.113.9:53".parse()?;
    let config = ProxyConfig {
        dns_ttl: Duration::from_secs(111),
        dns_min_ttl: Duration::from_secs(22),
        tcp_connect_timeout: Duration::from_secs(33),
        tcp_idle_timeout: Duration::from_secs(44),
        handshake_timeout: Duration::from_secs(55),
        private_destinations: PrivateDestinations::Allow,
        upstream_dns: Some(vec![upstream]),
        ..Default::default()
    };

    let dns_addr: SocketAddr = "127.0.0.1:25401".parse()?;
    let dns = config.dns_config(dns_addr);
    assert_eq!(dns.bind_addr, dns_addr);
    assert_eq!(dns.ttl, Duration::from_secs(111));
    assert_eq!(dns.min_ttl, Duration::from_secs(22));
    assert_eq!(dns.upstream, Some(vec![upstream]));

    let proxy_addr: SocketAddr = "127.0.0.1:29401".parse()?;
    let tcp = config.tcp_config(proxy_addr);
    assert_eq!(tcp.bind_addr, proxy_addr);
    assert_eq!(tcp.connect_timeout, Duration::from_secs(33));
    assert_eq!(tcp.idle_timeout, Duration::from_secs(44));
    assert_eq!(tcp.handshake_timeout, Duration::from_secs(55));
    assert_eq!(tcp.private_destinations, PrivateDestinations::Allow);
    Ok(())
}
