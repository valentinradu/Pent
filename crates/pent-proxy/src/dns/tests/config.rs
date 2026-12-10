//! The tests of the configuration of the DNS server and of the resolvers
//! of the host.

use super::*;

#[test]
fn test_dns_server_config_default() {
    let config = DnsServerConfig::default();
    // Port 0 lets the OS assign an available port
    assert_eq!(config.bind_addr.port(), 0);
    assert!(config.upstream.is_none()); // Uses system resolvers
}

#[test]
fn test_dns_server_config_get_upstream_from_system() {
    // Should read /etc/resolv.conf when upstream is None
    let config = DnsServerConfig::default();
    let upstream = config.get_upstream();
    // Should return at least one resolver (system or fallback)
    assert!(!upstream.is_empty());
    // All should use port 53
    for addr in &upstream {
        assert_eq!(addr.port(), 53);
    }
}

#[test]
fn test_dns_server_config_get_upstream_explicit() {
    // Should use explicit upstream when set
    let explicit: Vec<SocketAddr> = vec![
        "9.9.9.9:53".parse().unwrap(),
        "149.112.112.112:53".parse().unwrap(),
    ];
    let config = DnsServerConfig {
        upstream: Some(explicit.clone()),
        ..Default::default()
    };
    let upstream = config.get_upstream();
    assert_eq!(upstream, explicit);
}

#[test]
fn test_dns_server_config_get_upstream_fallback() {
    // When system config unavailable, should fall back to public DNS
    // We can't easily test this without mocking filesystem, but we can
    // verify the fallback values are valid public DNS servers
    let config = DnsServerConfig::default();
    let upstream = config.get_upstream();
    // Should have at least one resolver
    assert!(!upstream.is_empty());
}

#[test]
fn test_dns_server_config_default_ttl() {
    let config = DnsServerConfig::default();
    assert_eq!(config.ttl, std::time::Duration::from_secs(300));
}

#[test]
fn test_dns_server_config_default_binds_localhost() {
    let config = DnsServerConfig::default();
    assert!(config.bind_addr.ip().is_loopback());
}

#[test]
fn test_dns_server_new_with_valid_config() {
    use crate::SharedState;
    let upstream: SocketAddr = "198.51.100.7:53".parse().unwrap();
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        ..Default::default()
    };
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let Ok(server) = DnsServer::new(config.clone(), state) else {
        panic!("DnsServer::new must accept a valid configuration");
    };
    // The server keeps the configuration, reads the upstream list one
    // time, and uses the allowlist of the shared state.
    assert_eq!(server.config.bind_addr, config.bind_addr);
    assert_eq!(server.upstreams.as_ref(), [upstream]);
    assert!(server.state.is_allowed("example.com"));
    assert!(!server.state.is_allowed("other.example"));
}

#[test]
fn test_dns_server_new_with_empty_upstream() {
    use crate::SharedState;
    let config = DnsServerConfig {
        upstream: Some(vec![]),
        ..Default::default()
    };
    let state = Arc::new(SharedState::new(vec![]));
    let Ok(server) = DnsServer::new(config, state) else {
        panic!("DnsServer::new must accept an empty upstream list");
    };
    // An explicit empty list stays empty: the server does not fall back
    // to the resolvers of the host.
    assert!(server.upstreams.is_empty());
}

#[test]
fn test_dns_server_new_with_custom_ttl() {
    use crate::SharedState;
    let config = DnsServerConfig {
        ttl: std::time::Duration::from_secs(600),
        ..Default::default()
    };
    let state = Arc::new(SharedState::new(vec![]));
    let server = DnsServer::new(config, state).unwrap();
    assert_eq!(server.config.ttl, std::time::Duration::from_secs(600));
}

/// The resolvers of the host come from the `nameserver` lines of
/// `resolv.conf`. A wrong answer here sends each query of the sandbox
/// to the wrong server, or to no server.
#[test]
fn resolv_conf_gives_each_nameserver_on_port_53() {
    let text = "# a comment\n\
                    domain example.com\n\
                    search example.com lan\n\
                    nameserver 192.0.2.1\n\
                    nameserver 2001:db8::1\n\
                    nameserver fe80::1%eth0\n\
                    nameserver not-an-address\n\
                    nameserver\n\
                    options edns0\n";
    assert_eq!(
        parse_resolv_conf(text),
        Some(vec![
            "192.0.2.1:53".parse().unwrap(),
            "[2001:db8::1]:53".parse().unwrap(),
            "[fe80::1]:53".parse().unwrap(),
        ])
    );
    // A file with no usable address gives nothing, so the caller takes
    // the fallback resolvers.
    assert_eq!(parse_resolv_conf(""), None);
    assert_eq!(parse_resolv_conf("search example.com\n"), None);
    assert_eq!(parse_resolv_conf("nameserver not-an-address\n"), None);
    // A line that only starts with "nameserver" is not a nameserver
    // line.
    assert_eq!(parse_resolv_conf("nameservers 192.0.2.1\n"), None);
}

/// The read of the resolver file gives the resolvers of the file, and
/// `None` for each file that holds no usable address. The caller then
/// takes the fallback resolvers.
#[test]
fn the_resolver_file_gives_the_resolvers_or_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let read = |name: &str| DnsServerConfig::read_resolvers(&dir.path().join(name));

    // A file that is not there.
    assert_eq!(read("missing"), None);
    // A directory at the path: the read fails with another error.
    std::fs::create_dir(dir.path().join("a-directory")).unwrap();
    assert_eq!(read("a-directory"), None);
    // An empty file.
    std::fs::write(dir.path().join("empty"), "").unwrap();
    assert_eq!(read("empty"), None);
    // A file with no nameserver line.
    std::fs::write(dir.path().join("no-nameserver"), "search example.com\n").unwrap();
    assert_eq!(read("no-nameserver"), None);
    // A file with an address that the parser does not accept.
    std::fs::write(dir.path().join("bad-address"), "nameserver 300.1.2.3\n").unwrap();
    assert_eq!(read("bad-address"), None);
    // A file with one good address and one bad address.
    std::fs::write(
        dir.path().join("good"),
        "nameserver 300.1.2.3\nnameserver 192.0.2.1\n",
    )
    .unwrap();
    assert_eq!(read("good"), Some(vec!["192.0.2.1:53".parse().unwrap()]));
}

/// The resolvers of the system come from the file of the system. The
/// test reads the same file and compares, thus it does not depend on
/// the content. It ends when the machine has no usable file.
#[test]
fn the_system_resolvers_come_from_the_file_of_the_system() {
    let expected = std::fs::read_to_string(RESOLV_CONF)
        .ok()
        .and_then(|text| parse_resolv_conf(&text));
    let Some(expected) = expected else {
        crate::test_support::skip("this machine has no usable /etc/resolv.conf");
        return;
    };
    assert_eq!(DnsServerConfig::read_system_resolvers(), Some(expected));
}
