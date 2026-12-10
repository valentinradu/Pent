//! The tests of the ports on the loopback of the host.

use super::*;

/// The program reaches a port on the loopback of the host only when the
/// port is in the list, by address and by the name `localhost` in any
/// case, with the default settings. The domain allowlist does not need
/// the name `localhost`.
#[tokio::test]
async fn test_enforce_allows_only_the_listed_loopback_ports() {
    let Some((dest, _server)) = local_destination().await else {
        return;
    };
    let Some(port) = NonZeroU16::new(dest.port()) else {
        return;
    };
    let (state, mut rx) = watched_state(&[]);
    let config = TcpProxyConfig {
        localhost_ports: LocalhostPorts::new([port]),
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::SUCCEEDED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );
    let status = http_connect_status(proxy, &format!("localhost:{}", dest.port())).await;
    assert!(status.contains("200"), "{status}");
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "localhost",
            dest.port(),
            NetProtocol::HttpConnect,
            Outcome::Allowed
        )
    );
    let request = socks5_domain_request("LocalHost", dest.port());
    assert_eq!(socks5_reply_code(proxy, &request).await, socks5::SUCCEEDED);
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "localhost",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );

    // Another port on the loopback stays closed, and the event carries
    // the port.
    let other = SocketAddr::new(dest.ip(), dest.port().wrapping_add(1).max(1));
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(other)).await,
        socks5::CONNECTION_NOT_ALLOWED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
            other.port(),
            NetProtocol::Socks5,
            Outcome::Denied
        )
    );
    handle.abort();
}

/// A port in the list opens only a target that names the loopback
/// itself. A domain that resolves to the loopback (DNS rebinding) and
/// the NAT64 form of a loopback address go through the other checks.
#[test]
fn test_only_a_loopback_name_or_address_gets_the_port_rule() {
    let port = NonZeroU16::MIN.saturating_add(5431);
    let (state, _rx) = watched_state(&["rebound.example"]);
    let config = TcpProxyConfig {
        localhost_ports: LocalhostPorts::new([port]),
        ..Default::default()
    };
    let proxy = TcpProxy::new(config, state).unwrap();
    let domain = |host: &str, port: u16| Target::Domain {
        host: host.to_string(),
        port,
    };
    let ip = |text: &str| Target::Ip(text.parse().unwrap());
    let open = |proxy: &TcpProxy, target: &Target| {
        matches!(proxy.local_grant(target), LocalTarget::Open(_))
    };
    let other =
        |proxy: &TcpProxy, target: &Target| matches!(proxy.local_grant(target), LocalTarget::Other);
    let refused = |proxy: &TcpProxy, target: &Target| {
        matches!(proxy.local_grant(target), LocalTarget::Refused(_))
    };
    for target in [
        domain("localhost", 5432),
        domain("LOCALHOST.", 5432),
        domain("api.localhost", 5432),
        ip("127.0.0.1:5432"),
        ip("127.1.2.3:5432"),
        ip("[::1]:5432"),
        ip("[::ffff:127.0.0.1]:5432"),
    ] {
        assert!(open(&proxy, &target), "{target}");
    }
    // Not the loopback: the other checks decide.
    for target in [
        domain("rebound.example", 5432),
        domain("localhost.example", 5432),
        ip("10.0.0.1:5432"),
        ip("[64:ff9b::7f00:1]:5432"),
    ] {
        assert!(other(&proxy, &target), "{target}");
    }
    // The loopback, but a port that the list does not have.
    for target in [domain("localhost", 5433), ip("127.0.0.1:5433")] {
        assert!(refused(&proxy, &target), "{target}");
    }

    // With `private_destinations = "allow"`, the settings still decide
    // a port that the list does not have, as before the port rules.
    let (state, _rx) = watched_state(&["localhost"]);
    let allow = TcpProxy::new(private_allowed(), state).unwrap();
    assert!(other(&allow, &domain("localhost", 5433)));
}

/// The proxy never connects to its own listener, also when the list
/// names its port. A control port of the guard list that the list
/// names is open, as each other listed port; an unlisted one is not.
#[test]
fn test_the_list_opens_each_listed_port_but_the_own_ports() {
    let (state, _rx) = watched_state(&[]);
    let listed = [4321, 5353, 5432, 2375]
        .into_iter()
        .filter_map(NonZeroU16::new)
        .collect();
    let config = TcpProxyConfig {
        bind_addr: "127.0.0.1:4321".parse().unwrap(),
        own_ports: vec![5353],
        localhost_ports: listed,
        ..Default::default()
    };
    let proxy = TcpProxy::new(config, state).unwrap();
    let at = |port: u16| Target::Ip(SocketAddr::from(([127, 0, 0, 1], port)));
    // The listener of the proxy and the DNS server of pent.
    for port in [4321, 5353] {
        assert!(
            matches!(proxy.local_grant(&at(port)), LocalTarget::Own(_)),
            "{port}"
        );
    }
    for port in [2375, 5432] {
        assert!(
            matches!(proxy.local_grant(&at(port)), LocalTarget::Open(_)),
            "{port}"
        );
    }
    for port in [2376, 9222, 5433] {
        assert!(
            matches!(proxy.local_grant(&at(port)), LocalTarget::Refused(_)),
            "{port}"
        );
    }
}

/// A request for a listener of pent gives no watch event, also when
/// the list names its port: no rule can open such a port, so no
/// question must propose it.
#[tokio::test]
async fn test_a_request_for_a_listener_of_pent_gives_no_event() {
    let (state, mut rx) = watched_state(&[]);
    let config = TcpProxyConfig {
        own_ports: vec![9],
        localhost_ports: NonZeroU16::new(9).into_iter().collect(),
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(state, config).await else {
        return;
    };
    let own: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(own)).await,
        socks5::CONNECTION_NOT_ALLOWED
    );
    let event = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(event.is_err(), "the proxy sent an event: {event:?}");
    handle.abort();
}

#[tokio::test]
async fn test_ip_path_event_names_a_loopback_address() {
    let Some((dest, _server)) = local_destination().await else {
        return;
    };
    let (state, mut rx) = watched_state(&[]);
    let config = TcpProxyConfig {
        localhost_ports: NonZeroU16::new(dest.port()).into_iter().collect(),
        ..Default::default()
    };
    let Some((proxy, handle)) = start_proxy(Arc::clone(&state), config).await else {
        return;
    };

    // No cache entry: the event names the IP address.
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::SUCCEEDED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );

    // A cache entry for a loopback address: the event still names the
    // address. The port rule of the loopback applies to it, not the
    // domain. `test_enforce_ip_path_denied_event_uses_cache_domain`
    // checks the name from the cache.
    cache(&state, "api.example", dest.ip());
    assert_eq!(
        socks5_reply_code(proxy, &socks5_ipv4_request(dest)).await,
        socks5::SUCCEEDED
    );
    assert_eq!(
        next_event(&mut rx).await,
        connect_event(
            "127.0.0.1",
            dest.port(),
            NetProtocol::Socks5,
            Outcome::Allowed
        )
    );
    handle.abort();
}

/// A name below `localhost` from the SNI or the `Host` header of a
/// connection to a public address does not name the event: the address
/// does. A loopback address may keep the name.
#[test]
fn a_peeked_localhost_name_never_names_a_public_address() {
    let (state, _rx) = watched_state(&["allowed.com"]);
    let public = Target::Ip("203.0.113.5:443".parse().unwrap());
    let mut record = ConnectRecord::new(&state, Protocol::Socks5, &public);
    record.peeked = Some("x.localhost".to_string());
    assert_eq!(record.host(), "203.0.113.5");
    record.peeked = Some("localhost".to_string());
    assert_eq!(record.host(), "203.0.113.5");
    record.peeked = Some("api.example".to_string());
    assert_eq!(record.host(), "api.example");
    // A localhost name does not hide the name of the cache.
    record.peeked = Some("x.localhost".to_string());
    record.cached = Some("api.example.com".to_string());
    assert_eq!(record.host(), "api.example.com");
    record.discard();
    let local = Target::Ip("127.0.0.1:5432".parse().unwrap());
    let mut record = ConnectRecord::new(&state, Protocol::Socks5, &local);
    record.peeked = Some("db.localhost".to_string());
    assert_eq!(record.host(), "db.localhost");
    record.discard();
}
