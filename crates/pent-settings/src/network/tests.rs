use super::*;

#[test]
fn test_network_mode_repr_rejects_unknown_keys() {
    #[derive(Deserialize)]
    struct Wrapper {
        #[allow(dead_code)] // the test checks only the parse result
        network: NetworkMode,
    }
    for toml in [
        "[network]\nmode = \"blocked\"\nproxy = 1\n",
        "[network]\nmode = \"proxy_only\"\ndns_port = 53\n",
    ] {
        assert!(toml::from_str::<Wrapper>(toml).is_err(), "{toml:?}");
    }
    assert!(toml::from_str::<Wrapper>("[network]\nmode = \"proxy_only\"\n").is_ok());
}

/// Each value of the `mode` key gives the matching [`NetworkMode`].
#[test]
fn test_network_mode_parses_each_mode() {
    let cases = [
        ("unrestricted", NetworkMode::Unrestricted),
        ("localhost_only", NetworkMode::LocalhostOnly),
        ("blocked", NetworkMode::Blocked),
        (
            "proxy_only",
            NetworkMode::ProxyOnly {
                proxy_addr: default_proxy_addr(),
                dns_port: 0,
            },
        ),
    ];
    for (mode, expected) in cases {
        let parsed: Result<NetworkMode, _> = toml::from_str(&format!("mode = \"{mode}\"\n"));
        assert!(parsed.is_ok(), "{mode}: {parsed:?}");
        assert_eq!(parsed.ok(), Some(expected), "{mode}");
    }
    assert!(toml::from_str::<NetworkMode>("mode = \"none\"\n").is_err());
    assert!(toml::from_str::<NetworkMode>("mode = \"blocked\"\nextra = 1\n").is_err());
}
