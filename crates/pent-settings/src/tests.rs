use super::*;

#[test]
fn the_advisor_has_its_section_and_the_old_one_says_where_it_went() {
    assert_eq!(
        PentConfig::parse("").unwrap().advisor,
        AdvisorSettings::default()
    );
    let protected = PentConfig::parse(
        "[advisor]\nprotect = [\"/m/models\", \"/etc/llama-swap.yaml\"]\nports = [5800, 5801]\n",
    )
    .unwrap()
    .advisor;
    assert_eq!(
        protected.protect_paths(None),
        [
            PathBuf::from("/m/models"),
            PathBuf::from("/etc/llama-swap.yaml")
        ]
    );
    let tilde = PentConfig::parse("[advisor]\nprotect = [\"~/models\"]\n")
        .unwrap()
        .advisor;
    assert_eq!(
        tilde.protect_paths(Some(Path::new("/home/u"))),
        [PathBuf::from("/home/u/models")]
    );
    assert_eq!(
        protected.ports.iter().map(|p| p.get()).collect::<Vec<_>>(),
        [5800, 5801]
    );
    assert!(PentConfig::parse("[advisor]\nports = [0]\n").is_err());
    // The old section names the new one.
    let old = PentConfig::parse("[judge]\nserver = \"http://127.0.0.1:8012\"\n");
    assert!(
        matches!(&old, Err(SettingsError::MovedKey { message, .. }) if message.contains("it is [advisor]")),
        "{old:?}"
    );
    for bad in [
        "[advisor]\nmodel = \"\"\n",
        "[advisor]\nmode = \"recommend\"\n",
        "[advisor]\npath = \"/m/advisor.gguf\"\n",
    ] {
        assert!(PentConfig::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_advisor_server_is_on_loopback_only() {
    let config = PentConfig::parse(
        "[advisor]\nserver = \"http://127.0.0.1:8012\"\nmodel = \"qwen\"\n\
             api_key_file = \"/k/api-key\"\n",
    )
    .unwrap();
    let server = config.advisor.server.unwrap();
    assert_eq!(server.addrs(), ["127.0.0.1:8012".parse().unwrap()]);
    assert_eq!(server.port(), 8012);
    assert_eq!(server.url(), "http://127.0.0.1:8012");
    assert_eq!(config.advisor.model.unwrap().as_str(), "qwen");
    assert_eq!(
        config.advisor.api_key_file.as_deref(),
        Some(Path::new("/k/api-key"))
    );
    for (url, addrs) in [
        (
            "http://localhost:8012/",
            &["127.0.0.1:8012", "[::1]:8012"][..],
        ),
        ("http://[::1]:9000", &["[::1]:9000"][..]),
        ("http://[::1]", &["[::1]:80"][..]),
        ("http://127.0.0.1", &["127.0.0.1:80"][..]),
    ] {
        let server = AdvisorServer::try_from(url.to_string()).unwrap();
        let want: Vec<std::net::SocketAddr> = addrs.iter().map(|a| a.parse().unwrap()).collect();
        assert_eq!(server.addrs(), want, "{url}");
    }
    for url in [
        "https://127.0.0.1:8012",
        "http://10.0.0.2:8012",
        "http://example.com:8012",
        "http://127.0.0.1.example.com:80",
        "http://127.0.0.2:8012",
        "http://127.0.0.1:8012/v1",
        "http://127.0.0.1:8012@example.com",
        "http://127.0.0.1:0",
        "http://127.0.0.1:99999",
        "http://:8012",
        "127.0.0.1:8012",
        "http://127.0.0.1:+8012",
        "http://localhost:",
        "http://[::1]:",
        "http://[::1",
        "http://::1:8012",
    ] {
        assert!(AdvisorServer::try_from(url.to_string()).is_err(), "{url}");
    }
    assert!(AdvisorModel::try_from("a\nb".to_string()).is_err());
    // A bidi or zero-width mark would show a name that is not the name.
    let bidi = AdvisorModel::try_from("qw\u{200b}en".to_string());
    assert!(
        matches!(&bidi, Err(e) if e.to_string().contains("no control or format character")),
        "{bidi:?}"
    );
    assert!(AdvisorModel::try_from("a\u{202e}b".to_string()).is_err());
    assert!(AdvisorModel::try_from("m".repeat(257)).is_err());
}

#[test]
fn the_notify_command_is_a_program_and_its_arguments() {
    let config =
        PentConfig::parse("[notify]\ncommand = [\"notify-send\", \"pent\", \"$PENT_PENDING\"]\n")
            .unwrap();
    let command = config.notify.command.unwrap();
    assert_eq!(command.program(), "notify-send");
    assert_eq!(command.args(), ["pent", "$PENT_PENDING"]);
    assert!(PentConfig::parse("").unwrap().notify.command.is_none());
    for bad in [
        "[notify]\ncommand = []\n",
        "[notify]\ncommand = [\"\"]\n",
        "[notify]\ncommand = \"notify-send\"\n",
        "[notify]\ncmd = [\"x\"]\n",
    ] {
        assert!(PentConfig::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn test_parse_empty_config() {
    let config = PentConfig::parse("").unwrap();
    assert!(config.sandbox.mounts.is_empty());
    assert!(config.proxy.upstream_dns.is_none());
}

#[test]
fn test_parse_proxy_tunables() {
    let config = PentConfig::parse(
        "[proxy]\nupstream_dns = [\"1.1.1.1:53\"]\ndns_ttl_seconds = 60\n\
             tcp_connect_timeout_secs = 5\ntcp_idle_timeout_secs = 9\n",
    )
    .unwrap();
    assert_eq!(
        config.proxy.upstream_dns,
        Some(vec!["1.1.1.1:53".to_string()])
    );
    assert_eq!(config.proxy.dns_ttl_seconds, Some(60));
    assert_eq!(config.proxy.tcp_connect_timeout_secs, Some(5));
    assert_eq!(config.proxy.tcp_idle_timeout_secs, Some(9));
}

#[test]
fn test_private_destinations_parse() {
    let global = PentConfig::parse("[proxy]\nprivate_destinations = \"allow\"\n");
    assert!(global.is_ok(), "{global:?}");
    let Ok(global) = global else { return };
    assert_eq!(
        global.proxy.private_destinations,
        Some(PrivateDestinations::Allow)
    );
    assert!(PentConfig::parse("[proxy]\nprivate_destinations = \"maybe\"\n").is_err());
}

#[test]
fn test_old_keys_name_the_new_flow() {
    for (toml, key) in [
        (
            "[proxy]\ndomain_allowlist = [\"a.com\"]\n",
            "`domain_allowlist`",
        ),
        ("[sandbox.paths]\nread = [\"/x\"]\n", "`sandbox.paths`"),
        ("profiles = [\"@npm\"]\n", "`profiles`"),
        (
            "[sandbox.network]\nmode = \"blocked\"\n",
            "`sandbox.network`",
        ),
    ] {
        let err = PentConfig::parse(toml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(key), "{toml:?}: {msg}");
        assert!(msg.starts_with("pent.toml: "), "{toml:?}: {msg}");
        if key != "`sandbox.network`" {
            assert!(msg.contains("pent rules"), "{toml:?}: {msg}");
        }
    }
}

#[test]
fn test_old_key_error_names_the_file() {
    let err = PentConfig::parse_file_contents(
        Path::new("/x/pent.toml"),
        b"[proxy]\ndomain_allowlist = []\n",
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "/x/pent.toml: `domain_allowlist` was removed: pent asks for each domain and keeps \
             the answer as a rule; see `pent rules`"
    );
}

#[test]
fn test_roundtrip_toml() {
    let toml = "[proxy]\nupstream_dns = [\"8.8.8.8:53\"]\n[[sandbox.mounts]]\npath = \"/m\"\n";
    let config = PentConfig::parse(toml).unwrap();
    let serialized = config.to_toml().unwrap();
    let reparsed = PentConfig::parse(&serialized).unwrap();
    assert_eq!(reparsed.proxy.upstream_dns, config.proxy.upstream_dns);
    assert_eq!(reparsed.sandbox.mounts.len(), 1);
}

#[test]
fn test_render_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pent.toml");

    let mut config = PentConfig::default();
    config.proxy.dns_ttl_seconds = Some(42);

    std::fs::write(&path, config.to_toml().unwrap()).unwrap();

    let loaded = PentConfig::load(&path).unwrap();
    assert_eq!(loaded.proxy.dns_ttl_seconds, Some(42));
}

#[test]
fn test_unknown_keys_rejected() {
    for (toml, key) in [
        ("typo = 1\n", "typo"),
        ("[sandbox]\nnetwrk = 1\n", "netwrk"),
        ("[proxy]\ndomain_alowlist = []\n", "domain_alowlist"),
        (
            "[[sandbox.mounts]]\npath = \"/x\"\nread_only = true\n",
            "read_only",
        ),
    ] {
        let result = PentConfig::parse(toml);
        assert!(result.is_err(), "{toml:?} must be rejected");
        if let Err(err) = result {
            assert!(err.to_string().contains(key), "{toml:?}: {err}");
        }
    }
}

#[test]
fn test_parse_file_contents_names_the_file() {
    let err = PentConfig::parse_file_contents(Path::new("/x/pent.toml"), b"[proxy]\nfoo = 1\n")
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("/x/pent.toml"), "{msg}");
    assert!(msg.contains("foo"), "{msg}");
}

#[test]
fn test_mount_readonly_default_true() {
    let config = PentConfig::parse(
        "[[sandbox.mounts]]\npath = \"/a\"\n[[sandbox.mounts]]\npath = \"/b\"\nreadonly = false\n",
    )
    .unwrap();
    assert!(config.sandbox.mounts[0].readonly);
    assert!(!config.sandbox.mounts[1].readonly);
}

#[test]
fn test_resolve_relative_mount_paths() {
    let mut config = PentConfig::parse("[[sandbox.mounts]]\npath = \"mnt\"\n").unwrap();
    config.resolve_relative_paths(Path::new("/ws"));
    assert_eq!(config.sandbox.mounts[0].path, PathBuf::from("/ws/mnt"));
}

#[test]
fn test_settings_error_display() {
    let err = PentConfig::parse("invalid toml :::").unwrap_err();
    assert!(!err.to_string().is_empty());
}
