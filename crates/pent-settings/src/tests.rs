use super::*;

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
