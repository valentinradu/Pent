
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
use super::*;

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
fn test_sandbox_paths_merge() {
    let base = SandboxPaths {
        traversal: vec!["/".to_string()],
        read: vec!["/usr/lib".to_string()],
        execute: vec!["/usr/bin".to_string()],
        read_write: vec!["/tmp".to_string()],
    };
    let extra = SandboxPaths {
        traversal: vec![],
        read: vec!["/opt/foo".to_string()],
        execute: vec!["/usr/bin".to_string(), "/usr/local/bin".to_string()],
        read_write: vec!["/tmp".to_string(), "/var".to_string()],
    };
    let merged = base.merge(extra);
    assert_eq!(merged.traversal, vec!["/"]);
    assert_eq!(merged.read, vec!["/usr/lib", "/opt/foo"]);
    // /usr/bin deduplicated
    assert_eq!(merged.execute, vec!["/usr/bin", "/usr/local/bin"]);
    // /tmp deduplicated
    assert_eq!(merged.read_write, vec!["/tmp", "/var"]);
}

#[test]
fn test_sandbox_paths_expand_paths() {
    let paths = SandboxPaths {
        traversal: vec!["/".to_string()],
        read: vec!["/usr/lib".to_string()],
        execute: vec!["/usr/bin".to_string()],
        read_write: vec!["/tmp".to_string()],
    };
    let (traversal, read, execute, read_write) = paths.expand_paths();
    assert_eq!(traversal, vec![(PathBuf::from("/"), false)]);
    assert_eq!(read, vec![(PathBuf::from("/usr/lib"), false)]);
    assert_eq!(execute, vec![(PathBuf::from("/usr/bin"), false)]);
    assert_eq!(read_write, vec![(PathBuf::from("/tmp"), false)]);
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
fn test_validate_no_rw_globs() {
    let ok = SandboxPaths {
        read_write: vec!["~/.claude.json".to_string()],
        ..Default::default()
    };
    assert!(ok.validate_no_rw_globs().is_ok());
    let bad = SandboxPaths {
        read_write: vec!["~/.claude.json*".to_string()],
        ..Default::default()
    };
    let err = bad.validate_no_rw_globs().unwrap_err();
    assert_eq!(err.entry, "~/.claude.json*");
    assert!(err.to_string().contains("glob"));
}

#[test]
fn test_expand_tilde() {
    let home = Path::new("/home/u");
    assert_eq!(expand_tilde(Path::new("~"), Some(home)), home);
    assert_eq!(
        expand_tilde(Path::new("~/a/b"), Some(home)),
        PathBuf::from("/home/u/a/b")
    );
    assert_eq!(
        expand_tilde(Path::new("~other/a"), Some(home)),
        PathBuf::from("~other/a")
    );
    assert_eq!(
        expand_tilde(Path::new("/a"), Some(home)),
        PathBuf::from("/a")
    );
    assert_eq!(expand_tilde(Path::new("~/a"), None), PathBuf::from("~/a"));
}

#[test]
fn test_resolve_relative() {
    let mut paths = SandboxPaths {
        read_write: ["out", "../up", "/abs", "~/h", "g*"]
            .iter()
            .map(ToString::to_string)
            .collect(),
        ..Default::default()
    };
    paths.resolve_relative(Path::new("/ws"));
    assert_eq!(
        paths.read_write,
        vec!["/ws/out", "/ws/../up", "/abs", "~/h", "/ws/g*"]
    );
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

/// A lone `~` expands to the home directory, with no separator at the
/// end. A path under `~` keeps the rest of the path.
#[test]
fn test_expand_tilde_gives_the_home_directory_without_a_trailing_separator() {
    let home = Path::new("/home/u");
    assert_eq!(
        expand_tilde(Path::new("~"), Some(home)).as_os_str(),
        home.as_os_str()
    );
    assert_eq!(
        expand_tilde(Path::new("~/a/b"), Some(home)),
        PathBuf::from("/home/u/a/b")
    );
    assert_eq!(
        expand_tilde(Path::new("~other/a"), Some(home)),
        PathBuf::from("~other/a"),
        "only the component \"~\" expands"
    );
    assert_eq!(
        expand_tilde(Path::new("~/a"), None),
        PathBuf::from("~/a"),
        "the path stays when the home directory is not known"
    );
}

/// [`expand_and_join`] expands `~`, keeps an absolute path and joins a
/// relative path to the base.
#[test]
fn expand_and_join_expands_the_tilde_and_joins_a_relative_path() {
    let home = Some(Path::new("/home/u"));
    let base = Path::new("/ws");
    let join = |p: &str| expand_and_join_with(Path::new(p), home, base);
    assert_eq!(join("~").as_os_str(), "/home/u");
    assert_eq!(join("~/x"), PathBuf::from("/home/u/x"));
    assert_eq!(join("/abs/x"), PathBuf::from("/abs/x"));
    assert_eq!(join("rel/x"), PathBuf::from("/ws/rel/x"));
    assert_eq!(
        join("~other/x"),
        PathBuf::from("/ws/~other/x"),
        "only the component \"~\" expands"
    );
    assert_eq!(
        join("").as_os_str(),
        "/ws",
        "an empty path gives the base, with no separator at the end"
    );
    assert_eq!(
        join("../up").as_os_str(),
        "/ws/../up",
        "the function does not remove `..`"
    );
    assert_eq!(
        expand_and_join_with(Path::new("~/x"), None, base),
        PathBuf::from("/ws/~/x"),
        "without a home directory the `~` stays"
    );
}

/// The `HOME` of the run wins over the home directory of the user. A
/// relative `HOME` of the run is below the working directory of the
/// child.
#[test]
fn child_home_takes_the_home_of_the_run_first() {
    let user = || Some(PathBuf::from("/home/u"));
    let cwd = Path::new("/ws");
    assert_eq!(
        child_home_with(Some("/run/h"), user(), cwd),
        Some(PathBuf::from("/run/h"))
    );
    assert_eq!(child_home_with(None, user(), cwd), user());
    assert_eq!(
        child_home_with(Some("h"), user(), cwd),
        Some(PathBuf::from("/ws/h")),
        "a relative HOME of the run is below the working directory"
    );
    assert_eq!(
        child_home_with(Some(""), user(), cwd),
        None,
        "an empty HOME of the run is no home directory"
    );
    assert_eq!(child_home_with(None, Some(PathBuf::from("rel")), cwd), None);
    assert_eq!(child_home_with(None, None, cwd), None);
}

/// [`expand_home`] expands a leading `~` and keeps every other path.
#[test]
fn test_expand_home_keeps_an_absolute_path_and_expands_a_tilde() {
    assert_eq!(expand_home(Path::new("/abs/x")), PathBuf::from("/abs/x"));
    assert_eq!(
        expand_home(Path::new("relative/x")),
        PathBuf::from("relative/x")
    );
    match dirs::home_dir() {
        Some(home) => assert_eq!(expand_home(Path::new("~/x")), home.join("x")),
        // Without a home directory the path does not change.
        None => assert_eq!(expand_home(Path::new("~/x")), PathBuf::from("~/x")),
    }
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
