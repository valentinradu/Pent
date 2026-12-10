use super::denied::*;
use super::network::*;
use super::start::*;
use super::*;
use crate::cli::NetworkModeArg;
use pent_rules::Outcome;
use pent_sandbox::NetworkMode;
use std::num::NonZeroU16;
use std::path::Path;

// ── resolve_workspace ────────────────────────────────────────────────────

#[test]
fn the_workspace_of_a_run_is_the_flag_the_git_root_or_the_directory() {
    let root = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(root.path()).unwrap();
    let repo = base.join("repo");
    let deep = repo.join("src/lib");
    std::fs::create_dir_all(&deep).unwrap();
    std::fs::create_dir(repo.join(".git")).unwrap();
    let plain = base.join("plain");
    std::fs::create_dir(&plain).unwrap();
    let ws = |flag: Option<&Path>, cwd: &Path| {
        workspace_of_run(flag, cwd).map(|w| w.as_path().to_path_buf())
    };
    assert_eq!(ws(None, &deep), Some(repo.clone()));
    assert_eq!(ws(None, &plain), Some(plain.clone()));
    // The flag wins over the git root.
    assert_eq!(ws(Some(&deep), &deep), Some(deep.clone()));
    // A link to the directory gives the directory.
    let link = base.join("link");
    std::os::unix::fs::symlink(&deep, &link).unwrap();
    assert_eq!(ws(None, &link), Some(repo));
}

#[test]
fn the_workspace_resolves_against_the_cwd_and_must_be_a_directory(
) -> Result<(), Box<dyn std::error::Error>> {
    let temp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(temp.path())?;
    assert!(std::fs::create_dir(root.join("ws")).is_ok());
    assert!(std::fs::write(root.join("file"), "x").is_ok());
    assert_eq!(
        resolve_workspace(Path::new("."), &root.join("ws")).ok(),
        Some(root.join("ws"))
    );
    assert_eq!(
        resolve_workspace(Path::new("../ws"), &root.join("ws")).ok(),
        Some(root.join("ws"))
    );
    assert!(matches!(
        resolve_workspace(Path::new("missing"), &root),
        Err(CliError::Workspace { .. })
    ));
    assert!(matches!(
        resolve_workspace(Path::new("file"), &root),
        Err(CliError::Workspace { .. })
    ));
    Ok(())
}

// ── resolve_network ──────────────────────────────────────────────────────

fn domains() -> Vec<String> {
    vec!["example.com".to_string()]
}

#[test]
fn network_flag_wins_over_everything() {
    let flags = [
        (NetworkModeArg::Unrestricted, NetworkChoice::Unrestricted),
        (NetworkModeArg::Blocked, NetworkChoice::Blocked),
    ];
    for (flag, expected) in flags {
        for allow in [vec![], domains()] {
            for rules in [vec![], domains()] {
                let d = resolve_network(Some(flag), &allow, &rules);
                assert_eq!(
                    d,
                    NetworkDecision {
                        choice: expected,
                        source: NetworkSource::NetworkFlag
                    },
                    "flag {expected:?}, allow {allow:?}, rules {rules:?}"
                );
            }
        }
    }
}

/// The hold names the home of the run only when it is another home.
#[test]
fn the_hold_names_only_another_home() {
    let (real, alt) = (Path::new("/home/u"), Path::new("/srv/alt"));
    assert_eq!(other_home(Some(real), Some(real)), None);
    assert_eq!(other_home(Some(real), None), None);
    assert_eq!(other_home(Some(real), Some(alt)), Some(alt));
    assert_eq!(other_home(None, Some(alt)), Some(alt));
}

/// The classes of a run guard the home of its environment (the FUSE
/// area) and the real home directory of the user.
#[test]
fn the_classes_of_a_run_guard_both_homes() -> Result<(), Box<dyn std::error::Error>> {
    let advisor = pent_settings::AdvisorSettings::default();
    let classes = run_classes(
        Some(Path::new("/home/u")),
        Some(Path::new("/srv/alt")),
        &advisor,
    )
    .ok_or("no classes")?;
    for path in ["/srv/alt/.ssh/id_ed25519", "/home/u/.ssh/id_ed25519"] {
        let request = pent_rules::Request::File {
            kind: pent_rules::FileKind::Read,
            path: pent_rules::RulePath::new(path)?,
        };
        assert!(
            matches!(classes.decide(&request).0, pent_rules::Class::Sensitive(_)),
            "{path} is not sensitive"
        );
    }
    assert!(run_classes(None, None, &advisor).is_none());
    // A sandboxed run with no classes says so.
    assert!(no_classes_warning(false, false).is_some());
    assert!(no_classes_warning(true, false).is_none());
    assert!(no_classes_warning(false, true).is_none());
    Ok(())
}

#[test]
fn allow_flag_wins_over_the_rules() {
    for rules in [vec![], domains()] {
        let d = resolve_network(None, &domains(), &rules);
        assert_eq!(d.choice, NetworkChoice::Proxy);
        assert_eq!(d.source, NetworkSource::AllowFlag);
    }
}

#[test]
fn rule_domains_imply_proxy() {
    let d = resolve_network(None, &[], &domains());
    assert_eq!(d.choice, NetworkChoice::Proxy);
    assert_eq!(d.source, NetworkSource::RuleDomains);
}

#[test]
fn the_default_is_the_proxy_which_asks() {
    let d = resolve_network(None, &[], &[]);
    assert_eq!(d.choice, NetworkChoice::Proxy);
    assert_eq!(d.source, NetworkSource::Default);
    assert_eq!(
        base_network_mode(NetworkChoice::Proxy),
        NetworkMode::Blocked
    );
}

#[test]
fn merge_domains_keeps_order_without_duplicates() {
    let merged = merge_domains(
        &["a.com".to_string(), "b.com".to_string()],
        &["b.com".to_string(), "c.com".to_string()],
    );
    assert_eq!(merged, vec!["a.com", "b.com", "c.com"]);
}

// ── network_warnings ─────────────────────────────────────────────────────

fn decision(choice: NetworkChoice, source: NetworkSource) -> NetworkDecision {
    NetworkDecision { choice, source }
}

#[test]
fn warns_when_allow_is_ignored() {
    let d = decision(NetworkChoice::Blocked, NetworkSource::NetworkFlag);
    let w = network_warnings(d, &domains());
    assert_eq!(w.len(), 1);
    assert!(w.iter().any(|m| m.contains("--allow has no effect")));
}

#[test]
fn no_warning_for_proxy_mode() {
    let d = decision(NetworkChoice::Proxy, NetworkSource::RuleDomains);
    assert!(network_warnings(d, &[]).is_empty());
}

#[test]
fn the_status_names_each_mode_but_the_proxy() {
    assert_eq!(network_status(&NetworkMode::Blocked), Some("blocked"));
    assert_eq!(
        network_status(&NetworkMode::Unrestricted),
        Some("unrestricted")
    );
    assert_eq!(
        network_status(&base_network_mode(NetworkChoice::Proxy)),
        Some("blocked")
    );
}

// ── denied accesses ──────────────────────────────────────────────────────

#[test]
fn denied_message_names_pent_denials() {
    assert_eq!(denied_message(0), None);
    assert_eq!(
        denied_message(3).as_deref(),
        Some("3 accesses denied; see them: pent denials")
    );
    assert_eq!(
        denied_message(1).as_deref(),
        Some("1 access denied; see it: pent denials")
    );
}

#[test]
fn the_denied_count_counts_distinct_refusals_only() {
    let connect = |host: &str, outcome| WatchEvent::Connect {
        host: host.to_string(),
        port: 443,
        protocol: pent_rules::NetProtocol::HttpConnect,
        outcome,
    };
    let mut count = DeniedCount::default();
    count.record(&connect("ok.com", Outcome::Allowed));
    assert_eq!(count.count(), 0);
    count.record(&connect("evil.com", Outcome::Denied));
    count.record(&connect("evil.com", Outcome::Denied));
    count.record(&connect("bad.com", Outcome::Denied));
    assert_eq!(count.count(), 2);
}

#[test]
fn a_key_comes_from_the_flag_or_the_command() {
    let cmd = |w: &[&str]| w.iter().map(ToString::to_string).collect::<Vec<_>>();
    let key = run_key(None, &cmd(&["/home/u/.local/bin/claude", "--resume"]));
    assert!(key.is_ok_and(|k| k.as_str() == "claude"));
    let key = run_key(Some("train"), &cmd(&["python3", "train.py"]));
    let Ok(key) = key else {
        return assert!(key.is_ok(), "{key:?}");
    };
    assert_eq!(key.as_str(), "train");
    assert_eq!(generic_key_warning(&key, Some("train")), None);
    let bad = run_key(Some("a/b"), &cmd(&["x"]));
    assert!(
        matches!(&bad, Err(e) if e.to_string().contains("--key NAME")),
        "{bad:?}"
    );
    let bash = run_key(None, &cmd(&["bash", "-c", "npm test"])).unwrap();
    let warning = generic_key_warning(&bash, None).unwrap_or_default();
    assert!(warning.contains("\"bash\""), "{warning}");
    assert!(warning.contains("--key NAME"), "{warning}");
}

#[test]
fn the_localhost_status_names_the_ports() {
    let port = |n: u16| NonZeroU16::MIN.saturating_add(n - 1);
    let blocked = NetworkMode::Blocked;
    assert_eq!(localhost_status(&blocked, &LocalhostPorts::default()), None);
    assert_eq!(
        localhost_status(&blocked, &LocalhostPorts::new([port(5432)])),
        Some("port 5432".to_string())
    );
    assert_eq!(
        localhost_status(&blocked, &LocalhostPorts::new([port(6379), port(5432)])),
        Some("ports 5432, 6379".to_string())
    );
    assert_eq!(
        localhost_status(
            &NetworkMode::Unrestricted,
            &LocalhostPorts::new([port(5432)])
        ),
        None
    );
    assert_eq!(
        merge_ports(&[port(3), port(2)], &[port(2), port(1)]),
        LocalhostPorts::new([port(1), port(2), port(3)])
    );
    // `--localhost` does not open the port of the advisor.
    let classes = crate::daemon::classes::Classes::new(Path::new("/home/u"), &[])
        .with_pent_ports(&[port(8012)]);
    assert_eq!(
        open_flag_ports(&[port(8012), port(3000)], Some(&classes)),
        vec![port(3000)]
    );
    let flag = resolve_network(Some(NetworkModeArg::Blocked), &[], &[]);
    assert!(blocks_localhost(flag));
    let default = resolve_network(None, &[], &[]);
    assert_eq!(default.choice, NetworkChoice::Proxy);
    assert!(!blocks_localhost(default));
    assert_eq!(closed_ports_source(&[], &[]), None);
    assert_eq!(
        closed_ports_source(&[port(1)], &[]),
        Some("the localhost rules")
    );
    assert_eq!(
        closed_ports_source(&[], &[port(1)]),
        Some("the --localhost flags")
    );
}
