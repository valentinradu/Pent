
use super::*;

#[test]
fn ssh_private_keys_match_but_public_keys_do_not() {
    let home = Path::new("/home/u");
    let rules = guard_rules(home);
    let read = GuardAccess::Read;
    assert_eq!(
        classify(&rules, &home.join(".ssh/id_ed25519"), read),
        Some(CREDENTIAL)
    );
    assert_eq!(
        classify(&rules, &home.join(".ssh/id_ed25519.pub"), read),
        None
    );
    assert_eq!(classify(&rules, &home.join(".ssh/known_hosts"), read), None);
}

#[test]
fn persistence_is_write_only() {
    let home = Path::new("/home/u");
    let rules = guard_rules(home);
    let rc = home.join(".bashrc");
    assert_eq!(classify(&rules, &rc, GuardAccess::Read), None);
    assert_eq!(classify(&rules, &rc, GuardAccess::Write), Some(PERSISTENCE));
}

#[test]
fn ssh_private_keys_with_other_names_match() {
    let home = Path::new("/home/u");
    let rules = guard_rules(home);
    let read = GuardAccess::Read;
    for key in [
        ".ssh/github_rsa",
        ".ssh/work.pem",
        ".ssh/deploy_key",
        ".ssh/keys/id_ed25519",
        ".ssh/old/server_ed25519",
    ] {
        assert_eq!(
            classify(&rules, &home.join(key), read),
            Some(CREDENTIAL),
            "{key}"
        );
    }
    for other in [
        ".ssh/known_hosts",
        ".ssh/authorized_keys",
        ".ssh/config",
        ".ssh/github_rsa.pub",
    ] {
        assert_eq!(classify(&rules, &home.join(other), read), None, "{other}");
    }
}

#[test]
fn name_patterns_are_a_prefix_or_a_suffix() {
    assert!(name_matches("id_", "id_rsa"));
    assert!(!name_matches("id_", "my_id_rsa"));
    assert!(name_matches("*_rsa", "github_rsa"));
    assert!(!name_matches("*_rsa", "rsa_github"));
    assert!(name_matches("*", "anything"));
}

#[test]
fn pent_files_follow_the_xdg_directories() {
    let home = Path::new("/home/u");
    let dirs = [
        PathBuf::from("/home/u/dotfiles/config/pent"),
        PathBuf::from("/home/u/dotfiles/state/pent"),
    ];
    let rules = guard_rules_with(home, &dirs);
    for path in [
        "/home/u/dotfiles/config/pent/trusted.toml",
        "/home/u/dotfiles/state/pent/drafts/x.toml",
        // The default locations stay in the list.
        "/home/u/.config/pent/profiles/x.toml",
    ] {
        assert_eq!(
            classify(&rules, Path::new(path), GuardAccess::Write),
            Some(Class::Pent),
            "{path}"
        );
    }
    // Without the directories, the rules cover only the defaults.
    assert_eq!(
        classify(
            &guard_rules(home),
            Path::new("/home/u/dotfiles/config/pent/trusted.toml"),
            GuardAccess::Write,
        ),
        None
    );
}

#[test]
fn sudo_anywhere_is_escalation() {
    let rules = guard_rules(Path::new("/home/u"));
    assert_eq!(
        classify(
            &rules,
            Path::new("/run/wrappers/bin/sudo"),
            GuardAccess::ExecName
        ),
        Some(PRIVILEGE_ESCALATION)
    );
}
