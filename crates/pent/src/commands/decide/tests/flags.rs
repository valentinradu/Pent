//! The tests of the flags of `pent run` as the rules of the flag layer.

use super::*;

/// `-w` is an answer in advance for the whole workspace: list, read,
/// write and exec in its subtree, for this run only.
#[test]
fn the_workspace_flag_gives_each_kind_in_its_subtree() {
    let flags = FlagLists {
        workspace: Some(Path::new("/srv/ws")),
        read: &[],
        write: &[],
        execute: &[],
        allow: &[],
        unix_sockets: &[],
        localhost: &[],
    }
    .rules(key(), Path::new("/home/u"));
    let texts: Vec<String> = flags.rules.iter().map(|r| r.target.to_string()).collect();
    assert_eq!(
        texts,
        vec![
            "list /srv/ws/**",
            "read /srv/ws/**",
            "write /srv/ws/**",
            "exec /srv/ws/**",
        ]
    );
    let chain = Decider::new(flags, set(vec![]), classes(), None);
    assert_eq!(
        chain.known(&read("/srv/ws/src/main.rs")),
        Some(DecidedBy::Flag(Decision::Allow))
    );
    assert_eq!(chain.known(&read("/srv/other")), None);
}

/// A flag path that goes through a link gives a rule for each form, so
/// a request in either form finds the flag.
#[test]
fn a_flag_through_a_link_gives_both_forms() {
    let temp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(temp.path()).unwrap();
    std::fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
    let read = [root.join("link")];
    let flags = FlagLists {
        workspace: Some(&root.join("link")),
        read: &read,
        write: &[],
        execute: &[],
        allow: &[],
        unix_sockets: &[],
        localhost: &[],
    }
    .rules(key(), &root);
    let texts: Vec<String> = flags.rules.iter().map(|r| r.target.to_string()).collect();
    for form in ["link", "real"] {
        let want = format!("read {}/**", root.join(form).display());
        assert_eq!(
            texts.iter().filter(|t| **t == want).count(),
            2,
            "{want}: {texts:?}"
        );
        let want = format!("write {}/**", root.join(form).display());
        assert!(texts.contains(&want), "{want}: {texts:?}");
    }
}

/// A flag over a sensitive location applies, with a warning; a flag
/// over the files of pent gets a note that they stay hidden.
#[test]
fn a_flag_over_a_guard_location_gives_a_warning() {
    let classes = Classes::new(
        Path::new("/home/u"),
        &[PathBuf::from("/home/u/.config/pent")],
    );
    let lines = |write: &[PathBuf]| {
        let flags = FlagLists {
            workspace: None,
            read: &[],
            write,
            execute: &[],
            allow: &[],
            unix_sockets: &[],
            localhost: &[],
        }
        .rules(key(), Path::new("/home/u"));
        flag_warnings(&flags, &classes)
    };
    let config = lines(&[PathBuf::from("/home/u/.config")]);
    assert_eq!(config.len(), 1, "{config:?}");
    assert!(config[0].contains("a sensitive location"), "{config:?}");
    let pent = lines(&[PathBuf::from("/home/u/.config/pent")]);
    assert_eq!(pent.len(), 1, "{pent:?}");
    assert!(pent[0].contains("stay hidden"), "{pent:?}");
    assert!(lines(&[PathBuf::from("/home/u/src/app")]).is_empty());
}

#[test]
fn the_flags_become_rules_of_the_flag_layer() {
    let read = [PathBuf::from("data"), PathBuf::from("/etc/x")];
    let allow = ["api.example.com".to_string(), "*.com".to_string()];
    let port = [NonZeroU16::new(8080).unwrap()];
    let flags = FlagLists {
        workspace: None,
        read: &read,
        write: &[],
        execute: &[],
        allow: &allow,
        unix_sockets: &[PathBuf::from("/run/y.sock")],
        localhost: &port,
    }
    .rules(key(), Path::new("/ws"));
    let texts: Vec<String> = flags.rules.iter().map(|r| r.target.to_string()).collect();
    // `*.com` covers a public suffix: it stays out of the chain.
    assert_eq!(
        texts,
        vec![
            "read /ws/data/**",
            "read /etc/x/**",
            "domain api.example.com",
            "unix-socket /run/y.sock",
            "localhost 8080",
        ]
    );
}
