//! The reader: the form of a file, and the errors that name a place.

use super::*;

#[test]
fn each_kind_survives_a_round_trip() -> Result<(), RuleFileError> {
    let set = each_kind();
    let text = set.to_toml(home(), now())?;
    let back = parse(&text)?;
    assert!(same_rules(&back.rules, &set.rules), "{text}\n{back:?}");
    assert_eq!(back.defaults, set.defaults);
    // An update with no change gives the same text.
    assert_eq!(update(&back, &text)?, text);
    Ok(())
}

/// The form of a new file is stable: a change of it is a decision.
#[test]
fn the_form_of_a_new_file_is_stable() -> Result<(), RuleFileError> {
    let mut set = RuleSet::new(key());
    set.rules = vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.cargo")),
            Decision::Allow,
        ),
        domain("*.npmjs.org", Decision::Allow),
        Rule {
            workspace: Some(path("/home/u/p")),
            ..file(
                FileKind::Write,
                PathWidth::Subtree(path("/home/u/p")),
                Decision::Allow,
            )
        },
    ];
    let text = set.to_toml(home(), now())?;
    let want = format!(
        "{HEADER}version = 2

[files]
allow.read = [
    # added 2026-12-12
    \"~/.cargo/**\",
]

[network]
allow = [
    # added 2026-12-12
    \"*.npmjs.org\",
]

[workspace.\"~/p\".files]
allow.write = [
    # added 2026-12-12
    \"~/p/**\",
]
"
    );
    assert_eq!(text, want);
    Ok(())
}

#[test]
fn a_hand_file_is_read() -> Result<(), RuleFileError> {
    let set = parse(
        "version = 2
# My rules.
[files]
default = \"deny\"
allow.all = [\"~/work/**\"]   # write and exec
deny.all = [\"~/work/secret\"]

[network]
allow = [\"GitHub.com\"]

[localhost]
deny = [9222]

[workspace.\"~/p\".sockets]
allow = [\"~/p/s.sock\"]
",
    )?;
    let work = PathWidth::Subtree(path("/home/u/work"));
    let want = vec![
        file(FileKind::Write, work.clone(), Decision::Allow),
        file(FileKind::Exec, work, Decision::Allow),
        file(
            FileKind::List,
            PathWidth::Exact(path("/home/u/work/secret")),
            Decision::Deny,
        ),
        domain("github.com", Decision::Allow),
        Rule {
            decision: Decision::Deny,
            ..port(9222)
        },
        Rule {
            target: Target::UnixSocket(path("/home/u/p/s.sock")),
            decision: Decision::Allow,
            workspace: Some(path("/home/u/p")),
        },
    ];
    assert!(same_rules(&set.rules, &want), "{:?}", set.rules);
    assert_eq!(set.defaults.files, Some(PolicyVerdict::Deny));
    assert_eq!(set.defaults.network, None);
    Ok(())
}

#[test]
fn an_unknown_key_is_an_error_that_names_its_place() {
    for (text, want) in [
        ("version = 2\nrule = []\n", "rule"),
        ("version = 2\n[netwrk]\n", "netwrk"),
        (
            "version = 2\n[files]\nallow.reed = [\"/x\"]\n",
            "files.allow.reed",
        ),
        (
            "version = 2\n[files]\ndeny.list = [\"/x\"]\n",
            "files.deny.list",
        ),
        (
            "version = 2\n[network]\npermit = [\"a.com\"]\n",
            "network.permit",
        ),
        (
            "version = 2\n[workspace.\"/p\".net]\n",
            "workspace.\"/p\".net",
        ),
    ] {
        assert_eq!(
            error_place(text),
            Some((want.to_string(), Problem::UnknownKey)),
            "{text}"
        );
    }
}

#[test]
fn a_value_of_the_wrong_type_or_form_is_an_error() {
    for (text, want) in [
        ("version = 2\nfiles = 3\n", Problem::NotA("a table")),
        (
            "version = 2\n[files]\nallow = [\"/x\"]\n",
            Problem::NotA("a table of kinds"),
        ),
        (
            "version = 2\n[network]\nallow = \"a.com\"\n",
            Problem::NotA("a list"),
        ),
        (
            "version = 2\n[network]\nallow = [3]\n",
            Problem::NotA("a string"),
        ),
        (
            "version = 2\n[localhost]\nallow = [\"80\"]\n",
            Problem::NotA("a port number"),
        ),
        ("version = 2\n[localhost]\nallow = [0]\n", Problem::Port(0)),
        (
            "version = 2\n[localhost]\nallow = [65536]\n",
            Problem::Port(65_536),
        ),
        (
            "version = 2\n[files]\ndefault = \"maybe\"\n",
            Problem::BadDefault,
        ),
        (
            "version = 2\n[workspace.\"/p\".files]\ndefault = \"deny\"\n",
            Problem::Nested,
        ),
        (
            "version = 2\n[sockets]\nallow = [\"/run/**\"]\n",
            Problem::Pattern,
        ),
    ] {
        assert_eq!(error_place(text).map(|e| e.1), Some(want), "{text}");
    }
    for bad in [
        "version = 2\n[files]\nallow.read = [\"rel/x\"]\n",
        "version = 2\n[files]\nallow.read = [\"/a/../b\"]\n",
        "version = 2\n[network]\nallow = [\"*.com\"]\n",
        "version = 2\n[workspace.\"rel\".files]\nallow.read = [\"/x\"]\n",
    ] {
        assert!(
            matches!(error_place(bad), Some((_, Problem::Value(_)))),
            "{bad}"
        );
    }
    // A `~` needs the home directory.
    let tilde = RuleSet::from_toml(
        key(),
        "version = 2\n[files]\nallow.read = [\"~/x\"]\n",
        None,
    );
    assert!(
        matches!(
            tilde,
            Err(RuleFileError::Entry {
                problem: Problem::NoHome,
                ..
            })
        ),
        "{tilde:?}"
    );
}

#[test]
fn the_version_comes_first_and_must_be_known() {
    assert_eq!(parse("").err(), Some(RuleFileError::NoVersion));
    assert_eq!(
        parse("version = 1\n[[rule]]\nkind = \"read\"\n").err(),
        Some(RuleFileError::Version(1))
    );
    assert_eq!(
        parse("version = 3\n[new]\nx = 1\n").err(),
        Some(RuleFileError::Version(3))
    );
    assert!(matches!(
        parse("version = \"2\"\n"),
        Err(RuleFileError::Entry {
            problem: Problem::NotA(_),
            ..
        })
    ));
    assert!(matches!(
        parse("version = 2\n[files\n"),
        Err(RuleFileError::Syntax(_))
    ));
}

#[test]
fn an_only_list_is_read_at_the_top_of_its_area() -> Result<(), RuleFileError> {
    let Ok(crates) = "*.crates.io".parse() else {
        panic!("a valid width");
    };
    let set = parse(
        "version = 2\n[network]\nonly = [\"*.crates.io\"]\n[localhost]\nonly = []\n[sockets]\nonly = [\"~/s.sock\"]\n",
    )?;
    assert!(set.rules.is_empty());
    assert_eq!(
        set.only.get(Area::Network),
        Some(&[Target::Domain(crates)][..])
    );
    assert_eq!(set.only.get(Area::Localhost), Some(&[][..]));
    assert_eq!(
        set.only.get(Area::Sockets),
        Some(&[Target::UnixSocket(path("/home/u/s.sock"))][..])
    );
    assert_eq!(set.only.get(Area::Files), None);
    // No `only` for files, and none in a workspace section.
    assert_eq!(
        error_place("version = 2\n[files]\nonly = [\"/x\"]\n"),
        Some(("files.only".to_string(), Problem::UnknownKey))
    );
    assert_eq!(
        error_place("version = 2\n[workspace.\"/p\".network]\nonly = [\"a.com\"]\n").map(|e| e.1),
        Some(Problem::Nested)
    );
    Ok(())
}
