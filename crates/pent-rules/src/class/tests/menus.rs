//! The tests of the width menu: the subtrees of a file, the wildcards of a
//! domain, and the menu of a sensitive access.

use super::*;

#[test]
fn a_file_menu_goes_up_to_the_home_directory() {
    let p = path("/home/u/.cargo/registry/src/x.rs");
    let read = Access::File {
        kind: FileKind::Read,
        path: &p,
    };
    assert_eq!(
        menu(&read),
        [
            "Read =/home/u/.cargo/registry/src/x.rs",
            "Read /home/u/.cargo/registry/src/**",
            "Read /home/u/.cargo/registry/**",
        ]
    );
    // No `~/.cargo/**`: it holds the credentials of cargo, which the
    // guard list names.
    // A file in the home root gets only the exact path.
    let p = path("/home/u/.claude.json");
    let write = Access::File {
        kind: FileKind::Write,
        path: &p,
    };
    assert_eq!(menu(&write), ["Write =/home/u/.claude.json"]);
}

#[test]
fn a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential() {
    let read = |p: &str| {
        let p = path(p);
        menu(&Access::File {
            kind: FileKind::Read,
            path: &p,
        })
    };
    // `~/.config` holds `~/.config/pent` and the guard list; the menu
    // stops below it.
    assert_eq!(
        read("/home/u/.config/foo/x"),
        ["Read =/home/u/.config/foo/x", "Read /home/u/.config/foo/**"]
    );
    // `~/.local/share` holds `~/.local/share/pent`.
    let local = read("/home/u/.local/share/app/x");
    assert!(
        local.contains(&"Read /home/u/.local/share/app/**".to_string()),
        "{local:?}"
    );
    assert!(
        !local.iter().any(|m| m == "Read /home/u/.local/share/**"),
        "{local:?}"
    );
    assert!(
        !local.iter().any(|m| m == "Read /home/u/.local/**"),
        "{local:?}"
    );
    // Only a location of the guard list: `~/.cargo` holds the
    // credentials of cargo.
    let cargo = read("/home/u/.cargo/registry/x");
    assert!(
        cargo.contains(&"Read /home/u/.cargo/registry/**".to_string()),
        "{cargo:?}"
    );
    assert!(
        !cargo.iter().any(|m| m == "Read /home/u/.cargo/**"),
        "{cargo:?}"
    );
    // Only a directory of pent: `~/.local/state` holds
    // `~/.local/state/pent`.
    let state = read("/home/u/.local/state/app/x");
    assert!(
        state.contains(&"Read /home/u/.local/state/app/**".to_string()),
        "{state:?}"
    );
    assert!(
        !state.iter().any(|m| m == "Read /home/u/.local/state/**"),
        "{state:?}"
    );
}

#[test]
fn a_file_menu_outside_home_stops_below_the_root() {
    let p = path("/opt/tool/bin/run");
    let exec = Access::File {
        kind: FileKind::Exec,
        path: &p,
    };
    assert_eq!(
        menu(&exec),
        [
            "Exec =/opt/tool/bin/run",
            "Exec /opt/tool/bin/**",
            "Exec /opt/tool/**",
        ]
    );
}

#[test]
fn a_list_menu_starts_with_the_directory_itself() {
    let p = path("/home/u/notes/2026");
    let list = Access::File {
        kind: FileKind::List,
        path: &p,
    };
    assert_eq!(
        menu(&list),
        [
            "List =/home/u/notes/2026",
            "List /home/u/notes/2026/**",
            "List /home/u/notes/**",
        ]
    );
    let home = path("/home/u");
    let list_home = Access::File {
        kind: FileKind::List,
        path: &home,
    };
    assert_eq!(menu(&list_home), ["List =/home/u"]);
}

#[test]
fn a_sensitive_access_gets_only_the_exact_target_and_pent_gets_none() {
    let key = path("/home/u/.ssh/id_ed25519");
    assert_eq!(
        menu(&Access::File {
            kind: FileKind::Read,
            path: &key
        }),
        ["Read =/home/u/.ssh/id_ed25519"]
    );
    let docker = path("/run/docker.sock");
    assert_eq!(
        menu(&Access::UnixSocket(&docker)),
        ["unix /run/docker.sock"]
    );
    assert_eq!(menu(&Access::Localhost(port(9222))), ["localhost:9222"]);
    let rules = path("/home/u/.local/state/pent/rules/claude.toml");
    assert!(menu(&Access::File {
        kind: FileKind::Write,
        path: &rules
    })
    .is_empty());
}

#[test]
fn a_domain_menu_stops_at_the_registrable_domain() {
    let name = domain("a.b.example.com");
    assert_eq!(
        menu(&Access::Domain(&name)),
        [
            "a.b.example.com",
            "*.b.example.com",
            "**.b.example.com",
            "**.example.com",
        ]
    );
    let name = domain("registry.npmjs.org");
    assert_eq!(
        menu(&Access::Domain(&name)),
        ["registry.npmjs.org", "*.npmjs.org", "**.npmjs.org"]
    );
    // The registrable domain itself has no wildcard below a suffix.
    let name = domain("example.co.uk");
    assert_eq!(menu(&Access::Domain(&name)), ["example.co.uk"]);
    // A site on a shared host gets no wildcard over the other sites.
    let name = domain("user.github.io");
    assert_eq!(menu(&Access::Domain(&name)), ["user.github.io"]);
    let name = domain("com");
    assert_eq!(menu(&Access::Domain(&name)), ["com"]);
}

#[test]
fn each_menu_entry_covers_the_access() {
    use crate::rule::{Decision, Rule, RuleKey, RuleSet, Source};
    let p = path("/home/u/.cargo/registry/src/x.rs");
    let name = domain("a.b.example.com");
    let accesses = [
        Access::File {
            kind: FileKind::Read,
            path: &p,
        },
        Access::File {
            kind: FileKind::List,
            path: &p,
        },
        Access::Domain(&name),
        Access::Localhost(port(5432)),
    ];
    let key: RuleKey = "k".parse().unwrap_or_else(|e| panic!("{e}"));
    for access in accesses {
        for target in classifier().widths(&access) {
            let set = RuleSet {
                key: key.clone(),
                rules: vec![Rule {
                    target: target.clone(),
                    decision: Decision::Allow,
                    source: Source::Human,
                    created: std::time::SystemTime::UNIX_EPOCH,
                    workspace: None,
                }],
            };
            assert_eq!(
                set.decide(&access),
                Some(Decision::Allow),
                "{target:?} must cover {access:?}"
            );
        }
    }
}
