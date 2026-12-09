
use std::num::NonZeroU16;

use super::*;

const HOME: &str = "/home/u";

fn classifier() -> Classifier {
    Classifier::new(
        Path::new(HOME),
        &[
            PathBuf::from("/xdg/config/pent"),
            PathBuf::from("/run/user/1000/pent"),
        ],
    )
}

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap_or_else(|e| panic!("{e}"))
}

fn file_class(kind: FileKind, p: &str) -> Class {
    classifier().classify(&Access::File {
        kind,
        path: &path(p),
    })
}

#[test]
fn the_guard_spots_below_a_directory_have_their_form_and_class() {
    let c = classifier();
    let spots = c.guard_spots_in(Path::new("/home/u"), FileKind::Read);
    let find = |p: &str| spots.iter().find(|s| s.path == Path::new(p)).copied();
    // `~/.ssh` holds keys: a whole directory of credentials.
    let ssh = find("/home/u/.ssh").unwrap_or_else(|| panic!("{spots:?}"));
    assert!(ssh.subtree);
    assert_eq!(ssh.class, Class::Sensitive(Sensitive::Credential));
    // A spot outside the directory is not in the list.
    assert!(c
        .guard_spots_in(Path::new("/home/u/projects"), FileKind::Read)
        .is_empty());
    // A read does not see a spot where the guard stops only a write:
    // `~/.bashrc` is a write spot of one path.
    assert!(find("/home/u/.bashrc").is_none());
    let writes = c.guard_spots_in(Path::new("/home/u"), FileKind::Write);
    let rc = writes
        .iter()
        .find(|s| s.path == Path::new("/home/u/.bashrc"))
        .unwrap_or_else(|| panic!("{writes:?}"));
    assert!(!rc.subtree);
}

fn socket_class(p: &str) -> Class {
    classifier().classify(&Access::UnixSocket(&path(p)))
}

fn port(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n).unwrap_or_else(|| panic!("port 0"))
}

fn domain(s: &str) -> DomainName {
    s.parse().unwrap_or_else(|e| panic!("{e}"))
}

/// The menu as text: `read =/a`, `read /a/**`, `*.x.com`.
fn menu(access: &Access<'_>) -> Vec<String> {
    classifier()
        .widths(access)
        .iter()
        .map(|t| match t {
            Target::File { kind, width } => match width {
                PathWidth::Exact(p) => format!("{kind:?} ={}", p.as_path().display()),
                PathWidth::Subtree(p) => format!("{kind:?} {}/**", p.as_path().display()),
            },
            Target::Domain(width) => width.to_string(),
            Target::UnixSocket(p) => format!("unix {}", p.as_path().display()),
            Target::Localhost(port) => format!("localhost:{port}"),
        })
        .collect()
}

#[test]
fn the_files_of_pent_are_in_the_pent_class_for_each_kind() {
    let kinds = [
        FileKind::List,
        FileKind::Read,
        FileKind::Write,
        FileKind::Exec,
    ];
    for p in [
        "/home/u/.config/pent",
        "/home/u/.config/pent/pent.toml",
        "/home/u/.local/state/pent/rules/claude.toml",
        // The profiles and their links.
        "/home/u/.local/state/pent/profiles/rust.toml",
        "/home/u/.local/state/pent/profiles/.uses.toml",
        "/home/u/.local/share/pent/models/m.gguf",
        "/xdg/config/pent/pent.toml",
    ] {
        for kind in kinds {
            assert_eq!(file_class(kind, p), Class::Pent, "{kind:?} {p}");
        }
    }
    assert_eq!(socket_class("/run/user/1000/pent/pentd.sock"), Class::Pent);
    // A sibling with a longer name is not pent.
    assert_eq!(
        file_class(FileKind::Read, "/home/u/.config/pentagon"),
        Class::Normal
    );
    // The parent is not pent: listing it shows only the name.
    assert_eq!(file_class(FileKind::List, "/home/u/.config"), Class::Normal);
}

#[test]
fn a_credential_is_sensitive_to_read_list_write_and_exec() {
    let credential = Class::Sensitive(Sensitive::Credential);
    assert_eq!(
        file_class(FileKind::Read, "/home/u/.ssh/id_ed25519"),
        credential
    );
    assert_eq!(
        file_class(FileKind::Read, "/home/u/.ssh/work.pem"),
        credential
    );
    assert_eq!(
        file_class(FileKind::Exec, "/home/u/.ssh/id_rsa"),
        credential
    );
    // `gh auth login` creates the token: the write is sensitive.
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.config/gh/hosts.yml"),
        credential
    );
    // The names in a password store name the sites.
    assert_eq!(
        file_class(FileKind::List, "/home/u/.password-store"),
        credential
    );
    assert_eq!(
        file_class(FileKind::Read, "/home/u/.ssh/id_ed25519.pub"),
        Class::Normal
    );
    assert_eq!(
        file_class(FileKind::Read, "/home/u/.ssh/known_hosts"),
        Class::Normal
    );
    assert_eq!(file_class(FileKind::List, "/home/u/.ssh"), Class::Normal);
}

#[test]
fn a_start_file_is_sensitive_to_write_only() {
    let persistence = Class::Sensitive(Sensitive::Persistence);
    assert_eq!(file_class(FileKind::Write, "/home/u/.bashrc"), persistence);
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.local/bin/git"),
        persistence
    );
    assert_eq!(file_class(FileKind::Read, "/home/u/.bashrc"), Class::Normal);
    assert_eq!(
        file_class(FileKind::Exec, "/home/u/.local/bin/git"),
        Class::Normal
    );
    assert_eq!(
        file_class(FileKind::Exec, "/usr/bin/sudo"),
        Class::Sensitive(Sensitive::PrivilegeEscalation)
    );
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.cargo/registry/x"),
        Class::Normal
    );
}

#[test]
fn the_sockets_of_the_lists_are_sensitive() {
    for s in ESCAPE_SOCKETS {
        assert_eq!(
            socket_class(s),
            Class::Sensitive(Sensitive::EscapeSocket),
            "{s}"
        );
    }
    for s in RESOLVER_SOCKETS {
        assert_eq!(
            socket_class(s),
            Class::Sensitive(Sensitive::ResolverSocket),
            "{s}"
        );
    }
    let agent = Class::Sensitive(Sensitive::AgentSocket);
    assert_eq!(socket_class("/home/u/.gnupg/S.gpg-agent"), agent);
    assert_eq!(socket_class("/home/u/.gnupg/S.gpg-agent.ssh"), agent);
    assert_eq!(socket_class("/home/u/.ssh/agent.1234"), agent);
    // The prefix must be in the named directory itself.
    assert_eq!(socket_class("/home/u/.ssh/x/agent.1234"), Class::Normal);
    assert_eq!(socket_class("/run/user/1000/wayland-0"), Class::Normal);
}

#[test]
fn a_control_port_is_sensitive_and_a_domain_is_normal() {
    let c = classifier();
    for (p, _) in CONTROL_PORTS {
        assert_eq!(
            c.classify(&Access::Localhost(port(*p))),
            Class::Sensitive(Sensitive::ControlPort)
        );
    }
    assert_eq!(c.classify(&Access::Localhost(port(5432))), Class::Normal);
    assert_eq!(
        c.classify(&Access::Domain(&domain("api.example.com"))),
        Class::Normal
    );
}

#[test]
fn each_sensitive_reason_has_a_warning() {
    for reason in [
        Sensitive::Credential,
        Sensitive::Persistence,
        Sensitive::PrivilegeEscalation,
        Sensitive::EscapeSocket,
        Sensitive::ResolverSocket,
        Sensitive::AgentSocket,
        Sensitive::ControlPort,
    ] {
        assert!(reason.warning().starts_with("a ") || reason.warning().starts_with("the "));
    }
}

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
fn the_port_of_the_advisor_is_in_the_pent_class_and_gets_no_menu() {
    let advisor = port(8012);
    let c = Classifier::new(Path::new("/home/u"), &[]);
    assert_eq!(c.classify(&Access::Localhost(advisor)), Class::Normal);
    let c = c.with_pent_ports(&[advisor]);
    assert_eq!(c.classify(&Access::Localhost(advisor)), Class::Pent);
    assert!(c.widths(&Access::Localhost(advisor)).is_empty());
    assert_eq!(c.classify(&Access::Localhost(port(8013))), Class::Normal);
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

/// SEC-4 (`docs/audit/security-10.1.md`): a write of a directory entry
/// is also its rename, and the FUSE server renames a whole tree with
/// one `renameat2(2)`. A guard location below the entry moves with it:
/// `~/.ssh` out to a normal path (its keys are then normal files), or a
/// tree that the program made into `~/.ssh` or `~/.config/git` (a new
/// `authorized_keys`, a new git `config`). The class of the entry
/// itself is normal, so the human sees no warning.
#[test]
fn a_write_of_a_directory_that_holds_a_guard_location_is_sensitive() {
    for dir in ["/home/u/.ssh", "/home/u/.config/git", "/home/u/.cargo"] {
        assert!(
            matches!(file_class(FileKind::Write, dir), Class::Sensitive(_)),
            "write {dir}: {:?}",
            file_class(FileKind::Write, dir)
        );
        // The menu of such a write has only the exact target.
        let p = path(dir);
        let write = Access::File {
            kind: FileKind::Write,
            path: &p,
        };
        assert_eq!(menu(&write).len(), 1, "{dir}");
        // The path alone stays normal, and a read or a list of it too.
        assert_eq!(classifier().classify_alone(&write), Class::Normal, "{dir}");
        assert_eq!(file_class(FileKind::List, dir), Class::Normal, "{dir}");
    }
    // A directory that holds a directory of pent is not in the pent
    // class, so a program may make a missing one, after a question
    // (`~/.config` also holds `~/.config/git`, so its question is
    // sensitive); the FUSE server moves no such directory with one
    // rename (`holds_pent_dir`).
    for dir in [
        "/home/u/.config",
        "/home/u/.local/share",
        "/home/u/.local/state",
    ] {
        assert_ne!(file_class(FileKind::Write, dir), Class::Pent, "{dir}");
    }
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.local/state"),
        Class::Normal
    );
    assert!(classifier().holds_pent_dir(Path::new("/home/u/.config")));
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.config/pent/rules"),
        Class::Pent
    );
    // A directory with no location below it stays normal.
    assert_eq!(
        file_class(FileKind::Write, "/home/u/projects/app"),
        Class::Normal
    );
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.cargo/registry"),
        Class::Normal
    );
}

/// A rule of file names matches at any depth of its directory, so a
/// subtree inside that directory holds the location for a static grant
/// and for a graft, and a directory there moves no matched name.
#[test]
fn a_subtree_inside_a_directory_of_file_names_holds_its_location() {
    let c = classifier();
    let site = Path::new("/home/u/.local/lib/python3.13/site-packages");
    assert!(c.subtree_holds_guard_for(site, FileKind::Write));
    assert!(!c.subtree_holds_guard_for(site, FileKind::Read));
    let spots = c.guard_spots_in(site, FileKind::Write);
    assert!(
        spots.iter().any(|s| s.path == site && s.subtree),
        "{spots:?}"
    );
    assert!(c.in_name_area(site));
    assert!(c.in_name_area(Path::new("/home/u/.ssh/old")));
    // The directory of the rule itself is not inside it: the class of
    // its write holds the location.
    assert!(!c.in_name_area(Path::new("/home/u/.local/lib")));
    assert!(!c.in_name_area(Path::new("/home/u/projects/app")));
    // Two places in the same directory of file names have the same
    // name areas; a place outside it has other ones.
    let pkg = site.join("pkg");
    assert_eq!(c.name_areas(&pkg), c.name_areas(&site.join("pkg-tmp")));
    assert_ne!(
        c.name_areas(&pkg),
        c.name_areas(Path::new("/home/u/.ssh/old"))
    );
    // The menu still offers the subtree: the chain checks each file of
    // it, and `evil.pth` gets its own sensitive class.
    let p = path("/home/u/.local/lib/python3.13/site-packages/pkg/mod.py");
    let write = Access::File {
        kind: FileKind::Write,
        path: &p,
    };
    assert!(
        menu(&write).contains(&"Write /home/u/.local/lib/python3.13/site-packages/**".to_string()),
        "{:?}",
        menu(&write)
    );
    assert_eq!(
        file_class(
            FileKind::Write,
            "/home/u/.local/lib/python3.13/site-packages/evil.pth"
        ),
        Class::Sensitive(Sensitive::Persistence)
    );
}

/// SEC-7: the `agent.sock` of another run is in the pent class. Only a
/// directory with the prefix next to a directory of pent or in `/tmp`
/// counts.
#[test]
fn the_agent_socket_of_another_run_is_in_the_pent_class() {
    for s in [
        "/run/user/1000/pent-agent-123456/agent.sock",
        "/tmp/pent-agent-777777/agent.sock",
    ] {
        assert_eq!(socket_class(s), Class::Pent, "{s}");
        let p = path(s);
        assert!(classifier().widths(&Access::UnixSocket(&p)).is_empty());
    }
    for s in [
        "/home/u/src/pent-agent-1/agent.sock",
        "/run/user/1000/pent-agents/agent.sock",
        "/run/user/1000/pent-agent-1/sub/agent.sock",
    ] {
        assert_eq!(socket_class(s), Class::Normal, "{s}");
    }
}
