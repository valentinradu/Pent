//! The tests of the class of one access: the files of pent, the guard
//! list, the sockets and the ports.

use super::*;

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
fn the_port_of_the_advisor_is_in_the_pent_class_and_gets_no_menu() {
    let advisor = port(8012);
    let c = Classifier::new(Path::new("/home/u"), &[]);
    assert_eq!(c.classify(&Access::Localhost(advisor)), Class::Normal);
    let c = c.with_pent_ports(&[advisor]);
    assert_eq!(c.classify(&Access::Localhost(advisor)), Class::Pent);
    assert!(c.widths(&Access::Localhost(advisor)).is_empty());
    assert_eq!(c.classify(&Access::Localhost(port(8013))), Class::Normal);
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
