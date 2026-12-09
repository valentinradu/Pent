
use std::num::NonZeroU16;

use super::*;
use crate::rule::{FileKind, RulePath};

const HOME: &str = "/home/u";

fn read(p: &str) -> Request {
    Request::File {
        kind: FileKind::Read,
        path: RulePath::new(p).unwrap_or_else(|e| panic!("{e}")),
    }
}

fn describe(request: &Request) -> Option<String> {
    describe_place(request, Some(Path::new(HOME)))
}

#[test]
fn a_place_of_the_home_gets_the_description_of_its_longest_entry() {
    for (path, text) in [
        (
            "/home/u/.cargo/registry/index/x/config.json",
            "the package cache of cargo (Rust)",
        ),
        ("/home/u/.cargo/config.toml", "the home of cargo (Rust)"),
        (
            "/home/u/.cargo/credentials.toml",
            "the registry tokens of cargo (a secret)",
        ),
        (
            "/home/u/.ssh/id_ed25519",
            "the SSH keys and settings of the user",
        ),
        (
            "/home/u/.cache/pip/http/a",
            "the download cache of pip (Python)",
        ),
        ("/home/u/.cache/nvim/x", "the cache of nvim"),
        ("/home/u/.config/nvim/init.lua", "the settings of nvim"),
        ("/home/u/.local/share/fish/h", "the data of fish"),
        ("/home/u", "the home directory of the user"),
    ] {
        assert_eq!(describe(&read(path)).as_deref(), Some(text), "{path}");
    }
    assert_eq!(
        describe(&read("/home/u/p/.env.local")).as_deref(),
        Some("an environment file; it often holds secrets")
    );
    assert_eq!(describe(&read("/home/u/p/.envrc")), None);
    // A name that only starts like an entry is not the entry.
    assert_eq!(describe(&read("/home/u/.cargo-old/x")), None);
    // A directory with no tool after it has no tool name.
    assert_eq!(describe(&read("/home/u/.config")), None);
    assert_eq!(describe(&read("/home/u/notes.txt")), None);
}

/// Each credential of the guard list gets a text that names a secret,
/// also below a directory with a plain text (`~/.config/NAME`).
#[test]
fn each_credential_of_the_guard_list_names_a_secret() {
    let home = Path::new(HOME);
    let mut checked = 0;
    for rule in crate::guard::guard_rules(home) {
        if rule.class != crate::guard::CREDENTIAL {
            continue;
        }
        let path = match &rule.target {
            crate::guard::GuardTarget::Exact(p) => p.clone(),
            crate::guard::GuardTarget::Subtree(p) => p.join("x"),
            crate::guard::GuardTarget::FilesInDir { dir, prefix, .. } => dir.join(
                prefix
                    .strip_prefix('*')
                    .map_or_else(|| format!("{prefix}x"), |s| format!("a{s}")),
            ),
            crate::guard::GuardTarget::BinaryName(_) => continue,
        };
        let text = describe(&read(&path.to_string_lossy()));
        assert!(
            text.as_deref()
                .is_some_and(|t| SECRET_WORDS.iter().any(|w| t.contains(w))),
            "{}: {text:?}",
            path.display()
        );
        checked += 1;
    }
    assert!(checked > 20, "{checked}");
    assert_eq!(
        describe(&read("/home/u/.config/gh/hosts.yml")).as_deref(),
        Some("a credential file of gh (a secret)")
    );
    assert_eq!(
        describe(&read("/home/u/.aws/sso/cache/t.json")).as_deref(),
        Some("the AWS credentials and settings")
    );
    // A file next to a credential keeps its plain text.
    assert_eq!(
        describe(&read("/home/u/.config/gh/config.yml")).as_deref(),
        Some("the settings of gh")
    );
}

#[test]
fn a_tool_place_has_its_root() {
    let home = Path::new(HOME);
    let root = |p: &str| tool_root(Path::new(p), home);
    assert_eq!(
        root("/home/u/.cargo/registry/index/x/config.json"),
        Some(home.join(".cargo/registry"))
    );
    assert_eq!(
        root("/home/u/.cache/nvim/x/y"),
        Some(home.join(".cache/nvim"))
    );
    assert_eq!(
        root("/home/u/.cache/pip/http/a"),
        Some(home.join(".cache/pip"))
    );
    // The home of cargo holds its credentials: no tool place.
    assert_eq!(root("/home/u/.cargo/config.toml"), None);
    assert_eq!(root("/home/u/.config/nvim/init.lua"), None);
    assert_eq!(root("/home/u/.cache"), None);
    assert_eq!(root("/srv/.cargo/registry/x"), None);
}

#[test]
fn a_place_of_the_system_needs_no_home() {
    let none = |r: &Request| describe_place(r, None);
    assert_eq!(
        none(&read("/etc/ssl/certs/ca.pem")).as_deref(),
        Some("the TLS certificates of the system")
    );
    assert_eq!(
        none(&read("/etc/fstab")).as_deref(),
        Some("the settings of the system")
    );
    assert_eq!(
        none(&read("/nix/store/abc-x/lib/libc.so")).as_deref(),
        Some("the Nix store: installed software, read-only")
    );
    assert_eq!(none(&read("/opt/tool/x")), None);
    // With no home, a path of the home has no description.
    assert_eq!(none(&read("/home/u/.ssh/id")), None);
}

#[test]
fn a_domain_matches_its_entry_and_each_name_below_it() {
    let domain = |n: &str| Request::Domain(n.parse().unwrap_or_else(|e| panic!("{e}")));
    assert_eq!(
        describe(&domain("index.crates.io")).as_deref(),
        Some("the registry of Rust crates")
    );
    assert_eq!(
        describe(&domain("api.github.com")).as_deref(),
        Some("the API of GitHub")
    );
    assert_eq!(
        describe(&domain("raw.githubusercontent.com")).as_deref(),
        Some("the file hosting of GitHub")
    );
    assert_eq!(describe(&domain("evilcrates.io")), None);
    assert_eq!(describe(&domain("example.com")), None);
}

#[test]
fn a_socket_and_a_port_get_their_names() {
    let socket = |p: &str| Request::UnixSocket(RulePath::new(p).unwrap_or_else(|e| panic!("{e}")));
    assert_eq!(
        describe(&socket("/run/docker.sock")).as_deref(),
        Some("the socket of the Docker daemon: it can run programs as root")
    );
    assert_eq!(
        describe(&socket("/run/user/1000/bus")).as_deref(),
        Some("the socket of D-Bus")
    );
    let port = |p: u16| Request::Localhost(NonZeroU16::new(p).unwrap_or(NonZeroU16::MIN));
    assert_eq!(
        describe(&port(5432)).as_deref(),
        Some("the usual port of PostgreSQL")
    );
    assert_eq!(describe(&port(4000)), None);
}

#[test]
fn known_sockets_have_a_name() {
    for (path, name) in [
        ("/run/user/1000/bus", "D-Bus"),
        ("/run/dbus/system_bus_socket", "D-Bus"),
        ("~/.gnupg/S.gpg-agent.ssh", "gpg-agent"),
        ("/run/user/1000/gnupg/S.gpg-agent", "gpg-agent"),
        ("~/.ssh/agent.4242", "ssh-agent"),
        ("/tmp/ssh-XoP1/agent.900", "ssh-agent"),
        ("/run/user/1000/keyring/ssh", "ssh-agent"),
        ("/var/run/docker.sock", "Docker"),
    ] {
        assert_eq!(known_socket(path), Some(name), "{path}");
    }
    assert_eq!(known_socket("~/.tool/tool.sock"), None);
}
