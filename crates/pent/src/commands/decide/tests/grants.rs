//! The tests of the grants of the rules: what goes into the static
//! layers at the start, and why a rule stays out.

use super::*;

/// The rules of the test of the held-back grants: each kind of target, with
/// each reason to hold one back.
fn mixed_rules(port: NonZeroU16) -> RuleSet {
    set(vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.cargo/registry")),
            Decision::Allow,
        ),
        file(
            FileKind::Write,
            PathWidth::Exact(path("/home/u/notes.txt")),
            Decision::Allow,
        ),
        file(
            FileKind::Exec,
            PathWidth::Subtree(path("/opt/tool")),
            Decision::Allow,
        ),
        // A directory with an exact width: Landlock gives the tree.
        file(
            FileKind::Read,
            PathWidth::Exact(path("/srv/data")),
            Decision::Allow,
        ),
        // A hole: the deny is inside the allow.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/src")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/src/secret")),
            Decision::Deny,
        ),
        // The files of pent, below and above.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.config/pent")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.config")),
            Decision::Allow,
        ),
        // A subtree on a credential, and an exact rule on one.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.ssh")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/.ssh/id_ed25519")),
            Decision::Allow,
        ),
        // The guard stops only a write in `~/bin`: a read rule applies,
        // and a write rule does not.
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/bin")),
            Decision::Allow,
        ),
        file(
            FileKind::Write,
            PathWidth::Subtree(path("/home/u/bin")),
            Decision::Allow,
        ),
        rule(
            Target::Domain("*.crates.io".parse().unwrap()),
            Decision::Allow,
        ),
        rule(Target::Domain("evil.org".parse().unwrap()), Decision::Deny),
        rule(Target::UnixSocket(path("/run/x.sock")), Decision::Allow),
        rule(Target::Localhost(port), Decision::Allow),
    ])
}

#[test]
fn the_grants_hold_back_what_a_static_layer_cannot_hold() {
    let port = NonZeroU16::new(5432).unwrap();
    let rules = mixed_rules(port);
    let classes = classes();
    let grants = Grants::of(&rules, classes.as_ref(), |p| {
        if p == Path::new("/srv/data") {
            PathKind::Directory
        } else {
            PathKind::File
        }
    });
    assert_eq!(
        grants.paths.read,
        vec![
            "/home/u/.cargo/registry",
            "/opt/tool",
            "/home/u/.ssh/id_ed25519",
            "/home/u/bin"
        ]
    );
    assert_eq!(grants.paths.read_write, vec!["/home/u/notes.txt"]);
    assert_eq!(grants.paths.execute, vec!["/opt/tool"]);
    assert_eq!(
        grants.paths.traversal,
        vec!["/home/u/.cargo", "/home/u", "/home", "/opt", "/home/u/.ssh"]
    );
    assert_eq!(grants.domains, vec!["*.crates.io"]);
    assert_eq!(grants.unix_sockets, vec![PathBuf::from("/run/x.sock")]);
    assert_eq!(grants.ports, vec![port]);
    let held: Vec<(String, HeldBack)> = grants
        .held_back
        .iter()
        .map(|(t, why)| (t.to_string(), *why))
        .collect();
    assert_eq!(
        held,
        vec![
            ("read /srv/data".to_string(), HeldBack::Directory),
            ("read /home/u/src/**".to_string(), HeldBack::Hole),
            (
                "read /home/u/.config/pent/**".to_string(),
                HeldBack::PentFiles
            ),
            ("read /home/u/.config/**".to_string(), HeldBack::Sensitive),
            ("read /home/u/.ssh/**".to_string(), HeldBack::Sensitive),
            ("write /home/u/bin/**".to_string(), HeldBack::Sensitive),
        ]
    );
    // Without the classes, no subtree goes into Landlock; an exact rule
    // does.
    let blind = Grants::of(&rules, None, |_| PathKind::File);
    assert_eq!(
        blind.paths.read,
        vec!["/srv/data", "/home/u/.ssh/id_ed25519"]
    );
    assert!(blind.paths.execute.is_empty());
    assert_eq!(blind.paths.read_write, vec!["/home/u/notes.txt"]);
}

#[test]
fn a_static_grant_holds_each_kind_that_the_sandbox_gives() {
    let rules = set(vec![
        // An exec rule includes the read, so it goes into both lists.
        file(
            FileKind::Exec,
            PathWidth::Subtree(path("/opt/tool")),
            Decision::Allow,
        ),
        // Landlock gives a write grant the right to run a file, so an
        // exec deny inside a write allow makes a hole.
        file(
            FileKind::Write,
            PathWidth::Subtree(path("/srv/proj")),
            Decision::Allow,
        ),
        file(
            FileKind::Exec,
            PathWidth::Subtree(path("/srv/proj/bin")),
            Decision::Deny,
        ),
        // The sandbox reads a trailing `*` as a pattern.
        file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/.ssh*")),
            Decision::Allow,
        ),
    ]);
    let classes = classes();
    let grants = Grants::of(&rules, classes.as_ref(), |_| PathKind::File);
    assert_eq!(grants.paths.read, vec!["/opt/tool"]);
    assert_eq!(grants.paths.execute, vec!["/opt/tool"]);
    assert!(grants.paths.read_write.is_empty());
    let held: Vec<(String, HeldBack)> = grants
        .held_back
        .iter()
        .map(|(t, why)| (t.to_string(), *why))
        .collect();
    assert_eq!(
        held,
        vec![
            ("write /srv/proj/**".to_string(), HeldBack::Hole),
            ("read /home/u/.ssh*".to_string(), HeldBack::PathForm),
        ]
    );
    // A path that is not UTF-8.
    let latin = std::ffi::OsStr::from_bytes(b"/srv/caf\xe9");
    let rules = set(vec![file(
        FileKind::Read,
        PathWidth::Exact(RulePath::new(latin).unwrap()),
        Decision::Allow,
    )]);
    let grants = Grants::of(&rules, classes.as_ref(), |_| PathKind::File);
    assert!(grants.paths.read.is_empty());
    assert_eq!(grants.held_back.len(), 1);
    assert_eq!(
        grants.held_back.first().map(|h| h.1),
        Some(HeldBack::PathForm)
    );
}

/// A rule on a socket of pent does not reach the sandbox at the start,
/// as it does not during the run.
#[test]
fn no_rule_gives_a_socket_of_pent_at_the_start() {
    let runtime = PathBuf::from("/run/user/1000/pent");
    let classes = Some(Classes::new(
        Path::new("/home/u"),
        std::slice::from_ref(&runtime),
    ));
    let socket = RulePath::new(runtime.join("pentd.sock")).unwrap();
    let other = RulePath::new("/run/x.sock").unwrap();
    let rules = set(vec![
        rule(Target::UnixSocket(socket.clone()), Decision::Allow),
        rule(Target::UnixSocket(other), Decision::Allow),
    ]);
    let grants = Grants::of(&rules, classes.as_ref(), |_| PathKind::File);
    assert_eq!(grants.unix_sockets, vec![PathBuf::from("/run/x.sock")]);
    assert_eq!(
        grants.held_back,
        vec![(Target::UnixSocket(socket), HeldBack::PentFiles)]
    );
}

/// The port of the advisor is in the pent class: no rule and no flag
/// opens it, at the start or during the run.
#[test]
fn no_rule_opens_the_port_of_the_advisor() {
    let advisor = std::num::NonZeroU16::new(8012).unwrap();
    let classes = Some(Classes::new(Path::new("/home/u"), &[]).with_pent_ports(&[advisor]));
    let allow = || set(vec![rule(Target::Localhost(advisor), Decision::Allow)]);
    let grants = Grants::of(&allow(), classes.as_ref(), |_| PathKind::File);
    assert!(grants.ports.is_empty());
    assert_eq!(
        grants.held_back.first().map(|h| h.1),
        Some(HeldBack::PentPort)
    );
    let decider = Decider::new(allow(), allow(), classes, None);
    assert!(matches!(
        decider.known(&Request::Localhost(advisor)),
        Some(DecidedBy::Base(Decision::Deny))
    ));
}
