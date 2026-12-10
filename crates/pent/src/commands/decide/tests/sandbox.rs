//! The tests of the questions of the sandbox: the plan of a graft, the
//! target of a decision, and the class of a path.

use super::*;

#[test]
fn a_graft_needs_a_clean_subtree() {
    let sub = |p: &str| PathWidth::Subtree(path(p));
    let target = |p: &str| Target::File {
        kind: FileKind::Read,
        width: sub(p),
    };
    let rules = set(vec![
        file(FileKind::Read, sub("/home/u/src"), Decision::Allow),
        file(FileKind::Read, sub("/home/u/src/secret"), Decision::Deny),
    ]);
    let decider = Decider::new(set(vec![]), rules, classes(), None);
    // A clean subtree may be a graft.
    assert!(decider.graft_plan(&target("/home/u/projects")).is_some());
    // A deny rule inside, a sensitive location inside, an exact width.
    assert!(decider.graft_plan(&target("/home/u/src")).is_none());
    assert!(decider.graft_plan(&target("/home/u")).is_none());
    assert!(decider.graft_plan(&target("/home/u/.ssh")).is_none());
    // The children of a width with a directory of pent:
    // pent and a missing credential stay with FUSE, a clean child may
    // be a graft.
    assert!(decider.graft_plan(&target("/home/u/.config")).is_none());
    assert!(decider
        .graft_plan(&target("/home/u/.config/pent"))
        .is_none());
    assert!(decider.graft_plan(&target("/home/u/.config/gh")).is_none());
    assert!(decider
        .graft_plan(&target("/home/u/.config/nvim"))
        .is_some());
    assert!(decider
        .graft_plan(&Target::File {
            kind: FileKind::Read,
            width: PathWidth::Exact(path("/home/u/projects")),
        })
        .is_none());
    // A graft gives more than its kind: a write graft reads and lists,
    // a read graft lists. A deny rule of such a kind inside the width
    // stops the graft too.
    let kinds = set(vec![
        file(FileKind::Write, sub("/home/u/w"), Decision::Allow),
        file(FileKind::Read, sub("/home/u/w/secret"), Decision::Deny),
        file(FileKind::Read, sub("/home/u/r"), Decision::Allow),
        file(FileKind::List, sub("/home/u/r/private"), Decision::Deny),
    ]);
    let decider = Decider::new(set(vec![]), kinds, classes(), None);
    let of = |kind, p: &str| Target::File {
        kind,
        width: sub(p),
    };
    assert!(decider
        .graft_plan(&of(FileKind::Write, "/home/u/w"))
        .is_none());
    assert!(decider
        .graft_plan(&of(FileKind::Read, "/home/u/r"))
        .is_none());
    // Without the classes of the user no graft is safe.
    let blind = Decider::new(set(vec![]), set(vec![]), None, None);
    assert!(blind.graft_plan(&target("/home/u/projects")).is_none());
}

#[test]
fn the_target_of_a_decision_is_the_rule_that_allowed_it() {
    let wide = file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/projects")),
        Decision::Allow,
    );
    let flag = file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/notes")),
        Decision::Allow,
    );
    let decider = Decider::new(
        set(vec![flag.clone()]),
        set(vec![wide.clone()]),
        classes(),
        None,
    );
    let request = read("/home/u/projects/a/b");
    assert_eq!(
        decider.target_of(&request, DecidedBy::Rule(Decision::Allow)),
        Some(wide.target)
    );
    assert_eq!(
        decider.target_of(&read("/home/u/notes/x"), DecidedBy::Flag(Decision::Allow)),
        Some(flag.target)
    );
    // A refusal and the base have no target.
    assert_eq!(
        decider.target_of(&request, DecidedBy::Rule(Decision::Deny)),
        None
    );
    assert_eq!(
        decider.target_of(&request, DecidedBy::Base(Decision::Allow)),
        None
    );
}

/// SEC-3 (`docs/audit/security-10.1.md`): `SandboxPaths` keeps no
/// width, and the FUSE server reads a path of it that is not a file as
/// a tree (`AccessPolicy::for_fuse` keeps a missing path, and
/// `rights_in_area` adds the rights of each parent). An exact rule on a
/// missing path thus stays out of the static list, and the chain
/// answers it for that path only. A rule on a file goes in: the FUSE
/// server gives it only its own path
/// (`linux::tests::rules::a_rule_on_a_file_gives_nothing_below_its_path_in_an_area`).
/// A subtree on a missing path keeps its tree. `~/.config/git` holds
/// `config` and `hooks`, which run code outside the sandbox.
#[test]
fn an_exact_rule_on_a_missing_directory_gives_no_tree() {
    let rules = set(vec![
        file(
            FileKind::Write,
            PathWidth::Exact(path("/home/u/.config/git")),
            Decision::Allow,
        ),
        file(
            FileKind::Write,
            PathWidth::Subtree(path("/home/u/made")),
            Decision::Allow,
        ),
    ]);
    // The directory does not exist at the start of the run.
    let grants = Grants::of(&rules, classes().as_ref(), |_| PathKind::Missing);
    assert!(
        !grants
            .paths
            .read_write
            .contains(&"/home/u/.config/git".to_string()),
        "the exact rule went into the static list as a tree: {:?}",
        grants.paths.read_write
    );
    assert!(grants
        .held_back
        .iter()
        .any(|(t, why)| t.to_string() == "write /home/u/.config/git" && *why == HeldBack::Missing));
    assert_eq!(grants.paths.read_write, vec!["/home/u/made"]);
    // The chain answers the exact rule for the path itself, and for no
    // path below it.
    let decider = Decider::new(set(vec![]), rules, classes(), None);
    let write = |p: &str| Request::File {
        kind: FileKind::Write,
        path: path(p),
    };
    assert_eq!(
        decider
            .known(&write("/home/u/.config/git"))
            .map(DecidedBy::decision),
        Some(Decision::Allow)
    );
    assert_eq!(decider.known(&write("/home/u/.config/git/config")), None);
    // A file at the start goes into the static list.
    let file_rule = set(vec![file(
        FileKind::Write,
        PathWidth::Exact(path("/home/u/notes.txt")),
        Decision::Allow,
    )]);
    let grants = Grants::of(&file_rule, classes().as_ref(), |_| PathKind::File);
    assert_eq!(grants.paths.read_write, vec!["/home/u/notes.txt"]);
}

/// SEC-2: a temporary sibling takes the answer of its target only when
/// a write of its own path is in the normal class. SEC-4: a directory
/// moves into or out of a place of the guard list that matches file
/// names at any depth only file by file.
#[test]
fn the_sandbox_sees_the_class_of_a_sibling_and_of_a_moved_directory() {
    let decider = Decider::new(set(vec![]), set(vec![]), classes(), None);
    let site = "/home/u/.local/lib/python3.13/site-packages";
    assert!(decider.normal_write(&Path::new(site).join("evil")));
    assert!(decider.normal_write(&Path::new(site).join("evil.tmp")));
    for p in [
        format!("{site}/evil.pth"),
        "/home/u/.bashrc".to_string(),
        "/home/u/.config/pent/x".to_string(),
        "/home/u/.ssh".to_string(),
    ] {
        assert!(!decider.normal_write(Path::new(&p)), "{p}");
    }
    let app = Path::new("/home/u/projects/app");
    let pkg = Path::new(site).join("pkg");
    assert!(decider.moves_guard(app, &pkg), "a tree moves in");
    assert!(decider.moves_guard(&pkg, app), "a tree moves out");
    assert!(decider.moves_guard(Path::new("/home/u/.ssh/keys"), app));
    assert!(decider.moves_guard(&pkg, Path::new("/home/u/.ssh/keys")));
    // A move in the same name area, or outside each area, carries no
    // name to a new rule.
    assert!(!decider.moves_guard(&pkg, &Path::new(site).join("pkg-tmp")));
    assert!(!decider.moves_guard(app, Path::new("/home/u/projects/b")));
    // A directory that holds a directory of pent moves only file by
    // file, out of its place or into it.
    let config = Path::new("/home/u/.config");
    assert!(
        decider.moves_guard(config, app),
        "the files of pent move out"
    );
    assert!(
        decider.moves_guard(app, config),
        "a tree moves in as ~/.config"
    );
    // Without the classes of the user no path is normal, and no class
    // check stops a move of a directory.
    let blind = Decider::new(set(vec![]), set(vec![]), None, None);
    assert!(!blind.normal_write(Path::new("/home/u/projects/app/x")));
    assert!(!blind.moves_guard(app, &pkg));
}

/// SEC-4: the FUSE server checks a rename as a write of the old and of
/// the new entry. A write of `~/.ssh` is sensitive: a wide rule does
/// not allow it, and the question offers only the exact target.
#[test]
fn a_rename_of_a_directory_with_a_guard_location_asks_as_sensitive() {
    let wide = set(vec![file(
        FileKind::Write,
        PathWidth::Subtree(path("/home/u/x")),
        Decision::Allow,
    )]);
    let decider = Decider::new(set(vec![]), wide, classes(), None);
    let write = |p: &str| Request::File {
        kind: FileKind::Write,
        path: path(p),
    };
    // The entry of `~/.ssh` is sensitive, for a move out and for a move
    // in; the other entry of the move (`~/x/keys`) is normal.
    for entry in ["/home/u/.ssh", "/home/u/.config/git", "/home/u/.cargo"] {
        let (class, menu) = classes().unwrap().decide(&write(entry));
        assert!(matches!(class, Class::Sensitive(_)), "{entry}: {class:?}");
        assert_eq!(menu.len(), 1, "{entry}: {menu:?}");
        assert_eq!(decider.known(&write(entry)), None, "{entry}");
    }
    assert_eq!(
        decider
            .known(&write("/home/u/x/keys"))
            .map(DecidedBy::decision),
        Some(Decision::Allow)
    );
}
