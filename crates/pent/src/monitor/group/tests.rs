
use pent_rules::{
    Ask, Classifier, Context, Deadline, RulePath, Sensitive, Timestamp, FILE_DEADLINE,
};

use super::*;

const HOME: &str = "/home/u";

/// A question with the class and the menu that the classes of pentd
/// give.
fn question(id: u64, key: &str, session: u64, program: &str, request: Request) -> Question {
    let classifier = Classifier::new(Path::new(HOME), &[]);
    let access = request.as_access();
    Question {
        id: QuestionId(id),
        ask: Ask {
            session: SessionId(session),
            key: key.parse().unwrap(),
            program: program.into(),
            context: Context::default(),
            class: classifier.classify(&access),
            menu: classifier.widths(&access),
            request,
            asked: Timestamp(0),
            deadline: Deadline::new(FILE_DEADLINE).unwrap(),
        },
    }
}

fn file(kind: FileKind, p: &str) -> Request {
    Request::File {
        kind,
        path: RulePath::new(p).unwrap(),
    }
}

fn read(id: u64, p: &str) -> Question {
    question(id, "cargo", 1, "cargo", file(FileKind::Read, p))
}

fn domain(id: u64, name: &str) -> Question {
    question(
        id,
        "cargo",
        1,
        "cargo",
        Request::Domain(name.parse().unwrap()),
    )
}

fn subtree(kind: FileKind, p: &str) -> Target {
    Target::File {
        kind,
        width: PathWidth::Subtree(RulePath::new(p).unwrap()),
    }
}

fn ids(group: &Group) -> Vec<u64> {
    group.members.iter().map(|id| id.0).collect()
}

fn target(group: &Group) -> Option<&Target> {
    match &group.reach {
        Reach::Width { target, .. } => Some(target),
        Reach::Each => None,
    }
}

#[test]
fn a_tool_place_is_one_group_with_the_narrowest_common_width() {
    let qs = vec![
        read(1, "/home/u/.cargo/registry/index/i/config.json"),
        read(2, "/home/u/.cargo/registry/cache/i/serde.crate"),
        read(3, "/home/u/.cargo/registry/src/i/serde/src/lib.rs"),
        // Another tool place of the same tool is another group.
        read(4, "/home/u/.cargo/git/db/x/HEAD"),
        read(5, "/home/u/.cargo/git/checkouts/x/Cargo.toml"),
    ];
    let groups = groups(&qs, Some(Path::new(HOME)), Scope::Run);
    assert_eq!(groups.len(), 2, "{groups:?}");
    let first = groups.first().unwrap();
    assert_eq!(first.rule, GroupRule::ToolPlace);
    assert_eq!(ids(first), [1, 2, 3]);
    assert_eq!(
        first.reach,
        Reach::Width {
            anchor: QuestionId(1),
            width: 3,
            target: subtree(FileKind::Read, "/home/u/.cargo/registry"),
        }
    );
    let second = groups.get(1).unwrap();
    assert_eq!(ids(second), [4, 5]);
    assert_eq!(
        target(second),
        Some(&subtree(FileKind::Read, "/home/u/.cargo/git"))
    );
}

/// The target of a tool place stays below its root. A menu that
/// skips the root (pentd makes no such menu, so the test makes it)
/// offers only `~/.cache/**`: that makes no tool group, but a tree
/// group of the parent directory, with its own title.
#[test]
fn the_target_of_a_tool_place_stays_below_its_root() {
    let mut first = read(1, "/home/u/.cache/foo/a");
    let exact = first.ask.menu.first().cloned().unwrap();
    first.ask.menu = vec![exact, subtree(FileKind::Read, "/home/u/.cache")];
    let qs = vec![first, read(2, "/home/u/.cache/foo/b")];
    let found = groups(&qs, Some(Path::new(HOME)), Scope::Run);
    assert!(
        found.iter().all(|g| g.rule != GroupRule::ToolPlace),
        "{found:?}"
    );
    assert_eq!(
        found.first().map(Group::title).as_deref(),
        Some("tree: read /home/u/.cache/**")
    );
}

#[test]
fn a_tree_groups_one_directory_or_the_directories_of_one_parent() {
    let qs = vec![
        read(1, "/srv/app/src/main.rs"),
        read(2, "/srv/app/src/lib.rs"),
        read(3, "/srv/app/tests/a.rs"),
        // Three levels away: no group with the files above.
        read(4, "/srv/app/x/y/z/deep.rs"),
        read(5, "/srv/other/z.rs"),
    ];
    let groups = groups(&qs, Some(Path::new(HOME)), Scope::Run);
    // The deepest directory first: `src` takes 1 and 2. Then 3 has no
    // free partner left in `app`, so no tree takes it; the rest is a
    // group of their program, with exact answers.
    assert_eq!(groups.len(), 2, "{groups:?}");
    let rest = groups.get(1).unwrap();
    assert_eq!((rest.rule, ids(rest)), (GroupRule::Program, vec![3, 4, 5]));
    let group = groups.first().unwrap();
    assert_eq!(group.rule, GroupRule::Tree);
    assert_eq!(ids(group), [1, 2]);
    assert_eq!(
        target(group),
        Some(&subtree(FileKind::Read, "/srv/app/src"))
    );
}

/// The parent tree of `b` and `c` also covers the questions of `a`,
/// which the deeper group took: that group joins it, so the screen
/// shows each question that the one answer decides.
#[test]
fn a_wider_tree_takes_the_deeper_group_that_its_target_covers() {
    let qs = vec![
        read(1, "/h/r/a/1"),
        read(2, "/h/r/a/2"),
        read(3, "/h/r/b/x"),
        read(4, "/h/r/c/y"),
    ];
    let groups = groups(&qs, None, Scope::Run);
    assert_eq!(groups.len(), 1, "{groups:?}");
    let group = groups.first().unwrap();
    assert_eq!(group.rule, GroupRule::Tree);
    assert_eq!(ids(group), [1, 2, 3, 4]);
    assert_eq!(target(group), Some(&subtree(FileKind::Read, "/h/r")));
    // The anchor is a question of the group, and its answer resolves
    // each member.
    assert!(
        matches!(&group.reach, Reach::Width { anchor, .. } if group.members.contains(anchor)),
        "{group:?}"
    );
}

#[test]
fn a_tree_of_two_directories_takes_their_parent() {
    let qs = vec![
        read(1, "/srv/app/src/main.rs"),
        read(2, "/srv/app/tests/a.rs"),
    ];
    let groups = groups(&qs, None, Scope::Run);
    let group = groups.first().unwrap();
    assert_eq!(ids(group), [1, 2]);
    assert_eq!(target(group), Some(&subtree(FileKind::Read, "/srv/app")));
}

#[test]
fn a_group_never_holds_a_sensitive_question_or_two_kinds_or_two_keys() {
    let mut qs = vec![
        read(1, "/srv/app/src/a.rs"),
        question(
            2,
            "cargo",
            1,
            "cargo",
            file(FileKind::Write, "/srv/app/src/b.rs"),
        ),
        question(
            3,
            "make",
            1,
            "cargo",
            file(FileKind::Read, "/srv/app/src/c.rs"),
        ),
        question(
            4,
            "cargo",
            2,
            "cargo",
            file(FileKind::Read, "/srv/app/src/d.rs"),
        ),
        read(5, "/home/u/.ssh/id_ed25519"),
        read(6, "/home/u/.ssh/id_rsa"),
    ];
    assert!(matches!(
        qs.get(4).map(|q| q.ask.class),
        Some(Class::Sensitive(Sensitive::Credential))
    ));
    let found = groups(&qs, Some(Path::new(HOME)), Scope::Run);
    // No width group: each other question has another kind, key or
    // session. 1 and 2 are a group of their program, with exact answers.
    assert!(
        found.iter().all(|g| g.rule == GroupRule::Program),
        "{found:?}"
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(ids(found.first().unwrap()), [1, 2]);
    // The same file from the first session makes a tree group, and the
    // sensitive questions stay alone.
    qs.push(read(7, "/srv/app/src/e.rs"));
    let found = groups(&qs, Some(Path::new(HOME)), Scope::Run);
    assert!(found.iter().all(|g| !g.members.contains(&QuestionId(5))));
    assert!(found.iter().all(|g| !g.members.contains(&QuestionId(6))));
    let tree = found.iter().find(|g| g.rule == GroupRule::Tree).unwrap();
    assert_eq!(ids(tree), [1, 7]);
}

#[test]
fn a_base_domain_is_one_group_with_the_narrowest_wildcard() {
    let qs = vec![
        domain(1, "index.crates.io"),
        domain(2, "static.crates.io"),
        domain(3, "example.org"),
    ];
    let found = groups(&qs, None, Scope::Run);
    assert_eq!(found.len(), 1, "{found:?}");
    let group = found.first().unwrap();
    assert_eq!(group.rule, GroupRule::Domain);
    assert_eq!(ids(group), [1, 2]);
    assert_eq!(
        target(group).map(ToString::to_string).as_deref(),
        Some("domain *.crates.io")
    );
}

#[test]
fn the_other_questions_of_a_program_get_exact_answers() {
    let port = |id, p| {
        question(
            id,
            "psql",
            1,
            "psql",
            Request::Localhost(std::num::NonZeroU16::new(p).unwrap()),
        )
    };
    let found = groups(&[port(1, 5432), port(2, 6379)], None, Scope::Run);
    assert_eq!(found.len(), 1);
    let group = found.first().unwrap();
    assert_eq!(group.rule, GroupRule::Program);
    assert_eq!(group.reach, Reach::Each);
    assert_eq!(group.program.as_deref(), Some("psql"));
    // One question alone is no group.
    assert!(groups(&[port(1, 5432)], None, Scope::Run).is_empty());
}
