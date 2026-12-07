//! The groups of the open questions (`PLAN.md`, step 8.2): one answer
//! decides a group.
//!
//! Fixed rules make the groups, in this order; no model makes or suggests a
//! group. Each question is in one group at most.
//!
//! 1. **A tool place:** file accesses of one kind below the root of one
//!    tool place (`~/.cargo/registry`, `~/.npm`, `~/.cache/NAME`, see
//!    [`pent_rules::tool_root`]).
//! 2. **A directory tree:** file accesses of one kind whose directory is
//!    the same, or whose directories have the same parent.
//! 3. **A base domain:** domains below one registrable domain.
//! 4. **A program:** the other questions of one program.
//!
//! A group never holds a sensitive question, and its questions have one
//! key and one session, so the scope `run` resolves each one. A group of
//! rules 1 to 3 has one target: the narrowest entry of the menu of its
//! first question that resolves each question of the group, with the rule
//! of pentd ([`Resolving`]), and that stays inside the part of its rule
//! (the root of the tool place, the directory, the base domain). Its answer is one ordinary answer to that
//! question, so pentd checks it as each answer (`docs/security/pentd.md`).
//! The target can resolve more open questions than the rule found, also
//! the questions of other runs of the key with the scope `remember`: they
//! go into the group too, so the screen shows each question that the
//! answer decides. When the target resolves a question of an earlier group
//! (a deeper directory), that earlier group joins the new group for the
//! same reason. A group of rule 4 has no common target: its answer gives each
//! question its exact target.

use std::path::{Path, PathBuf};

use pent_rules::{
    psl, safe, tool_root, Class, Decision, FileKind, PathWidth, Question, QuestionId, Request,
    RuleKey, Scope, SessionId, Target,
};

use crate::daemon::queue::Resolving;

/// The rule that made a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupRule {
    /// File accesses below the root of one tool place.
    ToolPlace,
    /// File accesses in one directory, or in the directories of one parent.
    Tree,
    /// Domains below one registrable domain.
    Domain,
    /// The other questions of one program.
    Program,
}

/// What the answer to a group sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reach {
    /// One answer to `anchor`, with the place `width` of its menu, resolves
    /// each question of the group.
    Width {
        /// The question that gets the answer: the first question that the
        /// rule of the group found. After a merge, it is not always the
        /// first member.
        anchor: QuestionId,
        /// The place of `target` in the menu of `anchor`.
        width: u16,
        /// The target of the answer.
        target: Target,
    },
    /// Each question gets an answer with its exact target.
    Each,
}

/// A group of open questions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Group {
    /// The rule that made the group.
    pub(crate) rule: GroupRule,
    /// The questions, in the order of the asks.
    pub(crate) members: Vec<QuestionId>,
    /// What its answer sends.
    pub(crate) reach: Reach,
    /// The program of a group of rule 4, as the program chose it.
    pub(crate) program: Option<String>,
}

impl Group {
    /// The title of the group on the screen. Each text that the program
    /// chose is escaped, and the name of a program is in quotes.
    pub(crate) fn title(&self) -> String {
        let target = match &self.reach {
            Reach::Width { target, .. } => safe(&target.to_string()).into_owned(),
            Reach::Each => String::new(),
        };
        match self.rule {
            GroupRule::ToolPlace => format!("tool place: {target}"),
            GroupRule::Tree => format!("tree: {target}"),
            GroupRule::Domain => format!("base domain: {target}"),
            GroupRule::Program => format!(
                "program: {}, each with its exact target",
                safe(&format!(
                    "{:?}",
                    self.program.as_deref().unwrap_or_default()
                ))
            ),
        }
    }
}

/// The fields that each question of a group shares, with the part of the
/// rule (the root, the directory, the domain or the program).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Bucket<'a, T: PartialEq> {
    key: &'a RuleKey,
    session: SessionId,
    part: T,
    members: Vec<&'a Question>,
}

/// Put `question` into the bucket of `part` in `buckets`.
fn add<'a, T: PartialEq>(buckets: &mut Vec<Bucket<'a, T>>, question: &'a Question, part: T) {
    let ask = &question.ask;
    match buckets
        .iter_mut()
        .find(|b| *b.key == ask.key && b.session == ask.session && b.part == part)
    {
        Some(bucket) => bucket.members.push(question),
        None => buckets.push(Bucket {
            key: &ask.key,
            session: ask.session,
            part,
            members: vec![question],
        }),
    }
}

/// The groups of `questions` (in the order of the asks). `home` is the
/// home directory of the user, for the tool places. `scope` is the scope of
/// the next answer: with `remember`, the target of a group also resolves
/// the questions of the other runs of the key, and they go into the group.
pub(crate) fn groups(questions: &[Question], home: Option<&Path>, scope: Scope) -> Vec<Group> {
    let mut free: Vec<&Question> = questions
        .iter()
        .filter(|q| q.ask.class == Class::Normal)
        .collect();
    let mut out = Vec::new();

    // 1. The tool places.
    let mut tools = Vec::new();
    for question in &free {
        if let (Some((kind, path)), Some(home)) = (file_of(question), home) {
            if let Some(root) = tool_root(path, home) {
                add(&mut tools, question, (kind, root));
            }
        }
    }
    for bucket in tools {
        let (_, root) = &bucket.part;
        let within = |t: &Target| file_target_below(t, root);
        width_group(
            questions,
            &mut free,
            &mut out,
            (GroupRule::ToolPlace, scope),
            &bucket.members,
            &within,
        );
    }

    // 2. The directory trees: the deepest directory first, so a group is
    // as narrow as it can be.
    let mut trees: Vec<Bucket<'_, (FileKind, PathBuf)>> = Vec::new();
    for question in &free {
        if let Some((kind, path)) = file_of(question) {
            let base = base_dir(kind, path);
            for dir in base.ancestors().take(2) {
                add(&mut trees, question, (kind, dir.to_path_buf()));
            }
        }
    }
    trees.sort_by_key(|b| std::cmp::Reverse(b.part.1.components().count()));
    for bucket in trees {
        let (_, dir) = &bucket.part;
        let within = |t: &Target| file_target_below(t, dir);
        width_group(
            questions,
            &mut free,
            &mut out,
            (GroupRule::Tree, scope),
            &bucket.members,
            &within,
        );
    }

    // 3. The base domains.
    let mut domains = Vec::new();
    for question in &free {
        if let Request::Domain(name) = &question.ask.request {
            if let Some(base) = psl::registrable_domain(name.as_str()) {
                add(&mut domains, question, base.to_string());
            }
        }
    }
    for bucket in domains {
        let within = |t: &Target| domain_target_below(t, &bucket.part);
        width_group(
            questions,
            &mut free,
            &mut out,
            (GroupRule::Domain, scope),
            &bucket.members,
            &within,
        );
    }

    // 4. The programs.
    let mut programs = Vec::new();
    for question in &free {
        add(&mut programs, question, question.ask.program.clone());
    }
    for bucket in programs {
        if bucket.members.len() >= 2 {
            out.push(Group {
                rule: GroupRule::Program,
                members: bucket.members.iter().map(|q| q.id).collect(),
                reach: Reach::Each,
                program: Some(bucket.part),
            });
        }
    }
    out
}

/// The kind and the path of a file question.
fn file_of(question: &Question) -> Option<(FileKind, &Path)> {
    match &question.ask.request {
        Request::File { kind, path } => Some((*kind, path.as_path())),
        _ => None,
    }
}

/// The directory of a file access, as the width menu counts it: the path
/// itself for a list, else its parent.
fn base_dir(kind: FileKind, path: &Path) -> &Path {
    if kind == FileKind::List {
        path
    } else {
        path.parent().unwrap_or(path)
    }
}

/// Return true if `target` is a file target at `dir` or below it.
fn file_target_below(target: &Target, dir: &Path) -> bool {
    match target {
        Target::File { width, .. } => match width {
            PathWidth::Exact(p) | PathWidth::Subtree(p) => p.as_path().starts_with(dir),
        },
        _ => false,
    }
}

/// Return true if `target` is a domain target whose name is `base` or a
/// name below it.
fn domain_target_below(target: &Target, base: &str) -> bool {
    let Target::Domain(width) = target else {
        return false;
    };
    let name = width.name().as_str();
    name == base
        || name
            .strip_suffix(base)
            .is_some_and(|head| head.ends_with('.'))
}

/// Make a group of `members` with one target, when at least two of them
/// are still free and a target of the menu of the first one resolves each
/// and `within` accepts it: the target stays inside the part of the rule
/// (the root, the directory, the domain). The group takes each free
/// question that the target resolves with `scope`. An earlier group in
/// `out` whose questions the target resolves joins the new group. When the
/// target resolves only a part of an earlier group, no group comes from it.
/// `questions` holds each open question, in the order of the asks.
fn width_group(
    questions: &[Question],
    free: &mut Vec<&Question>,
    out: &mut Vec<Group>,
    (rule, scope): (GroupRule, Scope),
    members: &[&Question],
    within: &dyn Fn(&Target) -> bool,
) {
    let members: Vec<&Question> = members
        .iter()
        .filter(|m| free.iter().any(|f| f.id == m.id))
        .copied()
        .collect();
    if members.len() < 2 {
        return;
    }
    let Some((anchor, width, target)) = covering(&members, within) else {
        return;
    };
    let answer = Resolving::new(
        &anchor.ask.key,
        anchor.ask.session,
        &target,
        Decision::Allow,
        scope,
    );
    let resolved = |q: &Question| q.id == anchor.id || answer.resolves(&q.ask);
    // An earlier group whose questions the answer decides joins this group:
    // one answer decides both, so the screen shows them as one group. An
    // earlier group that the answer decides only in part cannot join (the
    // group would show a question that its answer does not decide), so no
    // group comes from this target.
    let decided = |id: &QuestionId| questions.iter().any(|q| q.id == *id && resolved(q));
    let mut joining = Vec::new();
    for (i, group) in out.iter().enumerate() {
        let count = group.members.iter().filter(|id| decided(id)).count();
        if count == group.members.len() {
            joining.push(i);
        } else if count > 0 {
            return;
        }
    }
    let mut taken = Vec::new();
    free.retain(|q| {
        let take = resolved(q);
        if take {
            taken.push(q.id);
        }
        !take
    });
    for i in joining.into_iter().rev() {
        taken.extend(out.remove(i).members);
    }
    let place = |id: &QuestionId| questions.iter().position(|q| q.id == *id);
    taken.sort_by_key(place);
    out.push(Group {
        rule,
        members: taken,
        reach: Reach::Width {
            anchor: anchor.id,
            width,
            target,
        },
        program: None,
    });
}

/// The first question of `members`, the narrowest place of its menu that
/// `within` accepts and that resolves each question of `members`, and its
/// target. The questions of `members` have one session, so the scope
/// `run` is enough for the check.
fn covering<'a>(
    members: &[&'a Question],
    within: &dyn Fn(&Target) -> bool,
) -> Option<(&'a Question, u16, Target)> {
    let anchor = *members.first()?;
    let ask = &anchor.ask;
    ask.menu.iter().enumerate().find_map(|(i, target)| {
        if !within(target) {
            return None;
        }
        let answer = Resolving::new(&ask.key, ask.session, target, Decision::Allow, Scope::Run);
        let all = members
            .iter()
            .all(|m| m.id == anchor.id || answer.resolves(&m.ask));
        all.then(|| Some((anchor, u16::try_from(i).ok()?, target.clone())))
            .flatten()
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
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
}
