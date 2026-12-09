//! The groups of the open questions: one answer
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
mod tests;
