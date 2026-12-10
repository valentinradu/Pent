//! The grants of the rules: what the rules of the key give to the static
//! layers at the start, and why an allow rule stays out of them.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use pent_rules::{Class, Decision, FileKind, PathWidth, Request, Rule, RuleSet, Source, Target};
use pent_settings::SandboxPaths;

use crate::daemon::classes::Classes;

/// What the rules of the key give to the static layers at the start.
#[derive(Debug, Default)]
pub(crate) struct Grants {
    /// The paths for Landlock.
    pub paths: SandboxPaths,
    /// The domains for the list of the proxy, in its form.
    pub domains: Vec<String>,
    /// The Unix sockets for the supervisor.
    pub unix_sockets: Vec<PathBuf>,
    /// The ports on the loopback of the host.
    pub ports: Vec<NonZeroU16>,
    /// The allow rules that the static layers cannot hold, and why.
    pub held_back: Vec<(Target, HeldBack)>,
}

/// Why an allow rule does not go into a static layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldBack {
    /// A deny rule is inside its width.
    Hole,
    /// The rule names one directory, and Landlock gives a whole tree.
    Directory,
    /// The rule names one path that is missing at the start. The FUSE
    /// server would give a missing path its tree (SEC-3), so the chain
    /// answers the rule; Landlock skips a missing path anyway.
    Missing,
    /// The rule names a file of pent.
    PentFiles,
    /// The rule names the port of the advisor.
    PentPort,
    /// A subtree covers a sensitive path or a file of pent: only an exact
    /// rule gives such a path.
    Sensitive,
    /// The sandbox cannot take the path as it is: the path is not UTF-8,
    /// or it ends with `*`, which the sandbox reads as a pattern.
    PathForm,
}

impl HeldBack {
    /// The reason as text, for a warning.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Self::Hole => "a deny rule is inside it",
            Self::Directory => "it names one directory, and the sandbox gives only whole trees",
            Self::Missing => "it names one path that is missing at the start",
            Self::PentFiles => "it names the files of pent",
            Self::PentPort => "it names the port of the advisor",
            Self::PathForm => {
                "the sandbox cannot take this path as it is (a name that is not UTF-8, or a trailing *)"
            }
            Self::Sensitive => {
                "a sensitive path or a file of pent is inside it, and only an exact rule gives such a path"
            }
        }
    }
}

/// What a path is now, for the grants of an exact rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathKind {
    /// Nothing is at the path.
    Missing,
    /// A directory, also through a link.
    Directory,
    /// A file that is not a directory.
    File,
}

impl PathKind {
    /// What `path` is now. A link counts as its target; a broken link is
    /// missing.
    pub(crate) fn of(path: &Path) -> Self {
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_dir() => Self::Directory,
            Ok(_) => Self::File,
            Err(_) => Self::Missing,
        }
    }
}

impl Grants {
    /// The grants of `rules`. `classes` holds the classes of the user, or
    /// `None` when the home directory is not known: then no subtree goes
    /// into Landlock. `kind_of` tells what a path is now.
    pub(crate) fn of(
        rules: &RuleSet,
        classes: Option<&Classes>,
        kind_of: impl Fn(&Path) -> PathKind,
    ) -> Self {
        let mut grants = Self::default();
        for rule in rules.rules.iter().filter(|r| r.decision == Decision::Allow) {
            if !rules.is_whole(rule) {
                grants.held_back.push((rule.target.clone(), HeldBack::Hole));
                continue;
            }
            match &rule.target {
                Target::File { kind, width } => {
                    if let Some(why) = file_held_back(rules, *kind, width, classes, &kind_of) {
                        grants.held_back.push((rule.target.clone(), why));
                        continue;
                    }
                    let (PathWidth::Exact(base) | PathWidth::Subtree(base)) = width;
                    let path = base.as_path();
                    let lists = &mut grants.paths;
                    match kind {
                        FileKind::List => push_new(&mut lists.traversal, path),
                        FileKind::Read => push_new(&mut lists.read, path),
                        FileKind::Write => push_new(&mut lists.read_write, path),
                        // The execute list of the sandbox gives no read of
                        // a file, and an exec rule includes the read.
                        FileKind::Exec => {
                            push_new(&mut lists.read, path);
                            push_new(&mut lists.execute, path);
                        }
                    }
                    // The program must reach the path: each parent below
                    // `/` gets the traversal. `/` is in the defaults.
                    for parent in path.ancestors().skip(1) {
                        if parent.parent().is_some() {
                            push_new(&mut lists.traversal, parent);
                        }
                    }
                }
                Target::Domain(width) => grants.domains.push(width.to_string()),
                Target::UnixSocket(path) => {
                    // A socket of pent (for example `pentd.sock`) stays out
                    // of the sandbox, as during the run (`Decider::known`).
                    let pent = classes.is_some_and(|c| {
                        c.decide(&Request::UnixSocket(path.clone())).0 == Class::Pent
                    });
                    if pent {
                        grants
                            .held_back
                            .push((rule.target.clone(), HeldBack::PentFiles));
                    } else {
                        grants.unix_sockets.push(path.as_path().to_path_buf());
                    }
                }
                Target::Localhost(port) => {
                    let pent = classes
                        .is_some_and(|c| c.decide(&Request::Localhost(*port)).0 == Class::Pent);
                    if pent {
                        grants
                            .held_back
                            .push((rule.target.clone(), HeldBack::PentPort));
                    } else {
                        grants.ports.push(*port);
                    }
                }
            }
        }
        grants
    }
}

/// The kinds that the sandbox gives for a file rule of the kind `kind`. A
/// write grant of Landlock also gives the right to run a file, so a write
/// rule must hold as an exec rule too.
pub(super) const fn static_kinds(kind: FileKind) -> &'static [FileKind] {
    match kind {
        FileKind::List => &[FileKind::List],
        FileKind::Read => &[FileKind::Read],
        FileKind::Write => &[FileKind::Write, FileKind::Exec],
        FileKind::Exec => &[FileKind::Exec],
    }
}

/// Why a whole file rule of the kind `kind` on `width` cannot go into
/// Landlock, or `None` when it can.
///
/// An exact rule goes in only for a file that exists at the start: the
/// FUSE server gives a rule on a directory or on a missing path the tree
/// below it, and only a file is a leaf (SEC-3). The class of a subtree is
/// the class of its base alone; [`Classes::subtree_holds_guard`] checks the
/// locations below it.
pub(super) fn file_held_back(
    rules: &RuleSet,
    kind: FileKind,
    width: &PathWidth,
    classes: Option<&Classes>,
    kind_of: impl Fn(&Path) -> PathKind,
) -> Option<HeldBack> {
    let (PathWidth::Exact(base) | PathWidth::Subtree(base)) = width;
    let path = base.as_path();
    if path.to_str().is_none_or(|text| text.ends_with('*')) {
        return Some(HeldBack::PathForm);
    }
    let subtree = matches!(width, PathWidth::Subtree(_));
    for &given in static_kinds(kind) {
        let same_width = Rule {
            target: Target::File {
                kind: given,
                width: width.clone(),
            },
            decision: Decision::Allow,
            source: Source::Human,
            created: SystemTime::UNIX_EPOCH,
            workspace: None,
        };
        if !rules.is_whole(&same_width) {
            return Some(HeldBack::Hole);
        }
        let class = classes.map(|c| {
            c.decide_alone(&Request::File {
                kind: given,
                path: base.clone(),
            })
        });
        match class {
            Some(Class::Pent) => return Some(HeldBack::PentFiles),
            Some(Class::Sensitive(_)) if subtree => return Some(HeldBack::Sensitive),
            _ if subtree && classes.is_none_or(|c| c.subtree_holds_guard(path, given)) => {
                return Some(HeldBack::Sensitive)
            }
            _ => {}
        }
    }
    if subtree {
        return None;
    }
    match kind_of(path) {
        PathKind::Directory => Some(HeldBack::Directory),
        PathKind::Missing => Some(HeldBack::Missing),
        PathKind::File => None,
    }
}

/// Add the text of `path` to `list` when it is not there. The caller
/// checked that the path is UTF-8.
fn push_new(list: &mut Vec<String>, path: &Path) {
    let text = path.to_string_lossy().into_owned();
    if !list.contains(&text) {
        list.push(text);
    }
}
