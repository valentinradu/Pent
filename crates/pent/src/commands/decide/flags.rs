//! The flags of `pent run` as the rules of the flag layer, and the
//! warnings of a flag over a sensitive location.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

use pent_rules::{
    Decision, DomainWidth, FileKind, PathWidth, Rule, RuleKey, RulePath, RuleSet, Target,
};

use super::grants::{file_held_back, HeldBack, PathKind};
use crate::daemon::classes::Classes;

/// The flags of `pent run` that give an access, as the rules of the flag
/// layer. A path flag covers its subtree, as Landlock does. A relative path
/// resolves against `workspace`, and a leading `~` against the home
/// directory. A flag that is not a valid target stays out of the chain;
/// the static layer still gets it.
pub(crate) struct FlagLists<'a> {
    /// The workspace of `-w`, as the user wrote it: list, read, write and
    /// exec in its subtree.
    pub workspace: Option<&'a Path>,
    /// `--read`.
    pub read: &'a [PathBuf],
    /// `--write`.
    pub write: &'a [PathBuf],
    /// `--execute`.
    pub execute: &'a [PathBuf],
    /// `--allow`.
    pub allow: &'a [String],
    /// `--unix-socket`.
    pub unix_sockets: &'a [PathBuf],
    /// `--localhost`.
    pub localhost: &'a [NonZeroU16],
}

impl FlagLists<'_> {
    /// The rules of the flags for the key `key`. A relative path resolves
    /// against `workspace`.
    ///
    /// Each path gives a rule for the path as the user wrote it, and one
    /// more for its canonical form when the two differ, so a request in
    /// either form finds the flag (a link such as `/home` to `/var/home`).
    pub(crate) fn rules(&self, key: RuleKey, workspace: &Path) -> RuleSet {
        let rule = |target| Rule {
            target,
            decision: Decision::Allow,
            workspace: None,
        };
        let paths = |p: &Path| -> Vec<RulePath> {
            pent_rules::PathForms::of(pent_settings::expand_and_join(p, workspace))
                .into_paths()
                .into_iter()
                .filter_map(|p| RulePath::new(p).ok())
                .collect()
        };
        let mut rules = Vec::new();
        for dir in self.workspace.map(paths).unwrap_or_default() {
            rules.extend(
                [
                    FileKind::List,
                    FileKind::Read,
                    FileKind::Write,
                    FileKind::Exec,
                ]
                .map(|kind| {
                    rule(Target::File {
                        kind,
                        width: PathWidth::Subtree(dir.clone()),
                    })
                }),
            );
        }
        for (kind, list) in [
            (FileKind::Read, self.read),
            (FileKind::Write, self.write),
            (FileKind::Exec, self.execute),
        ] {
            rules.extend(list.iter().flat_map(|p| paths(p)).map(|p| {
                rule(Target::File {
                    kind,
                    width: PathWidth::Subtree(p),
                })
            }));
        }
        rules.extend(
            self.allow
                .iter()
                .filter_map(|d| d.parse::<DomainWidth>().ok())
                .map(|w| rule(Target::Domain(w))),
        );
        rules.extend(
            self.unix_sockets
                .iter()
                .flat_map(|p| paths(p))
                .map(|p| rule(Target::UnixSocket(p))),
        );
        rules.extend(
            self.localhost
                .iter()
                .map(|port| rule(Target::Localhost(*port))),
        );
        RuleSet {
            key,
            rules,
            defaults: pent_rules::Defaults::empty(),
            only: pent_rules::OnlyLists::new(),
        }
    }
}

/// The warnings of the flags `flags`: each flag on a subtree that covers a
/// sensitive location or a location of the guard list. Such a flag still
/// applies, because the user gives it for this run, but the user must know.
/// A flag that covers the files of pent gets a note: they stay hidden (the
/// pent class comes first in the chain, and the sandbox masks them).
pub(crate) fn flag_warnings(flags: &RuleSet, classes: &Classes) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for rule in &flags.rules {
        let Target::File { kind, width } = &rule.target else {
            continue;
        };
        let (PathWidth::Exact(base) | PathWidth::Subtree(base)) = width;
        // One line for each path: `-w` gives four kinds on one path.
        let text = base.as_path().to_string_lossy();
        let shown = pent_rules::safe(&text);
        let whole = |r: &Rule| flags.is_whole(r);
        let line = match file_held_back(&whole, *kind, width, Some(classes), PathKind::of) {
            Some(HeldBack::Sensitive) => {
                format!("a flag gives {shown} for this run, and a sensitive location is inside it")
            }
            Some(HeldBack::PentFiles) => {
                format!("a flag gives {shown}, but the files of pent there stay hidden")
            }
            _ => continue,
        };
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines
}
