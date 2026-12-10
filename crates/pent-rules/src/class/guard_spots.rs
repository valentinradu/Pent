//! The locations of the guard list at a directory or below it: the checks
//! of a subtree rule, of a graft and of a rename.

use std::path::Path;

use super::classifier::{guard_checks, guard_location};
use super::{Class, Classifier};
use crate::guard::GuardTarget;
use crate::rule::FileKind;

impl Classifier {
    /// Return true if a subtree on `dir` covers a location of the guard
    /// list: a credential, a file that runs code later, or a directory of
    /// pent. A rule on such a subtree would give a sensitive path through a
    /// wider rule.
    #[must_use]
    pub fn subtree_holds_guard(&self, dir: &Path) -> bool {
        self.guard
            .iter()
            .filter_map(|rule| guard_location(&rule.target))
            .any(|location| location.starts_with(dir))
    }

    /// Return true if a subtree rule of the kind `kind` on `dir` covers a
    /// location of the guard list that makes an access of this kind
    /// sensitive, as [`Classifier::classify`] decides one access. Thus a
    /// read rule may cover a directory where the guard stops only a write.
    ///
    /// A rule of file names in a directory (`*.pth` in `~/.local/lib`)
    /// matches a file at any depth below its directory, so a subtree inside
    /// that directory holds the location too: `write
    /// ~/.local/lib/python3.13/site-packages/**` can make `evil.pth`.
    #[must_use]
    pub fn subtree_holds_guard_for(&self, dir: &Path, kind: FileKind) -> bool {
        let checks = guard_checks(kind);
        self.guard
            .iter()
            .filter(|rule| checks.contains(&rule.access))
            .any(|rule| subtree_covers(&rule.target, dir))
    }
}

impl Classifier {
    /// Return true if `path` is in the pent class, for any kind of file
    /// access: a directory of pent, or a rule of the guard list of the
    /// class [`Class::Pent`]. Quicker than [`Classifier::classify`], which also
    /// looks for a sensitive class.
    #[must_use]
    pub fn in_pent_class(&self, path: &Path) -> bool {
        self.is_pent(path)
            || self.guard.iter().any(|rule| {
                rule.class == Class::Pent
                    && match &rule.target {
                        GuardTarget::Exact(p) => path == p,
                        GuardTarget::Subtree(p) => path.starts_with(p),
                        GuardTarget::FilesInDir { .. } | GuardTarget::BinaryName(_) => false,
                    }
            })
    }

    /// Return true if a directory of pent is at `dir` or below it.
    #[must_use]
    pub fn holds_pent_dir(&self, dir: &Path) -> bool {
        self.pent.iter().any(|p| p.starts_with(dir))
    }

    /// Return true if `dir` is strictly inside the directory of a rule of
    /// file names (`*.pth` in `~/.local/lib`, the keys in `~/.ssh`) for a
    /// write (see [`Classifier::name_areas`]).
    #[must_use]
    #[cfg(test)]
    pub(crate) fn in_name_area(&self, dir: &Path) -> bool {
        !self.name_areas(dir).is_empty()
    }

    /// The directories of the rules of file names for a write (`*.pth` in
    /// `~/.local/lib`, the keys in `~/.ssh`) that hold `dir` strictly
    /// inside them. Such a rule matches a file at any depth, so a directory
    /// that moves to a place with other name areas can carry a matched name
    /// to a new place with no check of that name. A move between two places
    /// with the same name areas keeps each name under the same rules. The
    /// FUSE server does not move a directory between two places with other
    /// name areas with one `renameat2(2)` (see `docs/security/fuse.md`).
    #[must_use]
    pub fn name_areas(&self, dir: &Path) -> Vec<&Path> {
        let checks = guard_checks(FileKind::Write);
        let mut areas: Vec<&Path> = self
            .guard
            .iter()
            .filter(|rule| checks.contains(&rule.access))
            .filter_map(|rule| match &rule.target {
                GuardTarget::FilesInDir { dir: names, .. }
                    if dir.starts_with(names) && dir != names =>
                {
                    Some(names.as_path())
                }
                _ => None,
            })
            .collect();
        areas.sort_unstable();
        areas.dedup();
        areas
    }

    /// The locations of the guard list below `dir` (or at `dir`) that make
    /// an access of the kind `kind` sensitive, or put it in the pent class.
    /// A graft of `dir` must keep each of them with FUSE.
    ///
    /// A rule of file names in a directory above `dir` matches files at any
    /// depth, also in `dir`: its spot is `dir` itself, so no graft of `dir`
    /// is safe.
    #[must_use]
    pub fn guard_spots_in<'a>(&'a self, dir: &'a Path, kind: FileKind) -> Vec<GuardSpot<'a>> {
        let checks = guard_checks(kind);
        self.guard
            .iter()
            .filter(|rule| checks.contains(&rule.access))
            .filter_map(|rule| {
                let (path, subtree) = match &rule.target {
                    GuardTarget::Subtree(p) => (p.as_path(), true),
                    GuardTarget::FilesInDir { dir: names, .. } if dir.starts_with(names) => {
                        (dir, true)
                    }
                    GuardTarget::FilesInDir { dir, .. } => (dir.as_path(), true),
                    GuardTarget::Exact(p) => (p.as_path(), false),
                    GuardTarget::BinaryName(_) => return None,
                };
                path.starts_with(dir).then_some(GuardSpot {
                    path,
                    class: rule.class,
                    subtree,
                })
            })
            .collect()
    }
}

/// One location of the guard list below a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardSpot<'a> {
    /// The path of the location.
    pub path: &'a Path,
    /// The class of the guard rule: [`Class::Sensitive`] or [`Class::Pent`].
    pub class: Class,
    /// True for a whole directory (a `Subtree` or a `FilesInDir` target);
    /// false for one path, which can be a file that does not exist yet.
    pub subtree: bool,
}

/// Return true if a subtree on `dir` covers a path that `target` matches:
/// the location is at `dir` or below it, or `target` matches file names at
/// any depth of a directory that holds `dir`.
fn subtree_covers(target: &GuardTarget, dir: &Path) -> bool {
    match target {
        GuardTarget::FilesInDir { dir: names, .. } => {
            names.starts_with(dir) || dir.starts_with(names)
        }
        _ => guard_location(target).is_some_and(|location| location.starts_with(dir)),
    }
}
