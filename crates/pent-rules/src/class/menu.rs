//! The width menu of a question: the targets that an answer can name, from
//! the narrowest to the widest.

use std::path::Path;

use super::{Class, Classifier};
use crate::psl;
use crate::rule::{Access, Depth, DomainName, DomainWidth, FileKind, PathWidth, RulePath, Target};

impl Classifier {
    /// The width menu of `access`, from the narrowest target to the widest.
    ///
    /// - A file: the exact path, then a subtree for each parent directory.
    ///   A list also gets the subtree of the directory itself. No subtree is
    ///   `/`, a directory directly below `/`, the home directory or a parent
    ///   of it.
    /// - A domain: the exact name, then `*.parent` and `**.parent`, then
    ///   `**.base` for each wider base up to the registrable domain. No
    ///   wildcard covers a public suffix.
    /// - A Unix socket or a port: the exact target.
    ///
    /// A sensitive access gets only the exact target. A pent access gets an
    /// empty menu: nobody answers it.
    #[must_use]
    pub fn widths(&self, access: &Access<'_>) -> Vec<Target> {
        match self.classify(access) {
            Class::Pent => return Vec::new(),
            Class::Sensitive(_) => return vec![exact_target(access)],
            Class::Normal => {}
        }
        match access {
            Access::File { kind, path } => self.file_widths(*kind, path),
            Access::Domain(name) => domain_widths(name),
            Access::UnixSocket(_) | Access::Localhost(_) => vec![exact_target(access)],
        }
    }

    /// The width menu of a normal file access.
    fn file_widths(&self, kind: FileKind, path: &RulePath) -> Vec<Target> {
        let target = |width| Target::File { kind, width };
        let mut menu = vec![target(PathWidth::Exact(path.clone()))];
        let first = if kind == FileKind::List {
            Some(path.as_path())
        } else {
            path.as_path().parent()
        };
        for dir in first.into_iter().flat_map(Path::ancestors) {
            if !self.subtree_allowed(dir) {
                break;
            }
            if let Ok(dir) = RulePath::new(dir) {
                menu.push(target(PathWidth::Subtree(dir)));
            }
        }
        menu
    }

    /// Return true if a subtree rule on `dir` is narrow enough for the menu:
    /// not `/`, not a directory directly below `/`, not the home directory
    /// or a parent of it, and not a directory that holds a location of the
    /// guard list. The guard list holds each directory of pent too
    /// (`Class::Pent`). Thus no menu offers `~/.config/**`, which
    /// holds `~/.config/pent` and many credentials.
    fn subtree_allowed(&self, dir: &Path) -> bool {
        dir.components().count() > 2
            && !self.home.starts_with(dir)
            && !self.subtree_holds_guard(dir)
    }
}

/// The exact target of `access`: the only width of a sensitive access.
#[must_use]
pub fn exact_target(access: &Access<'_>) -> Target {
    match access {
        Access::File { kind, path } => Target::File {
            kind: *kind,
            width: PathWidth::Exact((*path).clone()),
        },
        Access::Domain(name) => Target::Domain(DomainWidth::Exact((*name).clone())),
        Access::UnixSocket(path) => Target::UnixSocket((*path).clone()),
        Access::Localhost(port) => Target::Localhost(*port),
    }
}

/// The width menu of a domain.
fn domain_widths(name: &DomainName) -> Vec<Target> {
    let mut menu = vec![Target::Domain(DomainWidth::Exact(name.clone()))];
    let Some(registrable) = psl::registrable_domain(name.as_str()) else {
        return menu;
    };
    // Each base from the parent of the name up to the registrable domain.
    let bases = name
        .as_str()
        .match_indices('.')
        .filter_map(|(i, _)| name.as_str().get(i.saturating_add(1)..))
        .take_while(|base| base.len() >= registrable.len());
    for (n, base) in bases.enumerate() {
        let Ok(base) = base.parse::<DomainName>() else {
            continue;
        };
        if n == 0 {
            if let Ok(width) = DomainWidth::wildcard(base.clone(), Depth::OneLabel) {
                menu.push(Target::Domain(width));
            }
        }
        if let Ok(width) = DomainWidth::wildcard(base, Depth::Any) {
            menu.push(Target::Domain(width));
        }
    }
    menu
}
