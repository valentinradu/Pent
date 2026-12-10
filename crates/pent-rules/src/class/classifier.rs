//! The classifier: the class of one access of one user, from the guard list,
//! the directories of pent and the lists of sockets and ports.

use std::path::{Path, PathBuf};

use super::{
    Class, Sensitive, AGENT_DIR_PREFIX, ESCAPE_SOCKETS, HOME_AGENT_SOCKETS, PENT_HOME_DIRS,
    RESOLVER_SOCKETS,
};
use crate::guard::{classify, guard_rules_with, GuardAccess, GuardRule, GuardTarget};
use crate::localhost::CONTROL_PORTS;
use crate::rule::{Access, FileKind};

/// The classes of the accesses of one user.
#[derive(Debug, Clone)]
pub struct Classifier {
    pub(super) home: PathBuf,
    pub(super) guard: Vec<GuardRule>,
    pub(super) pent: Vec<PathBuf>,
    /// The directories where `pent run` makes the directory of an
    /// `agent.sock` ([`AGENT_DIR_PREFIX`]): the parent of each directory of
    /// pent, and `/tmp`.
    agent_parents: Vec<PathBuf>,
    /// The ports on localhost in the pent class: the port of the advisor.
    pent_ports: Vec<std::num::NonZeroU16>,
}

impl Classifier {
    /// The classes for the home directory `home`.
    ///
    /// `pent_dirs` holds the real directories of pent when they differ from
    /// [`PENT_HOME_DIRS`]: the config and state directories under
    /// `$XDG_CONFIG_HOME` and `$XDG_STATE_HOME`, and the directory of
    /// `pentd.sock`. The directories of [`PENT_HOME_DIRS`] stay in the list.
    #[must_use]
    pub fn new(home: &Path, pent_dirs: &[PathBuf]) -> Self {
        let mut pent: Vec<PathBuf> = PENT_HOME_DIRS.iter().map(|d| home.join(d)).collect();
        for dir in pent_dirs {
            if !pent.contains(dir) {
                pent.push(dir.clone());
            }
        }
        let mut agent_parents = vec![PathBuf::from("/tmp")];
        for parent in pent_dirs.iter().filter_map(|d| d.parent()) {
            if !agent_parents.iter().any(|p| p == parent) {
                agent_parents.push(parent.to_path_buf());
            }
        }
        Self {
            home: home.to_path_buf(),
            guard: guard_rules_with(home, pent_dirs),
            pent,
            agent_parents,
            pent_ports: Vec::new(),
        }
    }

    /// The same classes, with `ports` on localhost in the pent class: the
    /// server of the advisor (`docs/design/pent.md`, section 8.1). No answer
    /// and no rule opens such a port to the sandbox.
    #[must_use]
    pub fn with_pent_ports(mut self, ports: &[std::num::NonZeroU16]) -> Self {
        self.pent_ports.extend_from_slice(ports);
        self
    }

    /// The class of `access`.
    #[must_use]
    pub fn classify(&self, access: &Access<'_>) -> Class {
        match access {
            Access::File { kind, path } => self.file(*kind, path.as_path()),
            Access::Domain(_) => Class::Normal,
            Access::UnixSocket(path) => self.unix_socket(path.as_path()),
            Access::Localhost(port) => {
                if self.pent_ports.contains(port) {
                    Class::Pent
                } else if CONTROL_PORTS.iter().any(|(p, _)| *p == port.get()) {
                    Class::Sensitive(Sensitive::ControlPort)
                } else {
                    Class::Normal
                }
            }
        }
    }

    /// The class of `access` for its own path or name alone: for a write
    /// of a directory, without the locations of the guard list below it
    /// (see [`Classifier::classify`]). A graft or a static grant of a
    /// subtree checks those locations itself, with its holes or with
    /// [`Classifier::subtree_holds_guard_for`].
    #[must_use]
    pub fn classify_alone(&self, access: &Access<'_>) -> Class {
        match access {
            Access::File { kind, path } => self.file_alone(*kind, path.as_path()),
            _ => self.classify(access),
        }
    }

    /// The class of a file access.
    ///
    /// A write of a directory entry is also its rename and its removal, and
    /// the FUSE server moves a whole tree with one `renameat2(2)`. Thus a
    /// write of a path that holds a sensitive location of the guard list
    /// gets the strictest class of those locations (SEC-4): a rename of
    /// `~/.ssh` out, or of a new tree in as `~/.ssh`, is sensitive.
    ///
    /// A directory that holds a directory of pent (`~/.config`) is not in
    /// the pent class: a program may make a missing `~/.config`. The FUSE
    /// server moves no such directory with one `renameat2(2)`
    /// ([`Classifier::holds_pent_dir`]), so each file of pent stays in the
    /// pent class.
    fn file(&self, kind: FileKind, path: &Path) -> Class {
        match self.file_alone(kind, path) {
            Class::Normal if kind == FileKind::Write => self.held_class(path),
            class => class,
        }
    }

    /// The class of a file access for the path alone.
    fn file_alone(&self, kind: FileKind, path: &Path) -> Class {
        if self.is_pent(path) {
            return Class::Pent;
        }
        guard_checks(kind)
            .iter()
            .find_map(|access| classify(&self.guard, path, *access))
            .unwrap_or(Class::Normal)
    }

    /// The class of the first sensitive location of the guard list for a
    /// write at `dir` or below it, or [`Class::Normal`] when it holds none.
    /// The directories of pent do not count (see [`Classifier::file`]).
    fn held_class(&self, dir: &Path) -> Class {
        let checks = guard_checks(FileKind::Write);
        self.guard
            .iter()
            .filter(|rule| checks.contains(&rule.access))
            .filter(|rule| matches!(rule.class, Class::Sensitive(_)))
            .find(|rule| guard_location(&rule.target).is_some_and(|l| l.starts_with(dir)))
            .map_or(Class::Normal, |rule| rule.class)
    }

    /// The class of a connection to a Unix socket.
    fn unix_socket(&self, path: &Path) -> Class {
        if self.is_pent(path) || self.is_agent_socket(path) {
            return Class::Pent;
        }
        let listed = |list: &[&str]| list.iter().any(|s| path == Path::new(s));
        if listed(ESCAPE_SOCKETS) {
            return Class::Sensitive(Sensitive::EscapeSocket);
        }
        if listed(RESOLVER_SOCKETS) {
            return Class::Sensitive(Sensitive::ResolverSocket);
        }
        let agent = HOME_AGENT_SOCKETS.iter().any(|(dir, prefix)| {
            path.parent() == Some(self.home.join(dir).as_path())
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(prefix))
        });
        if agent {
            Class::Sensitive(Sensitive::AgentSocket)
        } else {
            Class::Normal
        }
    }

    /// Return true if `path` is a directory of pent or below one.
    pub(super) fn is_pent(&self, path: &Path) -> bool {
        self.pent.iter().any(|dir| path.starts_with(dir))
    }

    /// Return true if `path` is in a directory of an `agent.sock`
    /// ([`AGENT_DIR_PREFIX`]) where `pent run` makes one (SEC-7).
    fn is_agent_socket(&self, path: &Path) -> bool {
        let Some(dir) = path.parent() else {
            return false;
        };
        let named = dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(AGENT_DIR_PREFIX));
        named
            && dir
                .parent()
                .is_some_and(|parent| self.agent_parents.iter().any(|p| p == parent))
    }
}

/// The guard accesses that can make a file access of the kind `kind`
/// sensitive. A list shows the names in a credential directory (the entries
/// of a password store name the sites). A write can create or replace a
/// credential. An exec reads the file.
pub(super) const fn guard_checks(kind: FileKind) -> &'static [GuardAccess] {
    match kind {
        FileKind::List | FileKind::Read => &[GuardAccess::Read],
        FileKind::Write => &[GuardAccess::Read, GuardAccess::Write],
        FileKind::Exec => &[GuardAccess::Read, GuardAccess::ExecName],
    }
}

/// The path of a guard target, or `None` for a target that matches a file
/// name anywhere.
pub(super) fn guard_location(target: &GuardTarget) -> Option<&Path> {
    match target {
        GuardTarget::Exact(p) | GuardTarget::Subtree(p) => Some(p),
        GuardTarget::FilesInDir { dir, .. } => Some(dir),
        GuardTarget::BinaryName(_) => None,
    }
}
