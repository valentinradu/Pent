//! The classes of an access and the width menu of a question.
//!
//! Each access has one class (`docs/design/pent.md`, section 5.3):
//!
//! - **Pent:** the files of pent. Nobody answers, and the program gets
//!   `ENOENT`.
//! - **Sensitive:** a credential, a file that runs code later, a socket that
//!   gives a way out, a control port. Only the human answers, and the only
//!   width is the exact target.
//! - **Normal:** everything else.
//!
//! The width menu lists the targets that an answer can name, from the
//! narrowest to the widest. The human or the model picks one by its number,
//! so nobody writes a path or a domain by hand.
//!
//! The sensitive data is here, in one place: the guard list
//! (`guard_rules_with`), [`ESCAPE_SOCKETS`], [`RESOLVER_SOCKETS`],
//! [`HOME_AGENT_SOCKETS`] and [`CONTROL_PORTS`].

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::guard::{classify, guard_rules_with, GuardAccess, GuardRule, GuardTarget};
use crate::localhost::CONTROL_PORTS;
use crate::psl;
use crate::rule::{Access, Depth, DomainName, DomainWidth, FileKind, PathWidth, RulePath, Target};

/// Unix sockets that give a way out of the sandbox: a container engine runs
/// a program on the host, and the system bus reaches `systemd-resolved`,
/// NetworkManager and polkit.
///
/// A fixed list can never be complete: each daemon that keeps a control
/// socket and offers a dial or an exec operation is an escape. The sandbox
/// hides every socket under `/run`, `/tmp` and `/var/tmp`, so this list is a
/// second layer. It is also the list that a user setting can extend later.
pub const ESCAPE_SOCKETS: &[&str] = &[
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
];

/// Unix sockets of host resolvers and of host network agents. A query or a
/// connection through them goes to the network of the host, past the proxy.
pub const RESOLVER_SOCKETS: &[&str] = &[
    "/run/nscd/socket",
    "/var/run/nscd/socket",
    "/run/systemd/resolve/io.systemd.Resolve",
    // The Tailscale daemon. Its LocalAPI has a "ts-dial" upgrade that opens
    // a TCP stream to any host of the tailnet, and through an exit node or a
    // subnet route to the public internet.
    "/run/tailscale/tailscaled.sock",
    "/var/run/tailscale/tailscaled.sock",
];

/// Unix sockets of an agent in the home directory, as a directory and a name
/// prefix. The agent signs a challenge or decrypts a secret for any program
/// that reaches its socket.
///
/// The sockets under `/run/user/<uid>` need no entry here: the sandbox hides
/// all of `/run`.
pub const HOME_AGENT_SOCKETS: &[(&str, &str)] = &[
    (".gnupg", "S.gpg-agent"),
    (".gnupg", "S.dirmngr"),
    (".ssh", "agent."),
];

/// The directories of pent below the home directory. The program never sees
/// them.
pub const PENT_HOME_DIRS: &[&str] = &[".config/pent", ".local/state/pent", ".local/share/pent"];

/// The name prefix of the directory of an `agent.sock`. `pent run` makes
/// `pent-agent-CODE` next to the runtime directory of pentd, or in `/tmp`.
/// A socket in such a directory is in the pent class: no answer opens the
/// `agent.sock` of another run. The socket of the run itself is on the list
/// of the sandbox, which the supervisor checks before the classes.
pub const AGENT_DIR_PREFIX: &str = "pent-agent-";

/// Why an access is sensitive. The text of the warning comes from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitive {
    /// A credential: a key, a token, a password store, a browser profile.
    /// A write is sensitive too: it can create or replace a token.
    Credential,
    /// A file that runs code later: a shell start file, an autostart entry,
    /// a directory of `PATH`.
    Persistence,
    /// A program that gives more privilege (`sudo`, `pkexec`).
    PrivilegeEscalation,
    /// A socket of [`ESCAPE_SOCKETS`].
    EscapeSocket,
    /// A socket of [`RESOLVER_SOCKETS`].
    ResolverSocket,
    /// A socket of [`HOME_AGENT_SOCKETS`].
    AgentSocket,
    /// A port of [`CONTROL_PORTS`].
    ControlPort,
}

impl Sensitive {
    /// The warning of a question, as a short phrase: "a credential file".
    #[must_use]
    pub const fn warning(self) -> &'static str {
        match self {
            Self::Credential => "a credential file",
            Self::Persistence => "a file that runs code later",
            Self::PrivilegeEscalation => "a program that gives more privilege",
            Self::EscapeSocket => "a socket that can run programs outside the sandbox",
            Self::ResolverSocket => "a socket that reaches the network past the proxy",
            Self::AgentSocket => "the socket of a key agent",
            Self::ControlPort => "a control port that can run programs outside the sandbox",
        }
    }
}

/// The class of an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// The model or the human answers, with any width of the menu.
    Normal,
    /// Only the human answers, with the exact target.
    Sensitive(Sensitive),
    /// The files of pent: nobody answers.
    Pent,
}

/// The classes of the accesses of one user.
#[derive(Debug, Clone)]
pub struct Classifier {
    home: PathBuf,
    guard: Vec<GuardRule>,
    pent: Vec<PathBuf>,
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
    fn is_pent(&self, path: &Path) -> bool {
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
    pub fn in_name_area(&self, dir: &Path) -> bool {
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

/// The guard accesses that can make a file access of the kind `kind`
/// sensitive. A list shows the names in a credential directory (the entries
/// of a password store name the sites). A write can create or replace a
/// credential. An exec reads the file.
const fn guard_checks(kind: FileKind) -> &'static [GuardAccess] {
    match kind {
        FileKind::List | FileKind::Read => &[GuardAccess::Read],
        FileKind::Write => &[GuardAccess::Read, GuardAccess::Write],
        FileKind::Exec => &[GuardAccess::Read, GuardAccess::ExecName],
    }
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

/// The path of a guard target, or `None` for a target that matches a file
/// name anywhere.
fn guard_location(target: &GuardTarget) -> Option<&Path> {
    match target {
        GuardTarget::Exact(p) | GuardTarget::Subtree(p) => Some(p),
        GuardTarget::FilesInDir { dir, .. } => Some(dir),
        GuardTarget::BinaryName(_) => None,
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

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests {
    use std::num::NonZeroU16;

    use super::*;

    const HOME: &str = "/home/u";

    fn classifier() -> Classifier {
        Classifier::new(
            Path::new(HOME),
            &[
                PathBuf::from("/xdg/config/pent"),
                PathBuf::from("/run/user/1000/pent"),
            ],
        )
    }

    fn path(p: &str) -> RulePath {
        RulePath::new(p).unwrap_or_else(|e| panic!("{e}"))
    }

    fn file_class(kind: FileKind, p: &str) -> Class {
        classifier().classify(&Access::File {
            kind,
            path: &path(p),
        })
    }

    #[test]
    fn the_guard_spots_below_a_directory_have_their_form_and_class() {
        let c = classifier();
        let spots = c.guard_spots_in(Path::new("/home/u"), FileKind::Read);
        let find = |p: &str| spots.iter().find(|s| s.path == Path::new(p)).copied();
        // `~/.ssh` holds keys: a whole directory of credentials.
        let ssh = find("/home/u/.ssh").unwrap_or_else(|| panic!("{spots:?}"));
        assert!(ssh.subtree);
        assert_eq!(ssh.class, Class::Sensitive(Sensitive::Credential));
        // A spot outside the directory is not in the list.
        assert!(c
            .guard_spots_in(Path::new("/home/u/projects"), FileKind::Read)
            .is_empty());
        // A read does not see a spot where the guard stops only a write:
        // `~/.bashrc` is a write spot of one path.
        assert!(find("/home/u/.bashrc").is_none());
        let writes = c.guard_spots_in(Path::new("/home/u"), FileKind::Write);
        let rc = writes
            .iter()
            .find(|s| s.path == Path::new("/home/u/.bashrc"))
            .unwrap_or_else(|| panic!("{writes:?}"));
        assert!(!rc.subtree);
    }

    fn socket_class(p: &str) -> Class {
        classifier().classify(&Access::UnixSocket(&path(p)))
    }

    fn port(n: u16) -> NonZeroU16 {
        NonZeroU16::new(n).unwrap_or_else(|| panic!("port 0"))
    }

    fn domain(s: &str) -> DomainName {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    /// The menu as text: `read =/a`, `read /a/**`, `*.x.com`.
    fn menu(access: &Access<'_>) -> Vec<String> {
        classifier()
            .widths(access)
            .iter()
            .map(|t| match t {
                Target::File { kind, width } => match width {
                    PathWidth::Exact(p) => format!("{kind:?} ={}", p.as_path().display()),
                    PathWidth::Subtree(p) => format!("{kind:?} {}/**", p.as_path().display()),
                },
                Target::Domain(width) => width.to_string(),
                Target::UnixSocket(p) => format!("unix {}", p.as_path().display()),
                Target::Localhost(port) => format!("localhost:{port}"),
            })
            .collect()
    }

    #[test]
    fn the_files_of_pent_are_in_the_pent_class_for_each_kind() {
        let kinds = [
            FileKind::List,
            FileKind::Read,
            FileKind::Write,
            FileKind::Exec,
        ];
        for p in [
            "/home/u/.config/pent",
            "/home/u/.config/pent/pent.toml",
            "/home/u/.local/state/pent/rules/claude.toml",
            // The profiles and their links (step 8.3).
            "/home/u/.local/state/pent/profiles/rust.toml",
            "/home/u/.local/state/pent/profiles/.uses.toml",
            "/home/u/.local/share/pent/models/m.gguf",
            "/xdg/config/pent/pent.toml",
        ] {
            for kind in kinds {
                assert_eq!(file_class(kind, p), Class::Pent, "{kind:?} {p}");
            }
        }
        assert_eq!(socket_class("/run/user/1000/pent/pentd.sock"), Class::Pent);
        // A sibling with a longer name is not pent.
        assert_eq!(
            file_class(FileKind::Read, "/home/u/.config/pentagon"),
            Class::Normal
        );
        // The parent is not pent: listing it shows only the name.
        assert_eq!(file_class(FileKind::List, "/home/u/.config"), Class::Normal);
    }

    #[test]
    fn a_credential_is_sensitive_to_read_list_write_and_exec() {
        let credential = Class::Sensitive(Sensitive::Credential);
        assert_eq!(
            file_class(FileKind::Read, "/home/u/.ssh/id_ed25519"),
            credential
        );
        assert_eq!(
            file_class(FileKind::Read, "/home/u/.ssh/work.pem"),
            credential
        );
        assert_eq!(
            file_class(FileKind::Exec, "/home/u/.ssh/id_rsa"),
            credential
        );
        // `gh auth login` creates the token: the write is sensitive.
        assert_eq!(
            file_class(FileKind::Write, "/home/u/.config/gh/hosts.yml"),
            credential
        );
        // The names in a password store name the sites.
        assert_eq!(
            file_class(FileKind::List, "/home/u/.password-store"),
            credential
        );
        assert_eq!(
            file_class(FileKind::Read, "/home/u/.ssh/id_ed25519.pub"),
            Class::Normal
        );
        assert_eq!(
            file_class(FileKind::Read, "/home/u/.ssh/known_hosts"),
            Class::Normal
        );
        assert_eq!(file_class(FileKind::List, "/home/u/.ssh"), Class::Normal);
    }

    #[test]
    fn a_start_file_is_sensitive_to_write_only() {
        let persistence = Class::Sensitive(Sensitive::Persistence);
        assert_eq!(file_class(FileKind::Write, "/home/u/.bashrc"), persistence);
        assert_eq!(
            file_class(FileKind::Write, "/home/u/.local/bin/git"),
            persistence
        );
        assert_eq!(file_class(FileKind::Read, "/home/u/.bashrc"), Class::Normal);
        assert_eq!(
            file_class(FileKind::Exec, "/home/u/.local/bin/git"),
            Class::Normal
        );
        assert_eq!(
            file_class(FileKind::Exec, "/usr/bin/sudo"),
            Class::Sensitive(Sensitive::PrivilegeEscalation)
        );
        assert_eq!(
            file_class(FileKind::Write, "/home/u/.cargo/registry/x"),
            Class::Normal
        );
    }

    #[test]
    fn the_sockets_of_the_lists_are_sensitive() {
        for s in ESCAPE_SOCKETS {
            assert_eq!(
                socket_class(s),
                Class::Sensitive(Sensitive::EscapeSocket),
                "{s}"
            );
        }
        for s in RESOLVER_SOCKETS {
            assert_eq!(
                socket_class(s),
                Class::Sensitive(Sensitive::ResolverSocket),
                "{s}"
            );
        }
        let agent = Class::Sensitive(Sensitive::AgentSocket);
        assert_eq!(socket_class("/home/u/.gnupg/S.gpg-agent"), agent);
        assert_eq!(socket_class("/home/u/.gnupg/S.gpg-agent.ssh"), agent);
        assert_eq!(socket_class("/home/u/.ssh/agent.1234"), agent);
        // The prefix must be in the named directory itself.
        assert_eq!(socket_class("/home/u/.ssh/x/agent.1234"), Class::Normal);
        assert_eq!(socket_class("/run/user/1000/wayland-0"), Class::Normal);
    }

    #[test]
    fn a_control_port_is_sensitive_and_a_domain_is_normal() {
        let c = classifier();
        for (p, _) in CONTROL_PORTS {
            assert_eq!(
                c.classify(&Access::Localhost(port(*p))),
                Class::Sensitive(Sensitive::ControlPort)
            );
        }
        assert_eq!(c.classify(&Access::Localhost(port(5432))), Class::Normal);
        assert_eq!(
            c.classify(&Access::Domain(&domain("api.example.com"))),
            Class::Normal
        );
    }

    #[test]
    fn each_sensitive_reason_has_a_warning() {
        for reason in [
            Sensitive::Credential,
            Sensitive::Persistence,
            Sensitive::PrivilegeEscalation,
            Sensitive::EscapeSocket,
            Sensitive::ResolverSocket,
            Sensitive::AgentSocket,
            Sensitive::ControlPort,
        ] {
            assert!(reason.warning().starts_with("a ") || reason.warning().starts_with("the "));
        }
    }

    #[test]
    fn a_file_menu_goes_up_to_the_home_directory() {
        let p = path("/home/u/.cargo/registry/src/x.rs");
        let read = Access::File {
            kind: FileKind::Read,
            path: &p,
        };
        assert_eq!(
            menu(&read),
            [
                "Read =/home/u/.cargo/registry/src/x.rs",
                "Read /home/u/.cargo/registry/src/**",
                "Read /home/u/.cargo/registry/**",
            ]
        );
        // No `~/.cargo/**`: it holds the credentials of cargo, which the
        // guard list names.
        // A file in the home root gets only the exact path.
        let p = path("/home/u/.claude.json");
        let write = Access::File {
            kind: FileKind::Write,
            path: &p,
        };
        assert_eq!(menu(&write), ["Write =/home/u/.claude.json"]);
    }

    #[test]
    fn a_file_menu_offers_no_subtree_that_holds_pent_or_a_credential() {
        let read = |p: &str| {
            let p = path(p);
            menu(&Access::File {
                kind: FileKind::Read,
                path: &p,
            })
        };
        // `~/.config` holds `~/.config/pent` and the guard list; the menu
        // stops below it.
        assert_eq!(
            read("/home/u/.config/foo/x"),
            ["Read =/home/u/.config/foo/x", "Read /home/u/.config/foo/**"]
        );
        // `~/.local/share` holds `~/.local/share/pent`.
        let local = read("/home/u/.local/share/app/x");
        assert!(
            local.contains(&"Read /home/u/.local/share/app/**".to_string()),
            "{local:?}"
        );
        assert!(
            !local.iter().any(|m| m == "Read /home/u/.local/share/**"),
            "{local:?}"
        );
        assert!(
            !local.iter().any(|m| m == "Read /home/u/.local/**"),
            "{local:?}"
        );
        // Only a location of the guard list: `~/.cargo` holds the
        // credentials of cargo.
        let cargo = read("/home/u/.cargo/registry/x");
        assert!(
            cargo.contains(&"Read /home/u/.cargo/registry/**".to_string()),
            "{cargo:?}"
        );
        assert!(
            !cargo.iter().any(|m| m == "Read /home/u/.cargo/**"),
            "{cargo:?}"
        );
        // Only a directory of pent: `~/.local/state` holds
        // `~/.local/state/pent`.
        let state = read("/home/u/.local/state/app/x");
        assert!(
            state.contains(&"Read /home/u/.local/state/app/**".to_string()),
            "{state:?}"
        );
        assert!(
            !state.iter().any(|m| m == "Read /home/u/.local/state/**"),
            "{state:?}"
        );
    }

    #[test]
    fn a_file_menu_outside_home_stops_below_the_root() {
        let p = path("/opt/tool/bin/run");
        let exec = Access::File {
            kind: FileKind::Exec,
            path: &p,
        };
        assert_eq!(
            menu(&exec),
            [
                "Exec =/opt/tool/bin/run",
                "Exec /opt/tool/bin/**",
                "Exec /opt/tool/**",
            ]
        );
    }

    #[test]
    fn a_list_menu_starts_with_the_directory_itself() {
        let p = path("/home/u/notes/2026");
        let list = Access::File {
            kind: FileKind::List,
            path: &p,
        };
        assert_eq!(
            menu(&list),
            [
                "List =/home/u/notes/2026",
                "List /home/u/notes/2026/**",
                "List /home/u/notes/**",
            ]
        );
        let home = path("/home/u");
        let list_home = Access::File {
            kind: FileKind::List,
            path: &home,
        };
        assert_eq!(menu(&list_home), ["List =/home/u"]);
    }

    #[test]
    fn a_sensitive_access_gets_only_the_exact_target_and_pent_gets_none() {
        let key = path("/home/u/.ssh/id_ed25519");
        assert_eq!(
            menu(&Access::File {
                kind: FileKind::Read,
                path: &key
            }),
            ["Read =/home/u/.ssh/id_ed25519"]
        );
        let docker = path("/run/docker.sock");
        assert_eq!(
            menu(&Access::UnixSocket(&docker)),
            ["unix /run/docker.sock"]
        );
        assert_eq!(menu(&Access::Localhost(port(9222))), ["localhost:9222"]);
        let rules = path("/home/u/.local/state/pent/rules/claude.toml");
        assert!(menu(&Access::File {
            kind: FileKind::Write,
            path: &rules
        })
        .is_empty());
    }

    #[test]
    fn the_port_of_the_advisor_is_in_the_pent_class_and_gets_no_menu() {
        let advisor = port(8012);
        let c = Classifier::new(Path::new("/home/u"), &[]);
        assert_eq!(c.classify(&Access::Localhost(advisor)), Class::Normal);
        let c = c.with_pent_ports(&[advisor]);
        assert_eq!(c.classify(&Access::Localhost(advisor)), Class::Pent);
        assert!(c.widths(&Access::Localhost(advisor)).is_empty());
        assert_eq!(c.classify(&Access::Localhost(port(8013))), Class::Normal);
    }

    #[test]
    fn a_domain_menu_stops_at_the_registrable_domain() {
        let name = domain("a.b.example.com");
        assert_eq!(
            menu(&Access::Domain(&name)),
            [
                "a.b.example.com",
                "*.b.example.com",
                "**.b.example.com",
                "**.example.com",
            ]
        );
        let name = domain("registry.npmjs.org");
        assert_eq!(
            menu(&Access::Domain(&name)),
            ["registry.npmjs.org", "*.npmjs.org", "**.npmjs.org"]
        );
        // The registrable domain itself has no wildcard below a suffix.
        let name = domain("example.co.uk");
        assert_eq!(menu(&Access::Domain(&name)), ["example.co.uk"]);
        // A site on a shared host gets no wildcard over the other sites.
        let name = domain("user.github.io");
        assert_eq!(menu(&Access::Domain(&name)), ["user.github.io"]);
        let name = domain("com");
        assert_eq!(menu(&Access::Domain(&name)), ["com"]);
    }

    #[test]
    fn each_menu_entry_covers_the_access() {
        use crate::rule::{Decision, Rule, RuleKey, RuleSet, Source};
        let p = path("/home/u/.cargo/registry/src/x.rs");
        let name = domain("a.b.example.com");
        let accesses = [
            Access::File {
                kind: FileKind::Read,
                path: &p,
            },
            Access::File {
                kind: FileKind::List,
                path: &p,
            },
            Access::Domain(&name),
            Access::Localhost(port(5432)),
        ];
        let key: RuleKey = "k".parse().unwrap_or_else(|e| panic!("{e}"));
        for access in accesses {
            for target in classifier().widths(&access) {
                let set = RuleSet {
                    key: key.clone(),
                    rules: vec![Rule {
                        target: target.clone(),
                        decision: Decision::Allow,
                        source: Source::Human,
                        created: std::time::SystemTime::UNIX_EPOCH,
                        workspace: None,
                    }],
                };
                assert_eq!(
                    set.decide(&access),
                    Some(Decision::Allow),
                    "{target:?} must cover {access:?}"
                );
            }
        }
    }

    /// SEC-4 (`docs/audit/security-10.1.md`): a write of a directory entry
    /// is also its rename, and the FUSE server renames a whole tree with
    /// one `renameat2(2)`. A guard location below the entry moves with it:
    /// `~/.ssh` out to a normal path (its keys are then normal files), or a
    /// tree that the program made into `~/.ssh` or `~/.config/git` (a new
    /// `authorized_keys`, a new git `config`). The class of the entry
    /// itself is normal, so the human sees no warning.
    #[test]
    fn a_write_of_a_directory_that_holds_a_guard_location_is_sensitive() {
        for dir in ["/home/u/.ssh", "/home/u/.config/git", "/home/u/.cargo"] {
            assert!(
                matches!(file_class(FileKind::Write, dir), Class::Sensitive(_)),
                "write {dir}: {:?}",
                file_class(FileKind::Write, dir)
            );
            // The menu of such a write has only the exact target.
            let p = path(dir);
            let write = Access::File {
                kind: FileKind::Write,
                path: &p,
            };
            assert_eq!(menu(&write).len(), 1, "{dir}");
            // The path alone stays normal, and a read or a list of it too.
            assert_eq!(classifier().classify_alone(&write), Class::Normal, "{dir}");
            assert_eq!(file_class(FileKind::List, dir), Class::Normal, "{dir}");
        }
        // A directory that holds a directory of pent is not in the pent
        // class, so a program may make a missing one, after a question
        // (`~/.config` also holds `~/.config/git`, so its question is
        // sensitive); the FUSE server moves no such directory with one
        // rename (`holds_pent_dir`).
        for dir in [
            "/home/u/.config",
            "/home/u/.local/share",
            "/home/u/.local/state",
        ] {
            assert_ne!(file_class(FileKind::Write, dir), Class::Pent, "{dir}");
        }
        assert_eq!(
            file_class(FileKind::Write, "/home/u/.local/state"),
            Class::Normal
        );
        assert!(classifier().holds_pent_dir(Path::new("/home/u/.config")));
        assert_eq!(
            file_class(FileKind::Write, "/home/u/.config/pent/rules"),
            Class::Pent
        );
        // A directory with no location below it stays normal.
        assert_eq!(
            file_class(FileKind::Write, "/home/u/projects/app"),
            Class::Normal
        );
        assert_eq!(
            file_class(FileKind::Write, "/home/u/.cargo/registry"),
            Class::Normal
        );
    }

    /// A rule of file names matches at any depth of its directory, so a
    /// subtree inside that directory holds the location for a static grant
    /// and for a graft, and a directory there moves no matched name.
    #[test]
    fn a_subtree_inside_a_directory_of_file_names_holds_its_location() {
        let c = classifier();
        let site = Path::new("/home/u/.local/lib/python3.13/site-packages");
        assert!(c.subtree_holds_guard_for(site, FileKind::Write));
        assert!(!c.subtree_holds_guard_for(site, FileKind::Read));
        let spots = c.guard_spots_in(site, FileKind::Write);
        assert!(
            spots.iter().any(|s| s.path == site && s.subtree),
            "{spots:?}"
        );
        assert!(c.in_name_area(site));
        assert!(c.in_name_area(Path::new("/home/u/.ssh/old")));
        // The directory of the rule itself is not inside it: the class of
        // its write holds the location.
        assert!(!c.in_name_area(Path::new("/home/u/.local/lib")));
        assert!(!c.in_name_area(Path::new("/home/u/projects/app")));
        // Two places in the same directory of file names have the same
        // name areas; a place outside it has other ones.
        let pkg = site.join("pkg");
        assert_eq!(c.name_areas(&pkg), c.name_areas(&site.join("pkg-tmp")));
        assert_ne!(
            c.name_areas(&pkg),
            c.name_areas(Path::new("/home/u/.ssh/old"))
        );
        // The menu still offers the subtree: the chain checks each file of
        // it, and `evil.pth` gets its own sensitive class.
        let p = path("/home/u/.local/lib/python3.13/site-packages/pkg/mod.py");
        let write = Access::File {
            kind: FileKind::Write,
            path: &p,
        };
        assert!(
            menu(&write)
                .contains(&"Write /home/u/.local/lib/python3.13/site-packages/**".to_string()),
            "{:?}",
            menu(&write)
        );
        assert_eq!(
            file_class(
                FileKind::Write,
                "/home/u/.local/lib/python3.13/site-packages/evil.pth"
            ),
            Class::Sensitive(Sensitive::Persistence)
        );
    }

    /// SEC-7: the `agent.sock` of another run is in the pent class. Only a
    /// directory with the prefix next to a directory of pent or in `/tmp`
    /// counts.
    #[test]
    fn the_agent_socket_of_another_run_is_in_the_pent_class() {
        for s in [
            "/run/user/1000/pent-agent-123456/agent.sock",
            "/tmp/pent-agent-777777/agent.sock",
        ] {
            assert_eq!(socket_class(s), Class::Pent, "{s}");
            let p = path(s);
            assert!(classifier().widths(&Access::UnixSocket(&p)).is_empty());
        }
        for s in [
            "/home/u/src/pent-agent-1/agent.sock",
            "/run/user/1000/pent-agents/agent.sock",
            "/run/user/1000/pent-agent-1/sub/agent.sock",
        ] {
            assert_eq!(socket_class(s), Class::Normal, "{s}");
        }
    }
}
