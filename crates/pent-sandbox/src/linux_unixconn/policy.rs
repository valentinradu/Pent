//! The policy of the Unix sockets: the address of a call, the allowlist,
//! and the decision for one address.

use std::path::PathBuf;

/// The address of a `connect(2)` to a Unix socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnixAddr {
    /// A path in the filesystem.
    Path(PathBuf),
    /// An abstract name: the first byte of `sun_path` is zero. The name
    /// belongs to the network namespace of the socket.
    Abstract(String),
}

impl UnixAddr {
    /// The address as the task `tid` names it: a relative path joined to
    /// the working directory of the task (`/proc/<tid>/cwd`), not to the
    /// one of pent. When pent cannot read that directory, the path stays
    /// relative, and [`UnixPolicy`] refuses it.
    pub(crate) fn seen_from(self, tid: u32) -> Self {
        match self {
            Self::Path(path) if path.is_relative() => {
                match crate::linux_procfacts::host_task_cwd(tid) {
                    Some(cwd) if cwd.is_absolute() => Self::Path(cwd.join(path)),
                    _ => Self::Path(path),
                }
            }
            other => other,
        }
    }
}

/// Where the abstract Unix names of the child live.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum AbstractNames {
    /// The child has its own network namespace, so its abstract names are
    /// separate from the names of the host. The policy permits an abstract
    /// address.
    #[default]
    Private,
    /// The child uses the network namespace of the host
    /// (`--network unrestricted`), so an abstract name of a host process is
    /// in reach. The policy refuses an abstract address.
    Shared,
}

/// What the supervisor does with one `AF_UNIX` address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnixDecision {
    /// The supervisor makes the call itself, to this canonical path.
    Perform(PathBuf),
    /// The supervisor makes the call on the socket of the child itself.
    /// Only an abstract address of a child with its own network
    /// namespace gets this answer: the name belongs to the network
    /// namespace of that socket, which a socket of the supervisor does
    /// not reach, and it is out of reach of the host.
    Child,
    /// The child gets `EACCES`.
    Refuse,
}

/// The Unix socket addresses that the child can reach.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnixPolicy {
    /// The canonical form of each path of the allowlist.
    allowed: Vec<PathBuf>,
    /// Where the abstract names of the child live.
    abstract_names: AbstractNames,
    /// The directories that no path may be below (the runtime directory of
    /// pent). A question never asks for a path below them.
    forbidden: Vec<PathBuf>,
    /// The canonical sockets that a question never asks for (the resolver
    /// sockets when the child has its own network namespace).
    never_ask: Vec<PathBuf>,
}

impl UnixPolicy {
    /// Build the policy from the paths of the profile. A path that does not
    /// canonicalize does not enter the list: no path can match it. A path
    /// below one of `forbidden` (the runtime directory of pent, which holds
    /// `pentd.sock`) does not enter the list either, so no profile can give
    /// the program the socket of pentd. `abstract_names` says whether the
    /// child has its own network namespace.
    pub(crate) fn new(
        paths: &[PathBuf],
        abstract_names: AbstractNames,
        forbidden: &[PathBuf],
    ) -> Self {
        // The compares use canonical paths, so the policy keeps each
        // forbidden directory in both forms, one time.
        let mut forbidden: Vec<PathBuf> = forbidden
            .iter()
            .flat_map(|f| pent_rules::PathForms::of(f).into_paths())
            .collect();
        forbidden.sort();
        forbidden.dedup();
        let mut allowed: Vec<PathBuf> = paths
            .iter()
            .filter_map(|p| std::fs::canonicalize(p).ok())
            .filter(|p| {
                let inside = forbidden.iter().any(|f| p.starts_with(f));
                if inside {
                    tracing::warn!(
                        "pent refuses the Unix socket {}: it is a file of pent",
                        p.display()
                    );
                }
                !inside
            })
            .collect();
        allowed.sort();
        allowed.dedup();
        Self {
            allowed,
            abstract_names,
            forbidden,
            never_ask: Vec::new(),
        }
    }

    /// Never ask a question for the sockets `paths`, in their canonical
    /// form: such a connection gets the refusal at once. A path that does
    /// not canonicalize needs no entry, because no question asks for it.
    #[must_use]
    pub(crate) fn with_never_ask(mut self, paths: &[&str]) -> Self {
        self.never_ask = paths
            .iter()
            .filter_map(|p| std::fs::canonicalize(p).ok())
            .collect();
        self
    }

    /// The canonical path that a question may ask about, for an address
    /// that [`UnixPolicy::decide`] refuses: a path that exists and is not
    /// below a forbidden directory. Return `None` for an abstract name and
    /// for every other path: the refusal then stays.
    pub(crate) fn askable(&self, addr: &UnixAddr) -> Option<PathBuf> {
        let UnixAddr::Path(path) = addr else {
            return None;
        };
        // A relative path would resolve against the directory of pent.
        if path.is_relative() {
            return None;
        }
        let real = std::fs::canonicalize(path).ok()?;
        let forbidden = self.forbidden.iter().any(|f| real.starts_with(f));
        (!forbidden && !self.never_ask.contains(&real)).then_some(real)
    }

    /// What the supervisor does with the address `addr`.
    ///
    /// The compare uses the canonical form of both paths, so a symbolic
    /// link to a permitted socket also matches. A path that does not
    /// canonicalize is not on the list. The supervisor uses the canonical
    /// path, so a symbolic link cannot change the target between the
    /// compare and the call.
    pub(crate) fn decide(&self, addr: &UnixAddr) -> UnixDecision {
        let path = match addr {
            UnixAddr::Abstract(_) => {
                return match self.abstract_names {
                    AbstractNames::Private => UnixDecision::Child,
                    AbstractNames::Shared => UnixDecision::Refuse,
                }
            }
            UnixAddr::Path(path) => path,
        };
        // A relative path would resolve against the directory of pent, not
        // of the program ([`UnixAddr::seen_from`] makes it absolute).
        if path.is_relative() {
            return UnixDecision::Refuse;
        }
        let Ok(real) = std::fs::canonicalize(path) else {
            return UnixDecision::Refuse;
        };
        self.allowed
            .iter()
            .find(|a| **a == real)
            .map_or(UnixDecision::Refuse, |a| UnixDecision::Perform(a.clone()))
    }

    /// The decision for an address in a `sendmmsg(2)`.
    ///
    /// One `sendmmsg(2)` carries several messages, and the supervisor does
    /// not perform it (see the module documentation), so a path address is
    /// refused also when the profile names it.
    pub(crate) fn decide_many(&self, addr: &UnixAddr) -> UnixDecision {
        match self.decide(addr) {
            UnixDecision::Child => UnixDecision::Child,
            UnixDecision::Perform(_) | UnixDecision::Refuse => UnixDecision::Refuse,
        }
    }
}

/// What the supervisor does with a `connect(2)` to a Unix socket.
pub(crate) enum UnixControl {
    /// `pent run`: the supervisor makes each permitted connection itself
    /// and refuses every other address.
    Enforce(UnixPolicy),
    /// `--no-sandbox`: the call runs.
    Observe(UnixPolicy),
}

impl UnixControl {
    /// The policy of this control.
    pub(crate) fn policy(&self) -> &UnixPolicy {
        match self {
            Self::Enforce(p) | Self::Observe(p) => p,
        }
    }

    /// True if the supervisor enforces the allowlist.
    pub(crate) fn enforces(&self) -> bool {
        matches!(self, Self::Enforce(_))
    }
}
