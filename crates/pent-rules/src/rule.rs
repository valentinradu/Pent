//! The rules: the answers that pent keeps for the next run.
//!
//! A rule is one answer of the human: a target (a file width,
//! a domain width, a Unix socket or a port on localhost) and a decision. The
//! rules of one root program form a [`RuleSet`], and [`RuleSet::decide`] tells
//! whether a rule answers one access.
//!
//! When more than one rule matches, a deny always wins. A set also has a
//! default and an `only` list for each area ([`RuleSet::verdict`]); the
//! layers of a run are in [`crate::policy`].
//!
//! See `docs/design/pent.md`, sections 5 to 7 and 12.

use std::fmt;
use std::num::NonZeroU16;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

mod access;
mod domain;
mod key;
mod path;
mod set;
mod verdict;

pub use access::{Access, FileKind, Sensitivity};
pub use domain::{Depth, DomainName, DomainNameError, DomainWidth};
pub use key::RuleKey;
pub use path::{PathWidth, RulePath};
pub use set::{is_exact, RuleSet};
pub use set::{Found, Why};
pub use verdict::{Area, Defaults, OnlyLists, PolicyVerdict};

/// An invalid rule key, path or domain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// The key is empty.
    #[error("the key is empty")]
    EmptyKey,
    /// The key is too long.
    #[error("the key {0:?} has more than 64 characters")]
    KeyTooLong(String),
    /// The key has a character that is not permitted.
    #[error("the key {0:?} can contain only letters, digits and '.', '_', '-', '+', '@', '~', and it cannot start with '.'")]
    InvalidKey(String),
    /// The command has no file name, so pent cannot make a key.
    #[error("cannot make a key from the command {0:?}; use --key")]
    NoBasename(String),
    /// The path is not absolute.
    #[error("the path {0:?} is not absolute")]
    RelativePath(PathBuf),
    /// The path has a `.` or `..` component.
    #[error("the path {0:?} has a '.' or '..' component")]
    PathNotNormal(PathBuf),
    /// The path has a NUL byte, so no system call can take it.
    #[error("the path {0:?} has a NUL byte")]
    PathHasNul(PathBuf),
    /// The domain name or the domain width is not valid.
    #[error(transparent)]
    InvalidDomain(#[from] DomainNameError),
}

/// What a rule covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// File accesses of one kind within a width.
    File {
        /// The kind that the rule permits or refuses.
        kind: FileKind,
        /// The paths.
        width: PathWidth,
    },
    /// Connections to domains.
    Domain(DomainWidth),
    /// Connections to one Unix socket. A socket rule is always exact.
    UnixSocket(RulePath),
    /// Connections to one port on the loopback of the host.
    Localhost(NonZeroU16),
}

impl Target {
    /// The area of the target.
    #[must_use]
    pub const fn area(&self) -> Area {
        match self {
            Self::File { .. } => Area::Files,
            Self::Domain(_) => Area::Network,
            Self::UnixSocket(_) => Area::Sockets,
            Self::Localhost(_) => Area::Localhost,
        }
    }
}

/// The text of a target, as `read /home/u/.cargo/**`: a subtree ends with
/// `/**`. The text holds the path or the name as it is, so a caller that
/// prints it escapes it.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { kind, width } => match width {
                PathWidth::Exact(p) => write!(f, "{} {}", kind.name(), p.as_path().display()),
                PathWidth::Subtree(base) => {
                    let base = base.as_path().display().to_string();
                    let sep = if base.ends_with('/') { "" } else { "/" };
                    write!(f, "{} {base}{sep}**", kind.name())
                }
            },
            Self::Domain(width) => write!(f, "domain {width}"),
            Self::UnixSocket(p) => write!(f, "unix-socket {}", p.as_path().display()),
            Self::Localhost(port) => write!(f, "localhost {port}"),
        }
    }
}

/// The decision of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Permit the access.
    Allow,
    /// Refuse the access.
    Deny,
}

impl Decision {
    /// The name of the decision, as the rule file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Who made an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The human, in `pent monitor` or with `pent allow`.
    Human,
    /// The agent in the sandbox, through `run.sock`. It can only deny,
    /// for one run, so pentd never writes a rule for its answer.
    Agent,
}

/// One answer that pent keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What the rule covers.
    pub target: Target,
    /// Allow or deny.
    pub decision: Decision,
    /// The workspace where the rule holds (`docs/design/pent.md`, section
    /// 12), or `None` for each workspace.
    pub workspace: Option<RulePath>,
}

impl Rule {
    /// Return true if the rule holds for a run in the workspace
    /// `workspace`: a rule with no workspace holds for each run, and a rule
    /// with a workspace only for a run in the same one. A run with no
    /// workspace gets only the rules with none.
    #[must_use]
    pub fn holds_in(&self, workspace: Option<&RulePath>) -> bool {
        match &self.workspace {
            None => true,
            Some(own) => workspace == Some(own),
        }
    }
}

#[cfg(test)]
mod tests;
