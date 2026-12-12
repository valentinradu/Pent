//! One access of the program that pent must decide, and the kinds of a file
//! access.

use std::num::NonZeroU16;

use serde::{Deserialize, Serialize};

use super::{DomainName, RulePath};

/// The kind of a file access. "See" (`stat`, an existence check) is free and
/// never needs a rule, so it is not in this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    /// Learn the names in a directory (`readdir`).
    List,
    /// Read the content.
    Read,
    /// Create, write, make a directory, rename or delete.
    Write,
    /// Run a program.
    Exec,
}

/// The kind of a rule that an operation of the sandbox needs: a create and
/// a delete are writes.
impl From<crate::FsOp> for FileKind {
    fn from(op: crate::FsOp) -> Self {
        match op {
            crate::FsOp::List => Self::List,
            crate::FsOp::Read => Self::Read,
            crate::FsOp::Write | crate::FsOp::Create | crate::FsOp::Delete => Self::Write,
            crate::FsOp::Exec => Self::Exec,
        }
    }
}

impl FileKind {
    /// The name of the kind, as the rule file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Read => "read",
            Self::Write => "write",
            Self::Exec => "exec",
        }
    }

    /// Return true if a rule of this kind also permits an access of the kind
    /// `access`. A read, write or exec rule includes the listings inside its
    /// width, and a write or exec rule includes reads. This is the rule of an
    /// allow; a deny of a kind refuses the kinds that cover it (see
    /// `Rule::matches`).
    #[must_use]
    pub const fn covers(self, access: Self) -> bool {
        matches!(
            (self, access),
            (Self::List, Self::List)
                | (Self::Read, Self::List | Self::Read)
                | (Self::Write, Self::List | Self::Read | Self::Write)
                | (Self::Exec, Self::List | Self::Read | Self::Exec)
        )
    }
}

/// The class of an access for the allow rules: only an exact allow rule
/// allows a sensitive access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sensitivity {
    /// Each allow rule that covers the access allows it.
    Normal,
    /// Only an exact allow rule allows the access.
    Sensitive,
}

impl Sensitivity {
    /// Return true for a sensitive access.
    #[must_use]
    pub const fn is_sensitive(self) -> bool {
        matches!(self, Self::Sensitive)
    }
}

/// One access of the program that pent must decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access<'a> {
    /// A file access on an absolute, normal path.
    File {
        /// The kind of the access.
        kind: FileKind,
        /// The path.
        path: &'a RulePath,
    },
    /// A connection to a domain (a DNS query or a proxy request).
    Domain(&'a DomainName),
    /// A connection to a Unix socket with a path.
    UnixSocket(&'a RulePath),
    /// A TCP connection to a port on the loopback of the host.
    Localhost(NonZeroU16),
}

impl Access<'_> {
    /// The area of the access.
    #[must_use]
    pub const fn area(&self) -> super::Area {
        match self {
            Self::File { .. } => super::Area::Files,
            Self::Domain(_) => super::Area::Network,
            Self::UnixSocket(_) => super::Area::Sockets,
            Self::Localhost(_) => super::Area::Localhost,
        }
    }
}
