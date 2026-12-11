//! A question and its answer: the access that waits, the menu of the
//! targets, the answer and its verdict.

use std::fmt;
use std::num::NonZeroU16;

use serde::{Deserialize, Serialize};

use super::{Deadline, QuestionId, SessionId, Timestamp};
use crate::class::Class;
use crate::context::Context;
use crate::rule::{Access, Decision, DomainName, FileKind, RuleKey, RulePath, Source, Target};

/// The place of a target in the width menu of a question, from 0 (the
/// narrowest). pentd checks it against the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MenuIndex(pub u16);

/// An access that `pent run` must decide: the owned form of [`Access`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// A file access.
    File {
        /// The kind of the access.
        kind: FileKind,
        /// The path.
        path: RulePath,
    },
    /// A connection to a domain.
    Domain(DomainName),
    /// A connection to a Unix socket with a path.
    UnixSocket(RulePath),
    /// A TCP connection to a port on the loopback of the host.
    Localhost(NonZeroU16),
}

impl Request {
    /// The access, to decide it with a rule set or to classify it.
    #[must_use]
    pub fn as_access(&self) -> Access<'_> {
        match self {
            Self::File { kind, path } => Access::File { kind: *kind, path },
            Self::Domain(name) => Access::Domain(name),
            Self::UnixSocket(path) => Access::UnixSocket(path),
            Self::Localhost(port) => Access::Localhost(*port),
        }
    }
}

/// The text of a request, as `read /home/u/.cargo`. The text holds the
/// path or the name as it is, so a caller that prints it escapes it.
impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { kind, path } => write!(f, "{} {}", kind.name(), path.as_path().display()),
            Self::Domain(name) => write!(f, "domain {name}"),
            Self::UnixSocket(path) => write!(f, "unix-socket {}", path.as_path().display()),
            Self::Localhost(port) => write!(f, "localhost {port}"),
        }
    }
}

/// The two mappings between [`Access`] and [`Request`] are exhaustive, so a
/// new kind of access does not compile until the protocol can carry it.
impl From<Access<'_>> for Request {
    fn from(access: Access<'_>) -> Self {
        match access {
            Access::File { kind, path } => Self::File {
                kind,
                path: path.clone(),
            },
            Access::Domain(name) => Self::Domain(name.clone()),
            Access::UnixSocket(path) => Self::UnixSocket(path.clone()),
            Access::Localhost(port) => Self::Localhost(port),
        }
    }
}

/// An access that no rule answers, as `pent run` sends it. It has no
/// number: pentd gives the number in a [`Question`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// The session of the access.
    pub session: SessionId,
    /// The key of the session.
    pub key: RuleKey,
    /// The program that makes the access, as text. It is untrusted.
    pub program: String,
    /// The facts that tell why the program wants the access. Each one is
    /// untrusted.
    #[serde(default, skip_serializing_if = "Context::is_empty")]
    pub context: Context,
    /// The access.
    pub request: Request,
    /// The class of the access.
    pub class: Class,
    /// The targets that an answer can name, from the narrowest to the
    /// widest.
    pub menu: Vec<Target>,
    /// When `pent run` asked.
    pub asked: Timestamp,
    /// How long the access waits for an answer, or `None` when it waits
    /// until the answer or until its caller stops to wait.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<Deadline>,
}

/// An [`Ask`] with the number that pentd gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// The number of the question.
    pub id: QuestionId,
    /// The access that waits.
    pub ask: Ask,
}

/// How long an answer lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Only this run.
    Run,
    /// This run and each later run: pentd writes a rule.
    Remember,
    /// This run and each later run in the same workspace: pentd writes a
    /// rule with the workspace of the run (`docs/design/pent.md`, section
    /// 12).
    RememberHere,
}

impl Scope {
    /// Return true if the scope keeps a rule for later runs.
    #[must_use]
    pub const fn keeps_rule(self) -> bool {
        matches!(self, Self::Remember | Self::RememberHere)
    }
}

/// The answer to a question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// The question.
    pub id: QuestionId,
    /// Allow or deny.
    pub decision: Decision,
    /// The target of the answer, as a place in the menu of the question.
    pub width: MenuIndex,
    /// How long the answer lasts.
    pub scope: Scope,
    /// Who answered.
    pub source: Source,
}

/// The result of an answer for one question: the target that the answer
/// names, so the session can apply it also to a question with another
/// menu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    /// The question that the answer resolves.
    pub id: QuestionId,
    /// Allow or deny.
    pub decision: Decision,
    /// The target of the answer.
    pub target: Target,
    /// How long the answer lasts.
    pub scope: Scope,
    /// Who answered.
    pub source: Source,
}
