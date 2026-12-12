//! The decision of an access: what decided it, the event of `pent run`, and
//! the refusals that pentd keeps.

use serde::{Deserialize, Serialize};

use super::{QuestionId, Request, SessionId, Timestamp};
use crate::rule::{Area, Decision, RuleKey, RulePath, Target};

/// What decided an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DecidedBy {
    /// A flag of `pent run` (an answer in advance).
    Flag(Decision),
    /// A rule of the key.
    Rule(Decision),
    /// An answer to a question.
    Answer {
        /// The question.
        question: QuestionId,
        /// The decision of the answer.
        decision: Decision,
    },
    /// The deadline of a question: the access got the error of a refusal,
    /// and the question stays open.
    Deadline {
        /// The question.
        question: QuestionId,
    },
    /// The access was in the pent class: the program got `ENOENT`.
    Hidden,
    /// The fixed rules decided with no question: the base, the guard, or
    /// the refusal of a destination that is not public. A refusal of an
    /// access that no question covers yet is here too. This is layer 1 of
    /// the chain of deciders.
    Base(Decision),
}

impl DecidedBy {
    /// Return true if the access got the error of a refusal.
    #[must_use]
    pub const fn is_refusal(self) -> bool {
        match self {
            Self::Flag(decision)
            | Self::Rule(decision)
            | Self::Base(decision)
            | Self::Answer { decision, .. } => matches!(decision, Decision::Deny),
            Self::Deadline { .. } | Self::Hidden => true,
        }
    }

    /// The decision that the access got: a refusal of each kind (also a
    /// deadline) is a deny.
    #[must_use]
    pub const fn decision(self) -> Decision {
        if self.is_refusal() {
            Decision::Deny
        } else {
            Decision::Allow
        }
    }
}

/// A decision of `pent run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// The session.
    pub session: SessionId,
    /// When `pent run` decided.
    pub time: Timestamp,
    /// The program that made the access, as text. It is untrusted.
    pub program: String,
    /// The access.
    pub request: Request,
    /// What decided it.
    pub decided_by: DecidedBy,
    /// The layer and the line of a policy that refused the access, for a
    /// refusal of [`DecidedBy::Rule`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<PolicyCause>,
}

/// A layer of the policy of a run, other than the flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LayerName {
    /// The global layer: the remembered answers, the profiles and
    /// `~/.config/pent/policy.toml`.
    Global,
    /// The project policy of this folder.
    Project(RulePath),
}

/// What in a layer decided an access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CauseLine {
    /// A deny rule with this target.
    Rule(Target),
    /// The access is outside the `only` list of this area.
    Only(Area),
    /// The default of this area.
    Default(Area),
}

/// The layer and the line of a policy that decided an access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCause {
    /// The layer.
    pub layer: LayerName,
    /// The line.
    pub line: CauseLine,
}

/// A refusal of a session, as pentd keeps it for `pent denials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Denial {
    /// The key of the session.
    pub key: RuleKey,
    /// The event of the refusal.
    pub event: Event,
}

/// pentd dropped events for a watcher that fell behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsDropped {
    /// How many events the watcher did not get.
    pub count: u64,
}
