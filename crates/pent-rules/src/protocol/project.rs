//! The question about a project policy: `pent run` found a `.pent.toml`
//! with no valid signature, and it waits at its start for the human
//! (`docs/design/pent.md`, section 12.1).

use serde::{Deserialize, Serialize};

use super::{QuestionId, SessionId};
use crate::rule::{RuleKey, RulePath};

/// A project policy with no valid signature, from `pent run` to pentd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAsk {
    /// The folder of the file.
    pub folder: RulePath,
    /// The text of `.pent.toml`, as `pent run` read it. A program can
    /// write the file, so the text is untrusted. A signature covers this
    /// exact text.
    pub text: String,
    /// The text of the last signed copy, when pent has one. The monitor
    /// shows the changes from this text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<String>,
    /// Why the file has no valid signature.
    pub problem: String,
}

/// A [`PolicyAsk`] with the number that pentd gave it, from pentd to the
/// session and to each watcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyQuestion {
    /// The number of the question.
    pub id: QuestionId,
    /// The session that waits.
    pub session: SessionId,
    /// The key of the session.
    pub key: RuleKey,
    /// The policy.
    pub ask: PolicyAsk,
}

/// The choice of the human for a project policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyChoice {
    /// The human signed the text of the question. `pent run` checks the
    /// signature again before it uses the policy.
    Signed,
    /// The run uses the last signed copy, or no project policy when pent
    /// has no copy.
    Verified,
}

/// The answer to a [`PolicyQuestion`], from `pent monitor` to pentd, and
/// from pentd to the session and to each watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAnswer {
    /// The question.
    pub id: QuestionId,
    /// The choice.
    pub choice: PolicyChoice,
}
