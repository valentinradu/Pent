//! The text of the agent about a question: the reason of a justification. The text is
//! untrusted.

use serde::{Deserialize, Serialize};

use super::QuestionId;

/// The most bytes of the reason of a [`Justify`].
pub const MAX_REASON_LEN: usize = 512;

/// The reason of the agent for a [`Justify`]: text of 1 to [`MAX_REASON_LEN`]
/// bytes. The agent chose it, so it is untrusted: a screen shows it through
/// [`safe`](crate::text::safe).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AgentReason(String);

/// The text of a reason is empty or longer than [`MAX_REASON_LEN`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a reason has 1 to {MAX_REASON_LEN} bytes; this one has {0}")]
pub struct BadReason(usize);

impl TryFrom<String> for AgentReason {
    type Error = BadReason;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text.is_empty() || text.len() > MAX_REASON_LEN {
            return Err(BadReason(text.len()));
        }
        Ok(Self(text))
    }
}

impl From<AgentReason> for String {
    fn from(reason: AgentReason) -> Self {
        reason.0
    }
}

impl AgentReason {
    /// The text, as the agent wrote it. Show it only through [`safe`](crate::text::safe).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The agent sends a question up to the human, with a reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Justify {
    /// The question.
    pub id: QuestionId,
    /// Why the human must answer it.
    pub reason: AgentReason,
}
