//! The text of the agent and of the advisor about a question: the reason of
//! a skip and the note of the advisor. Each text is untrusted.

use serde::{Deserialize, Serialize};

use super::QuestionId;

/// The most bytes of the reason of a [`Skip`].
pub const MAX_REASON_LEN: usize = 512;

/// The reason of the agent for a [`Skip`]: text of 1 to [`MAX_REASON_LEN`]
/// bytes. The agent chose it, so it is untrusted: a screen shows it through
/// [`safe`](crate::text::safe), and the advisor gets it as data.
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
pub struct Skip {
    /// The question.
    pub id: QuestionId,
    /// Why the human must answer it.
    pub reason: AgentReason,
}

/// The most bytes of the note of the advisor. The grammar of the advisor
/// gives at most this many bytes.
pub const MAX_NOTE_LEN: usize = 240;

/// The note of the advisor in an [`Advice`]: text of 1 to [`MAX_NOTE_LEN`]
/// bytes. The model read text that the program chose, so the note is
/// untrusted: a screen shows it through [`safe`](crate::text::safe), marked as the text of a
/// model. It is not an [`AgentReason`]: another author, another meaning and
/// another limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AdvisorNote(String);

/// The text of a note of the advisor is empty or longer than
/// [`MAX_NOTE_LEN`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a note of the advisor has 1 to {MAX_NOTE_LEN} bytes; this one has {0}")]
pub struct BadNote(pub(super) usize);

impl TryFrom<String> for AdvisorNote {
    type Error = BadNote;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text.is_empty() || text.len() > MAX_NOTE_LEN {
            return Err(BadNote(text.len()));
        }
        Ok(Self(text))
    }
}

impl From<AdvisorNote> for String {
    fn from(note: AdvisorNote) -> Self {
        note.0
    }
}

impl AdvisorNote {
    /// The text, as the model wrote it. Show it only through [`safe`](crate::text::safe).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The advice of the advisor for an open question, from pentd to each
/// watcher: what the access is, what the file holds, why the program can
/// need it, and the opinion of the model. It decides nothing: only a key of
/// the human accepts the recommendation. The model reads text that the
/// program controls, so the recommendation can be the work of an attacker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advice {
    /// The question.
    pub id: QuestionId,
    /// The annotation, in one line. A screen shows it through [`safe`](crate::text::safe),
    /// marked as the text of a model.
    pub note: AdvisorNote,
    /// The opinion of the model: allow or deny. Untrusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<crate::Decision>,
}
