//! The refusal of a message: pentd tells the client why.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::QuestionId;

/// Why pentd refused a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// No open question has this number.
    UnknownQuestion,
    /// The `MenuIndex` is not in the menu of the question.
    BadWidth,
    /// Only the human answers on the socket: the advisor runs in pentd.
    NotHuman,
    /// This connection may not send this message: a session cannot answer
    /// or watch, and only a session can ask.
    NotPermitted,
    /// pentd cannot send the question with its number on one line. pentd
    /// does not queue it, so the order of the numbers stays true.
    TooLong,
    /// The session has the most open questions that pentd keeps for one
    /// run. The access gets the error of a refusal.
    TooMany,
    /// pentd could not write the rule of an answer with the scope
    /// `remember`. The verdicts have the scope `run`: the answer holds only
    /// for the runs that wait now. pentd sends this message before the
    /// verdicts.
    RuleNotKept,
    /// pentd knows no session with this number: the session never existed,
    /// or it ended too long ago.
    UnknownSession,
    /// pentd could not change the rule file of a [`Forget`](super::Forget).
    RulesNotWritten,
    /// Nobody may answer the access: it is in the pent class, or pentd
    /// cannot classify it (no home directory). The access gets the error
    /// of a refusal.
    NoAnswer,
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownQuestion => "no open question has this code",
            Self::BadWidth => "the width is not in the menu of the question, or it does not fit",
            Self::NotHuman => "only the human answers on the socket",
            Self::NotPermitted => "this connection may not send this message",
            Self::TooLong => "the question does not fit on one line",
            Self::TooMany => "the session has too many open questions",
            Self::RuleNotKept => {
                "pentd could not write the rule; the answer holds only for this run"
            }
            Self::UnknownSession => "pentd knows no session with this code",
            Self::RulesNotWritten => "pentd could not change the rule file; see the log of pentd",
            Self::NoAnswer => "nobody may answer this access",
        })
    }
}

/// pentd refused a message of the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejected {
    /// The question of the refused answer, when the message named one.
    pub id: Option<QuestionId>,
    /// Why.
    pub reason: RejectReason,
}
