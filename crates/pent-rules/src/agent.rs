//! The protocol of `run.sock`: JSON lines between the agent in the
//! sandbox and `pent run` (`docs/design/pent.md`, section 9).
//!
//! Each line is one frame, `{"v":1,"msg":{...}}`, and ends with `\n`, as on
//! `pentd.sock`. A line has at most [`MAX_LINE_LEN`](crate::MAX_LINE_LEN) bytes. The agent sends
//! an [`AgentRequest`], and `pent run` answers with [`AgentReply`] lines.
//!
//! The agent can only read the refusals of its run, deny a question of its
//! run, and send a question of its run up to the human. No request allows
//! an access: [`AgentRequest`] has no such variant, so a line with any other
//! message does not decode.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::protocol::{
    DecidedBy, Justify, ProtocolError, QuestionId, RejectReason, Request, Timestamp,
};

/// The version of the protocol of `run.sock`.
pub(crate) const AGENT_PROTOCOL_VERSION: u32 = 1;

/// A request of the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentRequest {
    /// Send each refusal of the run, then [`AgentReply::End`].
    Denials,
    /// Send each refusal of the run that is new or came again at or after
    /// the mark, then [`AgentReply::NewEnd`] with the next mark. The client
    /// keeps its own mark, so two clients do not move the mark of each
    /// other. No mark, or a mark of another run, gives each refusal of the
    /// list.
    NewDenials(Option<Mark>),
    /// Deny one open question of the run, for this run and for the exact
    /// target.
    Deny(QuestionId),
    /// Send one open question of the run up to the human, with a reason.
    Justify(Justify),
}

/// A place in the order of the refusals of a run, for
/// [`AgentRequest::NewDenials`]. Only `pent run` makes a new mark; a client
/// sends back the mark of its last reply. The mark holds a random code of
/// its run, so a mark of an earlier run never hides a refusal.
///
/// Its text is `RUN.PLACE`, for example `9f2c41d07a3b6e85.42`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    /// The random code of the run.
    pub run: u64,
    /// The place after the last refusal of the reply.
    pub place: u64,
}

impl std::fmt::Display for Mark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:016x}.{}", self.run, self.place)
    }
}

/// Why a text is not a [`Mark`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MarkError {
    /// The text is not in the form that [`Mark`] writes: 16 lowercase hex
    /// digits, a `.`, and decimal digits.
    #[error("not a mark of pent denials --new (RUN.PLACE)")]
    NotAMark,
}

impl std::str::FromStr for Mark {
    type Err = MarkError;

    /// Read only the form that `Display` writes, so a sign or a short run
    /// code is no mark.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (run, place) = text.split_once('.').ok_or(MarkError::NotAMark)?;
        let hex = run.len() == 16 && run.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let decimal = !place.is_empty() && place.bytes().all(|b| b.is_ascii_digit());
        if !hex || !decimal {
            return Err(MarkError::NotAMark);
        }
        Ok(Self {
            run: u64::from_str_radix(run, 16).map_err(|_| MarkError::NotAMark)?,
            place: place.parse().map_err(|_| MarkError::NotAMark)?,
        })
    }
}

/// One refusal of the run. The same access of the same program is one
/// entry, with a count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDenial {
    /// The program that made the access, as text. It is untrusted.
    pub program: String,
    /// The access.
    pub request: Request,
    /// What refused it the last time. A deadline names its question.
    pub decided_by: DecidedBy,
    /// When the last refusal came.
    pub last: Timestamp,
    /// How many times the access got a refusal.
    pub count: u64,
}

/// Why `pent run` could not do a request of the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentFailure {
    /// pentd is not reachable, so no question is open.
    NoPentd,
    /// pentd refused the request (for example, no open question of the run
    /// has this code).
    Rejected(RejectReason),
    /// pentd gave no reply in time.
    NoReply,
}

impl std::fmt::Display for AgentFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPentd => f.write_str("pentd does not run, so no question is open"),
            Self::Rejected(reason) => write!(f, "pentd refused the request: {reason}"),
            Self::NoReply => f.write_str("pentd gave no reply in time"),
        }
    }
}

/// A reply of `pent run` to the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentReply {
    /// One refusal of the run.
    Denial(AgentDenial),
    /// The end of the refusals. `dropped` older refusals left the list, so
    /// it is not complete when the number is above zero.
    End {
        /// The number of refusals that left the list.
        dropped: u64,
    },
    /// The end of the reply to [`AgentRequest::NewDenials`].
    NewEnd {
        /// The mark for the next request: the place after the last refusal
        /// of the run.
        mark: Mark,
        /// True when an entry with a refusal at or after the mark of the
        /// request left the list, so the reply is not complete.
        lost: bool,
    },
    /// pentd did the request.
    Done,
    /// The request failed.
    Failed(AgentFailure),
}

/// The codec of the lines: the one of `pentd.sock`, with the version of
/// `run.sock`.
fn encode<T: Serialize>(msg: &T) -> Result<String, ProtocolError> {
    crate::protocol::encode_frame(AGENT_PROTOCOL_VERSION, msg)
}

fn decode<T: DeserializeOwned>(line: &str) -> Result<T, ProtocolError> {
    crate::protocol::decode_frame(AGENT_PROTOCOL_VERSION, line)
}

impl AgentRequest {
    /// Encode the request as one line, with its `\n`.
    ///
    /// # Errors
    /// Returns `ProtocolError::TooLong` when the line is longer than
    /// [`MAX_LINE_LEN`](crate::MAX_LINE_LEN).
    pub fn encode_line(&self) -> Result<String, ProtocolError> {
        encode(self)
    }

    /// Decode one line. A final `\n` (or `\r\n`) is optional.
    ///
    /// # Errors
    /// Returns a `ProtocolError` for a line that is not one request of
    /// this version: also for each message of `pentd.sock`.
    pub fn decode_line(line: &str) -> Result<Self, ProtocolError> {
        decode(line)
    }
}

impl AgentReply {
    /// Encode the reply as one line, with its `\n`.
    ///
    /// # Errors
    /// Returns `ProtocolError::Json` for a value that cannot be JSON, and
    /// `ProtocolError::TooLong` when the line is longer than
    /// [`MAX_LINE_LEN`](crate::MAX_LINE_LEN).
    pub fn encode_line(&self) -> Result<String, ProtocolError> {
        encode(self)
    }

    /// Decode one line. A final `\n` (or `\r\n`) is optional.
    ///
    /// # Errors
    /// Returns a `ProtocolError` for a line that is not one reply of this
    /// version.
    pub fn decode_line(line: &str) -> Result<Self, ProtocolError> {
        decode(line)
    }
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests {
    use super::*;
    use crate::protocol::{AgentReason, Answer, MenuIndex, Message, Scope};
    use crate::rule::{Decision, FileKind, RulePath, Source};

    fn id(text: &str) -> QuestionId {
        text.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    /// The text of a mark in a mark file goes back to the same mark, and
    /// other text is no mark.
    #[test]
    fn a_mark_goes_through_its_text() {
        for mark in [
            Mark { run: 0, place: 0 },
            Mark {
                run: u64::MAX,
                place: u64::MAX,
            },
            Mark {
                run: 0x9f2c,
                place: 42,
            },
        ] {
            assert_eq!(mark.to_string().parse(), Ok(mark));
        }
        let run = "0000000000009f2c";
        for text in [
            "".to_string(),
            "42".to_string(),
            "x.1".to_string(),
            "1.2".to_string(),
            format!("{run}.x"),
            format!("{run}.2.3"),
            format!("{run}."),
            format!("{run}.+2"),
            format!("{run}.-2"),
            "+00000000009f2c.2".to_string(),
            "0000000000009F2C.2".to_string(),
            "00000000000009f2c.2".to_string(),
            format!("{run}.18446744073709551616"),
        ] {
            assert_eq!(text.parse::<Mark>(), Err(MarkError::NotAMark), "{text}");
        }
    }

    #[test]
    fn each_request_and_reply_goes_through_one_line() {
        let reason = AgentReason::try_from("the build needs it".to_string())
            .unwrap_or_else(|e| panic!("{e}"));
        let requests = [
            AgentRequest::Denials,
            AgentRequest::NewDenials(None),
            AgentRequest::NewDenials(Some(Mark {
                run: u64::MAX,
                place: 3,
            })),
            AgentRequest::Deny(id("k3m9tx")),
            AgentRequest::Justify(Justify {
                id: id("k3m9tx"),
                reason,
            }),
        ];
        for request in requests {
            let line = request.encode_line().unwrap_or_else(|e| panic!("{e}"));
            assert!(line.ends_with('\n') && !line.trim_end().contains('\n'));
            assert_eq!(AgentRequest::decode_line(&line).ok(), Some(request));
        }
        let denial = AgentDenial {
            program: "cat".to_string(),
            request: Request::File {
                kind: FileKind::Read,
                path: RulePath::new("/home/u/x").unwrap_or_else(|e| panic!("{e}")),
            },
            decided_by: DecidedBy::Deadline {
                question: id("k3m9tx"),
            },
            last: Timestamp(5),
            count: 3,
        };
        let replies = [
            AgentReply::Denial(denial),
            AgentReply::End { dropped: 2 },
            AgentReply::NewEnd {
                mark: Mark { run: 1, place: 7 },
                lost: true,
            },
            AgentReply::Done,
            AgentReply::Failed(AgentFailure::Rejected(RejectReason::UnknownQuestion)),
        ];
        for reply in replies {
            let line = reply.encode_line().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(AgentReply::decode_line(&line).ok(), Some(reply));
        }
    }

    /// No line of `pentd.sock` is a request of the agent that changes a
    /// question: an allow cannot reach pentd through `run.sock`. Only
    /// `Message::Denials(None)` reads as the request `Denials`, which only
    /// reads the refusals of the run.
    #[test]
    fn no_message_of_pentd_decodes_as_a_request_of_the_agent() {
        let answer = |decision| {
            Message::Answer(Answer {
                id: id("k3m9tx"),
                decision,
                width: MenuIndex(0),
                scope: Scope::Remember,
                source: Source::Human,
            })
        };
        for message in [
            answer(Decision::Allow),
            answer(Decision::Deny),
            Message::Watch,
            Message::Questions,
            Message::Denials(Some("k3m9tx".parse().unwrap_or_else(|e| panic!("{e}")))),
            Message::AgentDeny(id("k3m9tx")),
        ] {
            let line = message.encode_line().unwrap_or_else(|e| panic!("{e}"));
            assert!(AgentRequest::decode_line(&line).is_err(), "{line}");
        }
        // The two sockets have their own versions, so `denials` of
        // `pentd.sock` does not decode either. The same body with the
        // version of `run.sock` is the request of the agent.
        let line = Message::Denials(None)
            .encode_line()
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(AgentRequest::decode_line(&line).is_err(), "{line}");
        let line = line.replacen(
            &format!("\"v\":{}", crate::protocol::PROTOCOL_VERSION),
            &format!("\"v\":{AGENT_PROTOCOL_VERSION}"),
            1,
        );
        assert_eq!(
            AgentRequest::decode_line(&line).ok(),
            Some(AgentRequest::Denials)
        );
        // A request with an extra field or an unknown verb fails too.
        for line in [
            r#"{"v":1,"msg":"allow"}"#,
            r#"{"v":1,"msg":{"allow":"k3m9tx"}}"#,
            r#"{"v":1,"msg":{"deny":"k3m9tx"},"allow":true}"#,
            r#"{"v":3,"msg":"denials"}"#,
        ] {
            assert!(AgentRequest::decode_line(line).is_err(), "{line}");
        }
    }

    #[test]
    fn a_reason_is_not_empty_and_has_a_limit() {
        assert!(AgentReason::try_from(String::new()).is_err());
        let long = "x".repeat(crate::protocol::MAX_REASON_LEN + 1);
        assert!(AgentReason::try_from(long).is_err());
        let line = format!(
            r#"{{"v":1,"msg":{{"justify":{{"id":"k3m9tx","reason":"{}"}}}}}}"#,
            "x".repeat(crate::protocol::MAX_REASON_LEN + 1)
        );
        assert!(AgentRequest::decode_line(&line).is_err());
    }
}
