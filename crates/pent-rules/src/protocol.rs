//! The protocol of `pentd.sock`: JSON lines.
//!
//! Each line is one frame, `{"v":5,"msg":{...}}`, and ends with `\n`. The
//! decoder reads only the version first, so a frame of a newer pent gives
//! [`ProtocolError::Version`], also when the frame has new fields. A line
//! has at most [`MAX_LINE_LEN`] bytes.
//!
//! The decoder checks each value with the types of the rules: a path is
//! absolute and normal, a domain is valid, a wildcard does not cover a public
//! suffix, a key is a safe file name. Thus a frame cannot carry a target
//! that a rule file refuses. A deadline has a limit. An unknown field is an
//! error.
//!
//! The messages (`docs/design/pent.md`, sections 7 and 10):
//!
//! - [`Hold`]: the first message of a connection that keeps pentd alive.
//! - [`Ask`]: an access that no rule answers, from `pent run` to pentd.
//! - [`Question`]: an [`Ask`] with the number that pentd gives it, from
//!   pentd to `pent monitor`.
//! - [`Answer`]: the answer to a question, from `pent monitor` or
//!   `pent allow` to pentd.
//! - [`Verdict`]: the result of an answer, from pentd to each session with
//!   a question that the answer covers, and to each watcher.
//! - [`Message::Watch`]: a client asks pentd for each open question and
//!   each new one (`pent monitor`).
//! - [`Rejected`]: pentd refuses a message of a client, and says why.
//! - [`Event`]: a decision of `pent run`, for `pent denials` and for the
//!   events of a session in `pent monitor`.
//! - [`Message::Questions`]: a client asks for each open question
//!   (`pent questions`). pentd sends each [`Question`], then
//!   [`Message::End`].
//! - [`Message::Denials`]: a client asks for the refusals of one session or
//!   of each session (`pent denials`). pentd sends each [`Denial`], then
//!   [`Message::End`].
//! - [`Forget`]: a client asks pentd to remove rules (`pent rules forget`).
//!   pentd answers with [`Forgotten`].
//! - [`SessionInfo`]: pentd tells each watcher the start and the end of a
//!   session, so `pent monitor` can name the session of an event.
//! - [`Message::Gone`]: pentd dropped an open question with no answer (an
//!   orphan of an ended session, after its time). Each watcher removes it.
//! - [`EventsDropped`]: a watcher fell behind, and pentd dropped events for
//!   it. pentd never drops a question or a verdict.
//! - [`Message::AgentDeny`]: the agent of a session denies one question of
//!   that session, for this run and for the exact target, through
//!   `run.sock` and `pent run`.
//! - [`Justify`]: the agent of a session sends one question of that session
//!   up to the human, with a reason. pentd sends it to each watcher too.
//! - [`PolicyAsk`]: a project policy with no valid signature, from
//!   `pent run` to pentd. pentd gives it a number and sends a
//!   [`PolicyQuestion`] to the session and to each watcher.
//! - [`Message::Layers`]: the layers of the policy of a session, from
//!   `pent run` to pentd, for the [`SessionInfo`] of a watcher.
//! - [`PolicyAnswer`]: the choice of the human for a [`PolicyQuestion`],
//!   from `pent monitor` to pentd. pentd sends it to the session and to
//!   each watcher.
//!
//! The agent in the sandbox has its own protocol on `run.sock` (see
//! [`crate::agent`]); `pent run` relays two of its requests with the
//! messages above.
use serde::{Deserialize, Serialize};

use crate::context::Context;
use crate::text::safe;

mod code;
mod event;
mod forget;
mod notes;
mod project;
mod question;
mod reject;
mod session;
mod time;

pub use code::{BadCode, QuestionId, SessionId, CODE_SPACE};
pub use event::{CauseLine, DecidedBy, Denial, Event, EventsDropped, LayerName, PolicyCause};
pub use forget::{Forget, Forgotten};
pub use notes::{AgentReason, BadReason, Justify, MAX_REASON_LEN};
pub use project::{PolicyAnswer, PolicyAsk, PolicyChoice, PolicyQuestion};
pub use question::{Answer, Ask, MenuIndex, Question, Request, Scope, Verdict};
pub use reject::{RejectReason, Rejected};
pub use session::{Hold, LayerInfo, SessionInfo, SignedBy};
pub use time::{Deadline, DeadlineTooLong, Timestamp, MAX_DEADLINE};

/// The version of the protocol that this code speaks.
pub(crate) const PROTOCOL_VERSION: u32 = 5;

/// The longest line, in bytes, without the `\n`. A question with a long
/// path and its menu fits many times.
pub const MAX_LINE_LEN: usize = 64 * 1024;

/// An error of the codec.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// The line is longer than [`MAX_LINE_LEN`].
    #[error("the line has {0} bytes; the limit is {MAX_LINE_LEN}")]
    TooLong(usize),
    /// The line holds a `\n` before its end.
    #[error("the line holds a newline before its end")]
    EmbeddedNewline,
    /// The frame has a version that this pent does not speak.
    #[error("the protocol version {0} is not known; this pent speaks version {PROTOCOL_VERSION}")]
    Version(u64),
    /// The line is not a valid frame or message. The message of the error
    /// can quote the line, so its text escapes each control character.
    #[error("the line is not a valid message: {}", safe(&.0.to_string()))]
    Json(#[from] serde_json::Error),
}

/// One message of the protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    /// See [`Hold`].
    Hold(Hold),
    /// See [`Ask`].
    Ask(Ask),
    /// See [`Question`].
    Question(Question),
    /// See [`Answer`].
    Answer(Answer),
    /// See [`Verdict`].
    Verdict(Verdict),
    /// Send each open question, then each new question and each verdict.
    Watch,
    /// See [`Rejected`].
    Rejected(Rejected),
    /// See [`Event`].
    Event(Event),
    /// Send each open question, then [`Message::End`].
    Questions,
    /// Send each refusal of the session, or of each session for `None`,
    /// then [`Message::End`].
    Denials(Option<SessionId>),
    /// See [`Denial`].
    Denial(Denial),
    /// See [`Forget`].
    Forget(Forget),
    /// See [`Forgotten`].
    Forgotten(Forgotten),
    /// See [`SessionInfo`].
    Session(SessionInfo),
    /// See [`EventsDropped`].
    EventsDropped(EventsDropped),
    /// pentd dropped this open question with no answer.
    Gone(QuestionId),
    /// The agent of the session denies this question of the session.
    AgentDeny(QuestionId),
    /// See [`Justify`].
    Justify(Justify),
    /// See [`PolicyAsk`].
    PolicyAsk(PolicyAsk),
    /// See [`PolicyQuestion`].
    PolicyQuestion(PolicyQuestion),
    /// See [`PolicyAnswer`].
    PolicyAnswer(PolicyAnswer),
    /// The layers of the policy of the session, from `pent run` to pentd.
    /// pentd keeps them in the [`SessionInfo`] and sends it again.
    Layers(Vec<LayerInfo>),
    /// The end of the reply to [`Message::Questions`] or
    /// [`Message::Denials`].
    End,
}

/// The frame of one line, for the encoder.
#[derive(Serialize)]
struct FrameOut<'a, T> {
    v: u32,
    msg: &'a T,
}

/// Only the version of a frame. This parse ignores each other field, so a
/// frame of a newer version with new fields still gives its version.
#[derive(Deserialize)]
struct VersionOnly {
    v: u64,
}

/// The frame of one line of the expected version, for the decoder.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrameIn<T> {
    /// The decoder read the version already. The field only keeps `v` out
    /// of the unknown fields.
    #[serde(rename = "v")]
    _version: u64,
    msg: T,
}

/// Encode `msg` as one line of the version `version`, with its `\n`. The
/// codec of each socket of pent (`pentd.sock`, `run.sock`).
pub(crate) fn encode_frame<T: Serialize>(version: u32, msg: &T) -> Result<String, ProtocolError> {
    let mut line = serde_json::to_string(&FrameOut { v: version, msg })?;
    if line.len() > MAX_LINE_LEN {
        return Err(ProtocolError::TooLong(line.len()));
    }
    line.push('\n');
    Ok(line)
}

/// Decode one line of the version `version`. A final `\n` (or `\r\n`) is
/// optional.
pub(crate) fn decode_frame<T: serde::de::DeserializeOwned>(
    version: u32,
    line: &str,
) -> Result<T, ProtocolError> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.len() > MAX_LINE_LEN {
        return Err(ProtocolError::TooLong(line.len()));
    }
    if line.contains('\n') {
        return Err(ProtocolError::EmbeddedNewline);
    }
    let VersionOnly { v } = serde_json::from_str(line)?;
    if v != u64::from(version) {
        return Err(ProtocolError::Version(v));
    }
    let frame: FrameIn<T> = serde_json::from_str(line)?;
    Ok(frame.msg)
}

impl Message {
    /// Encode the message as one line, with its `\n`.
    ///
    /// # Errors
    /// Returns `ProtocolError::Json` when a value cannot be JSON (a path
    /// that is not valid UTF-8), and `ProtocolError::TooLong` when the line
    /// is longer than [`MAX_LINE_LEN`].
    pub fn encode_line(&self) -> Result<String, ProtocolError> {
        encode_frame(PROTOCOL_VERSION, self)
    }

    /// Encode the message as one line, as [`Message::encode_line`]. An
    /// [`Ask`] or a [`Question`] that is too long only with its context
    /// loses the context, and the line has none: the facts help the human,
    /// but the question must go. The second value is true when the context
    /// went; the message then has no context either.
    ///
    /// # Errors
    /// The errors of [`Message::encode_line`], for the message without its
    /// context when the context went.
    pub fn encode_line_shedding_context(&mut self) -> Result<(String, bool), ProtocolError> {
        let line = self.encode_line();
        let context = match self {
            Self::Ask(ask) | Self::Question(Question { ask, .. }) => &mut ask.context,
            _ => return line.map(|l| (l, false)),
        };
        match line {
            Err(ProtocolError::TooLong(_)) if !context.is_empty() => {
                *context = Context::default();
                self.encode_line().map(|l| (l, true))
            }
            other => other.map(|l| (l, false)),
        }
    }

    /// Decode one line. A final `\n` (or `\r\n`) is optional.
    ///
    /// # Errors
    /// Returns `ProtocolError::TooLong` for a line above the limit,
    /// `ProtocolError::EmbeddedNewline` for a `\n` before the end,
    /// `ProtocolError::Version` for an unknown version, and
    /// `ProtocolError::Json` for a frame or a message that is not valid.
    pub fn decode_line(line: &str) -> Result<Self, ProtocolError> {
        decode_frame(PROTOCOL_VERSION, line)
    }
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
