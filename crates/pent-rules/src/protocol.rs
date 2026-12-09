//! The protocol of `pentd.sock`: JSON lines.
//!
//! Each line is one frame, `{"v":2,"msg":{...}}`, and ends with `\n`. The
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
//!   `agent.sock` and `pent run`.
//! - [`Skip`]: the agent of a session sends one question of that session
//!   up to the human, with a reason. pentd sends it to each watcher too.
//! - [`Advice`]: the annotation of the advisor for an open question; pentd
//!   sends it to each watcher.
//!
//! The agent in the sandbox has its own protocol on `agent.sock` (see
//! [`crate::agent`]); `pent run` relays two of its requests with the
//! messages above.

use std::fmt;
use std::num::NonZeroU16;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::class::Class;
use crate::context::Context;
use crate::rule::{Access, Decision, DomainName, FileKind, RuleKey, RulePath, Source, Target};
use crate::text::safe;

/// The version of the protocol that this code speaks.
pub const PROTOCOL_VERSION: u32 = 2;

/// The longest line, in bytes, without the `\n`. A question with a long
/// path and its menu fits many times.
pub const MAX_LINE_LEN: usize = 64 * 1024;

/// The longest deadline of a question. The longest deadline of the design is
/// 120 s (section 7), so this limit leaves room and stays far from an
/// overflow of `Instant`.
pub const MAX_DEADLINE: Duration = Duration::from_secs(600);

/// The deadline of a file access, a Unix socket and a port on localhost.
pub const FILE_DEADLINE: Duration = Duration::from_secs(120);

/// The deadline of a connection through the proxy.
pub const PROXY_DEADLINE: Duration = Duration::from_secs(20);

/// The deadline of a DNS query. glibc waits 5 s, so pent answers before.
pub const DNS_DEADLINE: Duration = Duration::from_secs(4);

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

/// A deadline is longer than [`MAX_DEADLINE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the deadline of {0} ms is longer than the limit of {limit} s", limit = MAX_DEADLINE.as_secs())]
pub struct DeadlineTooLong(u64);

/// The characters of a code: the digits and the lowercase letters, without
/// `0`, `1`, `i`, `l` and `o`, which look like other characters.
pub const CODE_ALPHABET: &[u8; 31] = b"23456789abcdefghjkmnpqrstuvwxyz";

/// The length of a code.
pub const CODE_LEN: usize = 6;

/// The number of codes: 31^6. The value of a [`SessionId`] or of a
/// [`QuestionId`] is below it.
pub const CODE_SPACE: u64 = 887_503_681;

/// The base of a code: the number of its characters.
const CODE_BASE: u64 = 31;

/// A code is not valid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} is not a code of pent: a code has {CODE_LEN} characters from 2-9 and a-z, without i, l and o", safe(.0))]
pub struct BadCode(String);

/// The text of `value` as a code. A value at or above [`CODE_SPACE`] has
/// no code.
fn code_text(value: u64) -> Option<String> {
    if value >= CODE_SPACE {
        return None;
    }
    let mut digits = [b'2'; CODE_LEN];
    let mut rest = value;
    for digit in digits.iter_mut().rev() {
        let index = usize::try_from(rest % CODE_BASE).ok()?;
        *digit = *CODE_ALPHABET.get(index)?;
        rest /= CODE_BASE;
    }
    Some(digits.iter().map(|&b| char::from(b)).collect())
}

/// The value of the code `text`. An uppercase letter counts as lowercase.
fn code_value(text: &str) -> Result<u64, BadCode> {
    let bad = || BadCode(text.to_string());
    if text.chars().count() != CODE_LEN {
        return Err(bad());
    }
    text.chars().try_fold(0_u64, |value, c| {
        let lower = u8::try_from(c.to_ascii_lowercase()).map_err(|_| bad())?;
        let index = CODE_ALPHABET
            .iter()
            .position(|&a| a == lower)
            .ok_or_else(bad)?;
        let index = u64::try_from(index).map_err(|_| bad())?;
        // Six digits of base 31 stay far below `u64::MAX`.
        Ok(value.saturating_mul(CODE_BASE).saturating_add(index))
    })
}

/// A number that pent shows as a code of [`CODE_LEN`] characters, for
/// example `k3m9tx`. pentd draws each number at random, so a number of a
/// pentd that stopped does not name a question of the next pentd, and a
/// typo rarely names another open question.
macro_rules! code_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// The value is below [`CODE_SPACE`]. The text and the JSON form are
        /// the code.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub u64);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match code_text(self.0) {
                    Some(text) => f.write_str(&text),
                    None => write!(f, "<{} out of range>", self.0),
                }
            }
        }

        impl std::str::FromStr for $name {
            type Err = BadCode;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                code_value(text).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let text = code_text(self.0)
                    .ok_or_else(|| serde::ser::Error::custom("the number has no code"))?;
                serializer.serialize_str(&text)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                text.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

code_id!(
    /// The number of a session: one run of `pent run`. pentd gives it.
    SessionId
);

code_id!(
    /// The number of a question. pentd gives it, and `pent allow ID` names
    /// it.
    QuestionId
);

/// The place of a target in the width menu of a question, from 0 (the
/// narrowest). pentd checks it against the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MenuIndex(pub u16);

/// A time as milliseconds since 1970-01-01 UTC. A time before 1970 is
/// negative, so a host with a wrong clock can still send each message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(pub i64);

impl Timestamp {
    /// The time of `time`, in whole milliseconds. A time out of the range of
    /// `i64` gives the nearest limit.
    #[must_use]
    pub fn from_system_time(time: SystemTime) -> Self {
        let millis = |d: Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => Self(millis(after)),
            Err(before) => Self(millis(before.duration()).saturating_neg()),
        }
    }

    /// The time now.
    #[must_use]
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    /// The time as a `SystemTime`, or `None` when the platform cannot hold
    /// it.
    #[must_use]
    pub fn to_system_time(self) -> Option<SystemTime> {
        let offset = Duration::from_millis(self.0.unsigned_abs());
        if self.0 >= 0 {
            SystemTime::UNIX_EPOCH.checked_add(offset)
        } else {
            SystemTime::UNIX_EPOCH.checked_sub(offset)
        }
    }
}

/// How long an access waits for an answer: at most [`MAX_DEADLINE`], in
/// whole milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct Deadline(Duration);

impl Deadline {
    /// Check and wrap `duration`. Pent drops a fraction of a millisecond.
    ///
    /// # Errors
    /// Returns an error if `duration` is longer than [`MAX_DEADLINE`].
    pub fn new(duration: Duration) -> Result<Self, DeadlineTooLong> {
        let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        Self::try_from(millis)
    }

    /// The deadline.
    #[must_use]
    pub const fn duration(self) -> Duration {
        self.0
    }
}

impl TryFrom<u64> for Deadline {
    type Error = DeadlineTooLong;

    fn try_from(millis: u64) -> Result<Self, Self::Error> {
        let duration = Duration::from_millis(millis);
        if duration > MAX_DEADLINE {
            return Err(DeadlineTooLong(millis));
        }
        Ok(Self(duration))
    }
}

impl From<Deadline> for u64 {
    fn from(deadline: Deadline) -> Self {
        // The limit is 600,000 ms, so the value fits.
        u64::try_from(deadline.0.as_millis()).unwrap_or(u64::MAX)
    }
}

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

/// Who holds pentd with a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Hold {
    /// One run of `pent run`.
    Run {
        /// The key of the run: the file name of the root program.
        key: RuleKey,
        /// The command line, for the advisor and for `pent monitor`. The
        /// program chose it, so it is untrusted text.
        command: Vec<String>,
        /// The home directory of the run (`HOME` of its environment), when
        /// pent knows it. pentd classifies each question of the run with
        /// this home and with its own: the strictest class wins, so this
        /// field can only make a class stricter.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        home: Option<RulePath>,
        /// The workspace of the run, for a rule of the scope `remember
        /// here`. `pent run` finds it outside the sandbox.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace: Option<RulePath>,
    },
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
    /// How long the access waits for an answer.
    pub deadline: Deadline,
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

/// A request to remove rules of one key. pentd is the only writer of the
/// rules, so `pent rules forget` sends this message to pentd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forget {
    /// The key of the rules.
    pub key: RuleKey,
    /// The target of the rules to remove: each rule with this target and
    /// the workspace `workspace` goes. `None` removes each rule of the key.
    pub target: Option<Target>,
    /// The workspace of the rules to remove, with `target`: a rule of the
    /// same target in another workspace stays. `None` names the rules with
    /// no workspace. pentd ignores it when `target` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<RulePath>,
}

/// A session, as pentd tells it to a watcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    /// The code of the session.
    pub id: SessionId,
    /// The key of the session.
    pub key: RuleKey,
    /// The command line of the run. The program chose it, so it is
    /// untrusted text.
    pub command: Vec<String>,
    /// True while the run lasts.
    pub live: bool,
    /// The workspace of the run, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<RulePath>,
}

/// pentd dropped events for a watcher that fell behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsDropped {
    /// How many events the watcher did not get.
    pub count: u64,
}

/// The result of a [`Forget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forgotten {
    /// The key of the rules.
    pub key: RuleKey,
    /// The number of rules that pentd removed.
    pub count: u32,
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

/// The most bytes of the reason of a [`Skip`].
pub const MAX_REASON_LEN: usize = 512;

/// The reason of the agent for a [`Skip`]: text of 1 to [`MAX_REASON_LEN`]
/// bytes. The agent chose it, so it is untrusted: a screen shows it through
/// [`safe`], and the advisor gets it as data.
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
    /// The text, as the agent wrote it. Show it only through [`safe`].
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
/// untrusted: a screen shows it through [`safe`], marked as the text of a
/// model. It is not an [`AgentReason`]: another author, another meaning and
/// another limit.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AdvisorNote(String);

/// The text of a note of the advisor is empty or longer than
/// [`MAX_NOTE_LEN`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a note of the advisor has 1 to {MAX_NOTE_LEN} bytes; this one has {0}")]
pub struct BadNote(usize);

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
    /// The text, as the model wrote it. Show it only through [`safe`].
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The annotation of the advisor for an open question, from pentd to each
/// watcher: what the access is, and why the program can need it. It
/// decides nothing: the human answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advice {
    /// The question.
    pub id: QuestionId,
    /// The annotation, in one line. A screen shows it through [`safe`],
    /// marked as the text of a model.
    pub note: AdvisorNote,
}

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
    /// pentd could not change the rule file of a [`Forget`].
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
    /// See [`Skip`].
    Skip(Skip),
    /// See [`Advice`].
    Advice(Advice),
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
/// codec of each socket of pent (`pentd.sock`, `agent.sock`).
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
