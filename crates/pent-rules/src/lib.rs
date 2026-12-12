//! The rules of pent and the messages around them, with no platform code:
//!
//! - [`rule`]: the rules, the answers that pent keeps for the next run (see
//!   `docs/design/pent.md`).
//! - [`rule_file`]: the TOML form of the rules of one program.
//! - [`class`]: the class of an access (normal, sensitive, pent) and the
//!   width menu of a question.
//! - `guard` (internal): the sensitive paths of the guard list, which the
//!   classes read.
//! - [`protocol`]: the messages of `pentd.sock` and their JSON lines codec.
//! - [`agent`]: the messages of `run.sock`.
//! - [`context`]: the facts of a question (the chain of processes, the
//!   working directory, the earlier accesses).
//! - [`place`]: the descriptions of known places, paths and domains.
//! - [`path`]: a path as written and with its links resolved, and the
//!   lexical normal form of a path.
//! - [`event`]: the event type that each layer of the sandbox emits (the
//!   FUSE server, the supervisor, the proxy).
//! - [`localhost`]: the names and addresses of the loopback, and the ports
//!   on it that a run opens.
//! - [`authority`]: the parse of `host:port` and of the IPv6 brackets.
//! - [`psl`]: a compact subset of the public suffix list.
//! - [`text`]: the escape of text that a program chose.

pub mod agent;
pub mod authority;
pub mod class;
pub mod context;
pub mod event;
mod guard;
pub mod localhost;
pub mod path;
pub mod place;
pub mod policy;
pub mod protocol;
pub mod psl;
pub mod rule;
pub mod rule_file;
pub mod text;

pub use agent::{AgentDenial, AgentFailure, AgentReply, AgentRequest, Mark, MarkError};
pub use authority::{parse_authority, Authority, AuthorityError, AuthorityHost};
pub use class::{
    exact_target, Class, Classifier, GuardSpot, Sensitive, ESCAPE_SOCKETS, HOME_AGENT_SOCKETS,
    PENT_HOME_DIRS, RESOLVER_SOCKETS, RUN_DIR_PREFIX,
};
pub use context::{
    Context, ContextTooLong, Earlier, ProcessFacts, MAX_ARGS, MAX_CHAIN, MAX_CONTEXT_LEN,
    MAX_EARLIER,
};
pub use event::{FsOp, NetProtocol, Outcome, ProcessInfo, WatchEvent};
pub use localhost::{is_localhost_name, is_loopback, LocalhostPorts, CONTROL_PORTS};
pub use path::{lexical_normal, PathForms};
pub use place::{describe_place, tool_root};
pub use policy::{Effective, Grantor, Layer, LayerSource, Narrowing, Policy};
pub use protocol::{
    AgentReason, Answer, Ask, BadCode, BadReason, CauseLine, Deadline, DeadlineTooLong, DecidedBy,
    Denial, Event, EventsDropped, Forget, Forgotten, Hold, Justify, LayerInfo, LayerName,
    MenuIndex, Message, PolicyAnswer, PolicyAsk, PolicyCause, PolicyChoice, PolicyQuestion,
    ProtocolError, Question, QuestionId, RejectReason, Rejected, Request, Scope, SessionId,
    SessionInfo, SignedBy, Timestamp, Verdict, CODE_SPACE, MAX_DEADLINE, MAX_LINE_LEN,
    MAX_REASON_LEN,
};
pub use rule::{
    is_exact, Access, Decision, Depth, DomainName, DomainNameError, DomainWidth, FileKind,
    PathWidth, Rule, RuleError, RuleKey, RulePath, RuleSet, Sensitivity, Source, Target,
};
pub use rule::{Area, Defaults, Found, OnlyLists, PolicyVerdict, Why};
pub use rule_file::{
    format_date, project_policy, GlobalPolicy, PolicyBody, Problem as RuleFileProblem,
    RuleFileError, PROJECT_FILE,
};
pub use text::{is_format_char, is_unsafe_char, safe};

#[cfg(test)]
mod guard_list;
