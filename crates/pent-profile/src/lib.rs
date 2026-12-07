//! The rules of pent and the messages around them, with no platform code:
//!
//! - [`rule`]: the rules, the answers that pent keeps for the next run (see
//!   `docs/design/pent.md`).
//! - [`rule_file`]: the TOML form of the rules of one program.
//! - [`class`]: the class of an access (normal, sensitive, pent) and the
//!   width menu of a question.
//! - [`guard`]: the sensitive paths of the guard list.
//! - [`protocol`]: the messages of `pentd.sock` and their JSON lines codec.
//! - [`agent`]: the messages of `agent.sock`.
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
pub mod guard;
pub mod localhost;
pub mod path;
pub mod place;
pub mod protocol;
pub mod psl;
pub mod rule;
pub mod rule_file;
pub mod text;

pub use agent::{AgentDenial, AgentFailure, AgentReply, AgentRequest, AGENT_PROTOCOL_VERSION};
pub use authority::{parse_authority, Authority, AuthorityError, AuthorityHost};
pub use class::{
    exact_target, Class, Classifier, GuardSpot, Sensitive, ESCAPE_SOCKETS, HOME_AGENT_SOCKETS,
    PENT_HOME_DIRS, RESOLVER_SOCKETS,
};
pub use context::{
    Context, ContextTooLong, Earlier, ProcessFacts, MAX_ARGS, MAX_CHAIN, MAX_CONTEXT_LEN,
    MAX_EARLIER, MAX_TEXT_LEN,
};
pub use event::{FsOp, GuardClass, NetProtocol, Outcome, ProcessInfo, WatchEvent};
pub use guard::{
    classify, guard_rules, guard_rules_with, name_matches, GuardAccess, GuardRule, GuardTarget,
};
pub use localhost::{control_port, is_localhost_name, is_loopback, LocalhostPorts, CONTROL_PORTS};
pub use path::{lexical_normal, PathForms};
pub use place::{describe_place, tool_root};
pub use protocol::{
    Advice, AdvisorNote, AgentReason, Answer, Ask, BadCode, BadNote, BadReason, Deadline,
    DeadlineTooLong, DecidedBy, Denial, Event, EventsDropped, Forget, Forgotten, Hold, MenuIndex,
    Message, ProtocolError, Question, QuestionId, RejectReason, Rejected, Request, Scope,
    SessionId, SessionInfo, Skip, Timestamp, Verdict, CODE_ALPHABET, CODE_LEN, CODE_SPACE,
    DNS_DEADLINE, FILE_DEADLINE, MAX_DEADLINE, MAX_LINE_LEN, MAX_NOTE_LEN, MAX_REASON_LEN,
    PROTOCOL_VERSION, PROXY_DEADLINE,
};
pub use rule::{
    Access, Decision, Depth, DomainName, DomainNameError, DomainWidth, FileKind, PathWidth, Rule,
    RuleError, RuleKey, RulePath, RuleSet, Source, Target,
};
pub use rule_file::{format_date, EntryError, Kind as RuleFileKind, RuleFileError};
pub use text::{is_format_char, is_unsafe_char, safe};

#[cfg(test)]
mod fixture;
