//! The shared values of the tests of the protocol: one ask, one event, and
//! one message of each kind.

use super::*;
use crate::class::{Class, Sensitive};
use crate::context::Context;
use crate::rule::{
    Decision, DomainName, DomainWidth, FileKind, PathWidth, RulePath, Source, Target,
};
use std::num::NonZeroU16;
use std::time::Duration;

mod codec;
mod values;

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap_or_else(|e| panic!("{e}"))
}

fn deadline(secs: u64) -> Deadline {
    Deadline::new(Duration::from_secs(secs)).unwrap_or_else(|e| panic!("{e}"))
}

fn ask() -> Ask {
    let p = path("/home/u/.cargo/registry/x");
    Ask {
        session: SessionId(3),
        key: "claude".parse().unwrap_or_else(|e| panic!("{e}")),
        program: "/usr/bin/cargo \u{1b}[31m".to_string(),
        context: Context::default(),
        request: Request::File {
            kind: FileKind::Read,
            path: p.clone(),
        },
        class: Class::Normal,
        menu: vec![
            Target::File {
                kind: FileKind::Read,
                width: PathWidth::Exact(p),
            },
            Target::File {
                kind: FileKind::Read,
                width: PathWidth::Subtree(path("/home/u/.cargo/registry")),
            },
        ],
        asked: Timestamp(1_795_348_800_123),
        deadline: Some(deadline(120)),
    }
}

fn event(time: i64, request: Request, decided_by: DecidedBy) -> Message {
    Message::Event(Event {
        session: SessionId(3),
        time: Timestamp(time),
        program: "node".into(),
        request,
        decided_by,
        cause: None,
    })
}

fn domain_request(name: &DomainName) -> Request {
    Request::Domain(name.clone())
}

fn all_messages() -> Vec<Message> {
    let name: DomainName = "api.example.com".parse().unwrap_or_else(|e| panic!("{e}"));
    let port = NonZeroU16::new(5432).unwrap_or(NonZeroU16::MIN);
    let mut messages = question_messages(&name, port);
    messages.extend(event_messages(name, port));
    messages.extend(reply_messages(port));
    messages.extend(rule_and_session_messages(port));
    messages.extend(policy_messages());
    messages
}

/// The messages of the question about a project policy.
fn policy_messages() -> Vec<Message> {
    let ask = PolicyAsk {
        folder: path("/home/u/app"),
        text: "version = 2\n[files]\ndeny.read = [\"./.env\"]\n".to_string(),
        verified: Some("version = 2\n".to_string()),
        problem: "the file changed".to_string(),
    };
    let unsigned = PolicyAsk {
        verified: None,
        ..ask.clone()
    };
    vec![
        Message::PolicyAsk(ask.clone()),
        Message::PolicyAsk(unsigned),
        Message::PolicyQuestion(PolicyQuestion {
            id: QuestionId(9),
            session: SessionId(3),
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            ask,
        }),
        Message::PolicyAnswer(PolicyAnswer {
            id: QuestionId(9),
            choice: PolicyChoice::Signed,
        }),
        Message::PolicyAnswer(PolicyAnswer {
            id: QuestionId(9),
            choice: PolicyChoice::Verified,
        }),
        Message::Layers(layers()),
        Message::Session(SessionInfo {
            id: SessionId(3),
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            command: vec!["cargo".to_string()],
            live: true,
            workspace: Some(path("/home/u/app")),
            layers: layers(),
        }),
        Message::Event(Event {
            session: SessionId(3),
            time: Timestamp(5),
            program: "cat".to_string(),
            request: Request::Localhost(NonZeroU16::MIN),
            decided_by: DecidedBy::Rule(Decision::Deny),
            cause: Some(PolicyCause {
                layer: LayerName::Project(path("/home/u/app")),
                line: CauseLine::Only(crate::rule::Area::Localhost),
            }),
        }),
        Message::Event(Event {
            session: SessionId(3),
            time: Timestamp(5),
            program: "cat".to_string(),
            request: Request::Localhost(NonZeroU16::MIN),
            decided_by: DecidedBy::Rule(Decision::Deny),
            cause: Some(PolicyCause {
                layer: LayerName::Global,
                line: CauseLine::Rule(Target::Localhost(NonZeroU16::MIN)),
            }),
        }),
    ]
}

/// The layers of a run: the global layer with a default, and a signed
/// project with an `only` list.
fn layers() -> Vec<LayerInfo> {
    use crate::rule::{Area, PolicyVerdict};
    vec![
        LayerInfo {
            layer: LayerName::Global,
            signed: None,
            defaults: vec![(Area::Files, PolicyVerdict::Ask)],
            only: vec![],
        },
        LayerInfo {
            layer: LayerName::Project(path("/home/u/app")),
            signed: Some(SignedBy {
                signer: "me".to_string(),
                time: 1000,
            }),
            defaults: vec![],
            only: vec![(
                Area::Network,
                vec![Target::Domain(DomainWidth::Exact(
                    "crates.io".parse().unwrap_or_else(|e| panic!("{e}")),
                ))],
            )],
        },
    ]
}

fn domain(s: &str) -> Request {
    Request::Domain(s.parse().unwrap_or_else(|e| panic!("{e}")))
}

/// A question with the class `sensitive`, with each fact of a context.
fn sensitive_ask(name: &DomainName, port: NonZeroU16) -> Ask {
    let mut sensitive = ask();
    sensitive.class = Class::Sensitive(Sensitive::Credential);
    sensitive.request = Request::UnixSocket(path("/run/docker.sock"));
    sensitive.menu = vec![
        Target::UnixSocket(path("/run/docker.sock")),
        Target::Domain(
            DomainWidth::wildcard(name.clone(), crate::rule::Depth::Any)
                .unwrap_or_else(|e| panic!("{e}")),
        ),
        Target::Localhost(port),
    ];
    // A question with each fact of a context, and a control character
    // in its text.
    sensitive.context = Context::new(
        vec![crate::context::ProcessFacts {
            name: "dockerd\u{1b}".into(),
            exe: Some("/usr/bin/python3".into()),
            command: vec!["python3".into(), "train.py".into()],
        }],
        Some("/home/u/ml".into()),
        vec![crate::context::Earlier {
            request: domain_request(name),
            decision: Decision::Deny,
        }],
    );
    sensitive
}

/// A hold, an ask, a question and an answer.
fn question_messages(name: &DomainName, port: NonZeroU16) -> Vec<Message> {
    vec![
        Message::Hold(Hold::Run {
            workspace: None,
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            command: vec!["cargo".into(), "build".into(), "\n".into()],
            home: Some(RulePath::new("/srv/alt").unwrap_or_else(|e| panic!("{e}"))),
        }),
        Message::Ask(ask()),
        Message::Question(Question {
            id: QuestionId(0),
            ask: sensitive_ask(name, port),
        }),
        Message::Answer(Answer {
            id: QuestionId(7),
            decision: Decision::Allow,
            width: MenuIndex(1),
            scope: Scope::Remember,
            source: Source::Human,
        }),
    ]
}

/// An event for each kind of decider.
fn event_messages(name: DomainName, port: NonZeroU16) -> Vec<Message> {
    vec![
        event(
            5,
            Request::Domain(name),
            DecidedBy::Answer {
                question: QuestionId(7),
                decision: Decision::Deny,
            },
        ),
        event(
            -6,
            Request::Localhost(port),
            DecidedBy::Deadline {
                question: QuestionId(8),
            },
        ),
        event(
            7,
            Request::File {
                kind: FileKind::Write,
                path: path("/home/u/.config/pent/pent.toml"),
            },
            DecidedBy::Hidden,
        ),
        event(8, domain("x.org"), DecidedBy::Rule(Decision::Allow)),
        event(9, domain("y.org"), DecidedBy::Flag(Decision::Allow)),
        event(10, domain("z.org"), DecidedBy::Base(Decision::Deny)),
    ]
}

/// A verdict, a watch, the refusals and the lists of a client.
fn reply_messages(port: NonZeroU16) -> Vec<Message> {
    vec![
        Message::Verdict(Verdict {
            id: QuestionId(7),
            decision: Decision::Allow,
            target: Target::Localhost(port),
            scope: Scope::Run,
            source: Source::Human,
        }),
        Message::Watch,
        Message::Rejected(Rejected {
            id: Some(QuestionId(9)),
            reason: RejectReason::BadWidth,
        }),
        Message::Rejected(Rejected {
            id: None,
            reason: RejectReason::NotPermitted,
        }),
        Message::Rejected(Rejected {
            id: None,
            reason: RejectReason::UnknownSession,
        }),
        Message::Rejected(Rejected {
            id: None,
            reason: RejectReason::NoAnswer,
        }),
        Message::Questions,
        Message::Denials(None),
        Message::Denials(Some(SessionId(4))),
        Message::Denial(Denial {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            event: Event {
                session: SessionId(4),
                time: Timestamp(10),
                program: "rustc".into(),
                request: domain("z.org"),
                decided_by: DecidedBy::Rule(Decision::Deny),
                cause: None,
            },
        }),
    ]
}

/// The removal of rules, a session, and the messages of pentd with no
/// value of their own.
fn rule_and_session_messages(port: NonZeroU16) -> Vec<Message> {
    vec![
        Message::Forget(Forget {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            target: Some(Target::Localhost(port)),
            workspace: None,
        }),
        Message::Forget(Forget {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            target: Some(Target::Localhost(port)),
            workspace: Some(path("/srv/app")),
        }),
        Message::Forget(Forget {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            target: None,
            workspace: None,
        }),
        Message::Forgotten(Forgotten {
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            count: 2,
        }),
        Message::Session(SessionInfo {
            workspace: None,
            id: SessionId(4),
            key: "cargo".parse().unwrap_or_else(|e| panic!("{e}")),
            command: vec!["cargo".into(), "\u{1b}[2J".into()],
            live: true,
            layers: Vec::new(),
        }),
        Message::EventsDropped(EventsDropped { count: 12 }),
        Message::Gone(QuestionId(3)),
        Message::End,
    ]
}
