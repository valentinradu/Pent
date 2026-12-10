//! The unit tests of the model of `pent monitor`, with one file for each
//! topic. This file holds the helpers that the topics share: the
//! questions, the verdicts and the answers that the actions send.

use std::num::NonZeroU16;

use pent_rules::{
    Answer, Ask, Class, Deadline, DecidedBy, EventsDropped, FileKind, MenuIndex, PathWidth,
    RejectReason, Rejected, Request, RulePath, Sensitive, Source, Target, Timestamp, Verdict,
    FILE_DEADLINE,
};

use super::*;

mod answers;
mod confirm;
mod questions;
mod tabs;

pub(crate) fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap()
}

/// A read question of `key` for `file` below `dir`, with the exact
/// target and the subtree of `dir` in its menu.
pub(crate) fn read(id: u64, key: &str, file: &str, dir: &str) -> Question {
    Question {
        id: QuestionId(id),
        ask: Ask {
            session: SessionId(1),
            key: key.parse().unwrap(),
            program: "/usr/bin/cargo".into(),
            context: pent_rules::Context::default(),
            request: Request::File {
                kind: FileKind::Read,
                path: path(file),
            },
            class: Class::Normal,
            menu: vec![
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Exact(path(file)),
                },
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Subtree(path(dir)),
                },
            ],
            asked: Timestamp(1_795_348_800_000),
            deadline: Deadline::new(FILE_DEADLINE).unwrap(),
        },
    }
}

fn sent(actions: &[Action]) -> &Answer {
    match actions {
        [Action::Send(Message::Answer(a))] => a,
        other => panic!("no answer: {other:?}"),
    }
}

fn verdict(id: u64, scope: Scope) -> Message {
    Message::Verdict(Verdict {
        id: QuestionId(id),
        decision: Decision::Allow,
        target: Target::Localhost(NonZeroU16::MIN),
        scope,
        source: Source::Human,
    })
}

/// A model with `questions`, and a clock that stands still: each key
/// comes at the moment of the last change.
fn model_with(questions: Vec<Question>) -> Model {
    let mut m = Model::default();
    m.set_now(std::time::Instant::now());
    for q in questions {
        m.apply(Message::Question(q));
    }
    m
}

/// A question for the port `port` of the key `key`.
fn port(id: u64, key: &str, port: u16) -> Question {
    let mut q = read(id, key, "/h/x", "/h");
    let port = NonZeroU16::new(port).unwrap();
    q.ask.program = "psql".into();
    q.ask.request = Request::Localhost(port);
    q.ask.menu = vec![Target::Localhost(port)];
    q
}

/// The answers that `actions` send, by question.
fn answered(actions: &[Action]) -> Vec<QuestionId> {
    actions
        .iter()
        .filter_map(|a| match a {
            Action::Send(Message::Answer(answer)) => Some(answer.id),
            _ => None,
        })
        .collect()
}
