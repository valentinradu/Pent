//! The unit tests of the queue, with one file for each topic. This file
//! holds the helpers that the topics share: the keys, the reads and the
//! answers.

use std::time::Instant;

use pent_rules::{
    Deadline, FileKind, MenuIndex, PathWidth, Request, RulePath, Sensitive, Timestamp,
    FILE_DEADLINE,
};

use super::*;

mod advisor;
mod answers;
mod questions;
mod writes;

fn key(k: &str) -> RuleKey {
    k.parse().unwrap()
}

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap()
}

/// A read of `p` with the menu: the exact path, then the subtree of
/// each parent below `/home`.
fn read(p: &str) -> Ask {
    let rp = path(p);
    let mut menu = vec![Target::File {
        kind: FileKind::Read,
        width: PathWidth::Exact(rp.clone()),
    }];
    for dir in rp.as_path().ancestors().skip(1) {
        if dir.components().count() <= 2 {
            break;
        }
        menu.push(Target::File {
            kind: FileKind::Read,
            width: PathWidth::Subtree(path(dir.to_str().unwrap())),
        });
    }
    Ask {
        // pentd replaces the session and the key.
        session: SessionId(999),
        key: key("ignored"),
        program: "cat".into(),
        context: pent_rules::Context::default(),
        request: Request::File {
            kind: FileKind::Read,
            path: rp,
        },
        class: Class::Normal,
        menu,
        asked: Timestamp(0),
        deadline: Deadline::new(FILE_DEADLINE).unwrap(),
    }
}

fn answer(id: QuestionId, decision: Decision, width: u16, scope: Scope) -> Answer {
    Answer {
        id,
        decision,
        width: MenuIndex(width),
        scope,
        source: Source::Human,
    }
}

const S1: SessionId = SessionId(1);
const S2: SessionId = SessionId(2);
