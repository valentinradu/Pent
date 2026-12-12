//! The unit tests of the chain of deciders, with one file for each topic.
//! This file holds the helpers that the topics share: the rules, the
//! requests, the classes and a fake pentd.

use pent_rules::{FsOp, Message, NetProtocol, ProcessInfo, Question, Scope, Verdict};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use std::os::unix::ffi::OsStrExt as _;

use super::events::request_of;
use super::recent::MAX_PROGRAMS;
use super::*;
use pent_rules::{FileKind, Outcome, PathWidth, RulePath, Source, Target, WatchEvent};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

mod chain;
mod events;
mod flags;
mod grants;
mod questions;
mod sandbox;
mod wait;

fn key() -> RuleKey {
    "cargo".parse().unwrap()
}

fn path(p: &str) -> RulePath {
    RulePath::new(p).unwrap()
}

fn rule(target: Target, decision: Decision) -> Rule {
    Rule {
        target,
        decision,
        workspace: None,
    }
}

fn file(kind: FileKind, width: PathWidth, decision: Decision) -> Rule {
    rule(Target::File { kind, width }, decision)
}

fn set(rules: Vec<Rule>) -> RuleSet {
    RuleSet {
        key: key(),
        rules,
        defaults: pent_rules::Defaults::empty(),
        only: pent_rules::OnlyLists::new(),
    }
}

fn domain(name: &str) -> Request {
    Request::Domain(name.parse().unwrap())
}

fn read(p: &str) -> Request {
    Request::File {
        kind: FileKind::Read,
        path: path(p),
    }
}

fn classes() -> Option<Classes> {
    Some(Classes::new(Path::new("/home/u"), &[]))
}

/// A fake pentd: it numbers each ask, answers it with `answer`, and
/// sends each event that it gets to the returned channel.
fn fake_pentd(
    stream: UnixStream,
    answer: Option<(Decision, Target, Scope)>,
) -> (
    mpsc::UnboundedReceiver<Message>,
    tokio::task::JoinHandle<()>,
) {
    let (seen, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let mut next = 10;
        while let Ok(Some(line)) = lines.next_line().await {
            let Ok(message) = Message::decode_line(&line) else {
                continue;
            };
            // The receiver can be gone when the test ended.
            let _ = seen.send(message.clone());
            let Message::Ask(ask) = message else {
                continue;
            };
            let id = pent_rules::QuestionId(next);
            next += 1;
            let mut out = vec![Message::Question(Question { id, ask })];
            if let Some((decision, target, scope)) = answer.clone() {
                out.push(Message::Verdict(Verdict {
                    id,
                    decision,
                    target,
                    scope,
                    source: pent_rules::Source::Human,
                }));
            }
            for m in out {
                if write
                    .write_all(m.encode_line().unwrap().as_bytes())
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    });
    (rx, task)
}

/// The grants of `rules` as the global layer, with no flag and no project.
fn grants_of(
    rules: &RuleSet,
    classes: Option<&Classes>,
    kind_of: impl Fn(&Path) -> PathKind,
) -> Grants {
    let policy = Policy {
        user: vec![
            Layer {
                source: LayerSource::Flags,
                set: RuleSet::new(rules.key.clone()),
            },
            Layer {
                source: LayerSource::Global,
                set: rules.clone(),
            },
        ],
        narrow: Vec::new(),
    };
    Grants::of(&policy, GLOBAL, classes, kind_of)
}
