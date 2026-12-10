//! The unit tests of the hub, with one file for each topic. This file holds
//! the helpers that the topics share: the reads of an outbox, a hub with
//! the classes of a test home, and the asks of a session.

use std::num::NonZeroU16;

use pent_rules::{
    Answer, Class, DecidedBy, Decision, Event, Hold, MenuIndex, QuestionId, Rejected, Request,
    Rule, Scope, Skip, Source, Target, Timestamp, Verdict,
};
use tokio::sync::mpsc;

use super::*;

mod advisor;
mod agent;
mod answers;
mod classes;
mod watchers;

/// The messages of each batch that waits in `rx`.
fn drain(rx: &mut mpsc::Receiver<Batch>) -> Vec<Vec<Message>> {
    let mut batches = Vec::new();
    while let Ok(batch) = rx.try_recv() {
        let text = String::from_utf8(batch.as_bytes().to_vec()).unwrap();
        batches.push(
            text.lines()
                .map(|l| Message::decode_line(l).unwrap())
                .collect(),
        );
    }
    batches
}

fn event(time: i64) -> Message {
    Message::Event(Event {
        session: SessionId(0),
        time: Timestamp(time),
        program: "node".into(),
        request: Request::Localhost(NonZeroU16::MIN),
        decided_by: DecidedBy::Rule(Decision::Allow),
    })
}

/// A hub with the classes of the home `/home/u` and the rule store
/// `rules`.
fn hub_with(rules: Option<RuleStore>) -> Arc<Hub> {
    Hub::new(
        rules,
        None,
        Some(Classes::new(std::path::Path::new("/home/u"), &[])),
    )
}

/// Hold a session of `cargo` and ask for the port `port`.
async fn ask_port(hub: &Arc<Hub>, port: u16) -> (Role, Outbox, QuestionId) {
    let (role, session, _rx, id) = ask_port_rx(hub, port).await;
    (role, session, id)
}

/// [`ask_port`], and the messages of pentd to the session.
async fn ask_port_rx(
    hub: &Arc<Hub>,
    port: u16,
) -> (Role, Outbox, mpsc::Receiver<Batch>, QuestionId) {
    let (session, mut rx, _c) = Outbox::new();
    let mut role = Role::Client;
    let hold = Hold::Run {
        workspace: None,
        key: "cargo".parse().unwrap(),
        command: vec![],
        home: None,
    };
    hub.handle(&mut role, &session, Message::Hold(hold)).await;
    let port = NonZeroU16::new(port).unwrap();
    let ask = pent_rules::Ask {
        session: SessionId(0),
        key: "cargo".parse().unwrap(),
        program: "psql".into(),
        context: pent_rules::Context::default(),
        request: Request::Localhost(port),
        class: Class::Normal,
        menu: vec![],
        asked: Timestamp(0),
        deadline: pent_rules::Deadline::new(pent_rules::FILE_DEADLINE).unwrap(),
    };
    hub.handle(&mut role, &session, Message::Ask(ask)).await;
    let id = drain(&mut rx)
        .into_iter()
        .flatten()
        .find_map(|m| match m {
            Message::Question(q) => Some(q.id),
            _ => None,
        })
        .unwrap();
    (role, session, rx, id)
}

/// The messages of each batch in `rx`, in one list.
fn messages(rx: &mut mpsc::Receiver<Batch>) -> Vec<Message> {
    drain(rx).into_iter().flatten().collect()
}

fn reason(text: &str) -> pent_rules::AgentReason {
    pent_rules::AgentReason::try_from(text.to_string()).unwrap()
}
