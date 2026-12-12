//! The task of a [`Session`](super::Session): the loop that holds pentd, sends the
//! commands of the session, and gives each reply of pentd to the question
//! or the request of the agent that waits for it.

use pent_rules::{AgentFailure, Message, QuestionId};
use tokio::io::{AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use super::start::connect_or_start;
use super::waiting::Waiting;
use super::{
    AgentKind, AgentReply, Command, KeptVerdicts, Reconnect, Step, MAX_RECONNECTS, STABLE,
};
use crate::daemon::read_message;

/// The task of a session: it connects when it has no `stream`, it writes
/// the asks, and it reads the numbers and the verdicts.
pub(super) async fn run(
    stream: Option<UnixStream>,
    reconnect: Option<Reconnect>,
    mut commands: mpsc::UnboundedReceiver<Command>,
    kept: KeptVerdicts,
) {
    let mut stream = stream;
    if stream.is_none() {
        if let Some(r) = &reconnect {
            match connect_or_start(&r.runtime, &r.socket, &r.hold_line).await {
                Ok(first) => stream = Some(first),
                Err(e) => tracing::debug!("pent runs without pentd: {e}"),
            }
        }
    }
    let mut reconnects = 0_u32;
    while let Some(current) = stream.take() {
        let since = tokio::time::Instant::now();
        let ended = serve(current, &mut commands, &kept).await;
        if ended == Served::SessionGone {
            return;
        }
        if since.elapsed() >= STABLE {
            reconnects = 0;
        }
        let Some(reconnect) = &reconnect else {
            break;
        };
        if reconnects >= MAX_RECONNECTS {
            tracing::debug!("the hold on pentd ended; no more tries");
            break;
        }
        reconnects = reconnects.saturating_add(1);
        match connect_or_start(&reconnect.runtime, &reconnect.socket, &reconnect.hold_line).await {
            Ok(next) => stream = Some(next),
            Err(e) => tracing::debug!("cannot hold pentd again: {e}"),
        }
    }
    // Without pentd, each later question gets the error of a refusal, and
    // each later event goes nowhere.
    while let Some(command) = commands.recv().await {
        match command {
            Command::Ask(_, reply) => {
                // The caller can be gone after its deadline.
                let _ = reply.send(Step::Done(None));
            }
            Command::Flush(done) => {
                // The caller can be gone after its wait.
                let _ = done.send(());
            }
            Command::Event(..) | Command::Layers(_) => {}
            Command::AgentDeny(_, reply) | Command::Justify(_, reply) => {
                // The agent can be gone after its wait.
                let _ = reply.send(Err(AgentFailure::NoPentd));
            }
            Command::Policy(_, reply) => {
                // The run can be gone.
                let _ = reply.send(None);
            }
        }
    }
}

/// Write the request `message` of the agent, and keep `reply` until the
/// reply of pentd. Returns false when the connection is lost.
async fn send_agent(
    write: &mut tokio::net::unix::OwnedWriteHalf,
    waiting: &mut Waiting,
    id: QuestionId,
    kind: AgentKind,
    reply: AgentReply,
    message: &Message,
) -> bool {
    let line = match message.encode_line() {
        Ok(line) => line,
        Err(e) => {
            tracing::debug!("the session cannot send a request of the agent: {e}");
            // The agent can be gone after its wait.
            let _ = reply.send(Err(AgentFailure::NoReply));
            return true;
        }
    };
    waiting
        .agent
        .entry(id)
        .or_default()
        .push_back((kind, reply));
    write.write_all(line.as_bytes()).await.is_ok()
}

/// Why [`serve`] returned.
#[derive(Debug, PartialEq, Eq)]
enum Served {
    /// The connection ended.
    Lost,
    /// The `Session` dropped.
    SessionGone,
}

/// Serve one connection until it ends.
async fn serve(
    stream: UnixStream,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    kept: &KeptVerdicts,
) -> Served {
    let (read, mut write) = stream.into_split();
    // A separate task reads, because a read of a line must not stop in the
    // middle when the other branch below wins.
    let (incoming_tx, mut incoming) = mpsc::unbounded_channel();
    let reader = tokio::spawn(async move {
        let mut reader = BufReader::new(read);
        while let Ok(Some(message)) = read_message(&mut reader).await {
            if incoming_tx.send(message).is_err() {
                break;
            }
        }
    });
    let mut waiting = Waiting {
        kept: std::sync::Arc::clone(kept),
        ..Waiting::default()
    };
    let result = loop {
        tokio::select! {
            command = commands.recv() => match command {
                None => break Served::SessionGone,
                Some(Command::Ask(ask, reply)) => {
                    // An ask that cannot be one line fails alone: it is no
                    // reason to fail the other questions of the run. Its
                    // context goes first, so the question still goes.
                    let line = match Message::Ask(*ask).encode_line_shedding_context().map(|(l, _)| l) {
                        Ok(line) => line,
                        Err(e) => {
                            tracing::debug!("the session cannot send a question: {e}");
                            // The caller can be gone after its deadline.
                            let _ = reply.send(Step::Done(None));
                            continue;
                        }
                    };
                    waiting.unnumbered.push_back(reply);
                    if write.write_all(line.as_bytes()).await.is_err() {
                        break Served::Lost;
                    }
                }
                Some(Command::Event(event, _place)) => {
                    // An event that cannot be one line goes alone, as an
                    // ask does.
                    let line = match Message::Event(*event).encode_line() {
                        Ok(line) => line,
                        Err(e) => {
                            tracing::debug!("the session cannot send an event: {e}");
                            continue;
                        }
                    };
                    if write.write_all(line.as_bytes()).await.is_err() {
                        break Served::Lost;
                    }
                }
                Some(Command::Flush(done)) => {
                    // Each write before this one is in the socket now. The
                    // caller can be gone after its wait.
                    let _ = done.send(());
                }
                Some(Command::AgentDeny(id, reply)) => {
                    let message = Message::AgentDeny(id);
                    if !send_agent(&mut write, &mut waiting, id, AgentKind::Deny, reply, &message).await {
                        break Served::Lost;
                    }
                }
                Some(Command::Justify(justification, reply)) => {
                    let id = justification.id;
                    let message = Message::Justify(justification);
                    if !send_agent(&mut write, &mut waiting, id, AgentKind::Justify, reply, &message).await {
                        break Served::Lost;
                    }
                }
                Some(Command::Layers(layers)) => {
                    let Ok(line) = Message::Layers(layers).encode_line() else {
                        tracing::debug!("the session cannot send its layers");
                        continue;
                    };
                    if write.write_all(line.as_bytes()).await.is_err() {
                        break Served::Lost;
                    }
                }
                Some(Command::Policy(ask, reply)) => {
                    let Ok(line) = Message::PolicyAsk(*ask).encode_line() else {
                        // The run uses the last signed copy. The run can
                        // be gone.
                        let _ = reply.send(None);
                        continue;
                    };
                    waiting.policy.push_back(reply);
                    if write.write_all(line.as_bytes()).await.is_err() {
                        break Served::Lost;
                    }
                }
            },
            message = incoming.recv() => match message {
                Some(message) => waiting.take(message),
                None => break Served::Lost,
            },
        }
    };
    reader.abort();
    waiting.fail_all();
    result
}
