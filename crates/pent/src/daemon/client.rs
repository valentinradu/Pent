//! The client side of pentd for `pent run`: a [`Session`].
//!
//! A session holds pentd for the whole run, and it asks the questions of
//! the run. Its task connects in the background, so the program starts at
//! once; a question before the connection waits in the task. When no pentd answers, the task starts one
//! (`pent daemon --spawned`) and connects again. When the connection ends during the run, it
//! connects again, a few times in a row; a connection that lasts
//! [`STABLE`] resets the count.
//!
//! [`Session::ask`] waits until the verdict: a question has no deadline.
//! The caller stops the wait with a drop of the future, and the question
//! stays open in pentd. Only a test gives a question a deadline; at the
//! deadline the access gets the error of a refusal. When pentd fails, each waiting question gets the
//! error of a refusal at once: without pentd, the rules still apply
//! (`docs/design/pent.md`, section 2).

mod start;
mod task;
mod waiting;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;

use pent_rules::{
    AgentFailure, Ask, Event, Hold, Justify, Message, PolicyAsk, PolicyChoice, QuestionId, Verdict,
};
use pent_settings::RuntimeDir;
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use super::DaemonError;
use task::run;

/// How many times in a row the client holds again after a lost connection.
const MAX_RECONNECTS: u32 = 3;

/// The most events that wait in the queue of a session. A later event goes
/// nowhere, so a pentd that reads slowly cannot make the queue grow without
/// a limit. The events are for the human; no decision depends on them.
const MAX_QUEUED_EVENTS: usize = 4096;

/// The most verdicts that wait for [`Session::take_verdicts`]. An older
/// verdict goes first.
const MAX_KEPT_VERDICTS: usize = 4096;

/// The verdicts that reached a session, for the chain of deciders.
type KeptVerdicts = std::sync::Arc<std::sync::Mutex<VecDeque<Verdict>>>;

/// The longest wait of [`Session::flush`].
const FLUSH_WAIT: Duration = Duration::from_secs(2);

/// A connection that lasts this long resets the count of reconnects.
const STABLE: Duration = Duration::from_secs(30);

/// The longest wait for the reply of pentd to a request of the agent.
const AGENT_WAIT: Duration = Duration::from_secs(5);

/// The result of a request of the agent: done, or why not.
pub(crate) type AgentOutcome = Result<(), AgentFailure>;

/// The channel of the result of one request of the agent.
type AgentReply = tokio::sync::oneshot::Sender<AgentOutcome>;

/// A request of the agent that waits for pentd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentKind {
    /// A deny: the verdict of the agent ends it.
    Deny,
    /// A justification: the justification that pentd sends back ends it.
    Justify,
}

/// The result of a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// pentd sent the verdict of an answer.
    Answered(Verdict),
    /// The deadline came first. The access gets the error of a refusal,
    /// and the question stays open in pentd. The number is `None` when
    /// pentd gave no number before the deadline.
    Deadline(Option<QuestionId>),
    /// pentd is not reachable, or it refused the question. The access gets
    /// the error of a refusal.
    Unavailable,
}

/// A step of one question, from the task to [`Session::ask`].
#[derive(Debug)]
enum Step {
    /// pentd gave the question its number.
    Numbered(QuestionId),
    /// The verdict, or `None` for the error of a refusal.
    Done(Option<Verdict>),
}

/// The channel that the task gives the steps of one question to.
type Reply = mpsc::UnboundedSender<Step>;

/// A command from [`Session`] to its task.
enum Command {
    Ask(Box<Ask>, Reply),
    Event(Box<Event>, Queued),
    /// Reply when each command before this one left.
    Flush(tokio::sync::oneshot::Sender<()>),
    /// A deny of the agent for a question of this session.
    AgentDeny(QuestionId, AgentReply),
    /// A justification of the agent for a question of this session.
    Justify(Justify, AgentReply),
    /// The layers of the policy of the run.
    Layers(Vec<pent_rules::LayerInfo>),
    /// A question about a project policy. The reply is the choice, or
    /// `None` when pentd is not reachable.
    Policy(Box<PolicyAsk>, PolicyReply),
}

/// The channel of the choice for one question about a project policy.
type PolicyReply = tokio::sync::oneshot::Sender<Option<PolicyChoice>>;

/// The place of one event in the count of the queue. The drop leaves the
/// count, when the task takes the event or when the queue drops it.
struct Queued(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Queued {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// How the task connects again after a lost connection.
struct Reconnect {
    runtime: RuntimeDir,
    socket: PathBuf,
    hold_line: String,
}

/// One run of `pent run` in pentd. The hold ends when the value drops.
#[derive(Debug)]
pub(crate) struct Session {
    commands: mpsc::UnboundedSender<Command>,
    /// The number of events in the queue of the task.
    queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Each verdict that reached the session, also a late one: the verdict
    /// of a question whose access stopped its wait at the deadline.
    verdicts: KeptVerdicts,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Session {
    /// Hold pentd with `hold` from a task, and start pentd when no pentd
    /// answers. The call returns at once: the task connects in the
    /// background. When it cannot reach pentd, each question gets the error
    /// of a refusal.
    ///
    /// # Errors
    /// Returns `DaemonError::Protocol` when the hold cannot be one line.
    pub(crate) fn connect(runtime: &RuntimeDir, hold: Hold) -> Result<Self, DaemonError> {
        let reconnect = Reconnect {
            runtime: runtime.clone(),
            socket: runtime.pentd_socket(),
            hold_line: Message::Hold(hold).encode_line()?,
        };
        Ok(Self::spawn(None, Some(reconnect)))
    }

    /// A session over `stream`, which sent its hold already. A lost
    /// connection ends the session.
    #[cfg(test)]
    pub(crate) fn over_stream(stream: UnixStream) -> Self {
        Self::spawn(Some(stream), None)
    }

    /// Start the task. With no `stream`, the task connects first.
    fn spawn(stream: Option<UnixStream>, reconnect: Option<Reconnect>) -> Self {
        let (commands, inbox) = mpsc::unbounded_channel();
        let verdicts = KeptVerdicts::default();
        let task = tokio::spawn(run(
            stream,
            reconnect,
            inbox,
            std::sync::Arc::clone(&verdicts),
        ));
        Self {
            commands,
            queued: std::sync::Arc::default(),
            verdicts,
            task,
        }
    }

    /// Send `event` to pentd. pentd puts the number of this session in
    /// it. Without pentd the event goes nowhere: the events are for the
    /// human, and the decision of the access does not depend on them.
    /// When [`MAX_QUEUED_EVENTS`] events wait already, the event goes
    /// nowhere too.
    pub(crate) fn send_event(&self, event: Event) {
        use std::sync::atomic::Ordering;
        let before = self.queued.fetch_add(1, Ordering::Relaxed);
        let place = Queued(std::sync::Arc::clone(&self.queued));
        if before >= MAX_QUEUED_EVENTS {
            tracing::debug!("the queue of events is full; an event goes nowhere");
            return;
        }
        if self
            .commands
            .send(Command::Event(Box::new(event), place))
            .is_err()
        {
            tracing::debug!("the session ended; an event goes nowhere");
        }
    }

    /// The number of events in the queue of the task.
    #[cfg(test)]
    fn queued(&self) -> usize {
        self.queued.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Take each verdict that reached the session since the last call, in
    /// the order of arrival. A late verdict is here too, so a later access
    /// gets the answer with no new question.
    pub(crate) fn take_verdicts(&self) -> Vec<Verdict> {
        self.verdicts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain(..)
            .collect()
    }

    /// Wait until each event and each question before this call left for
    /// pentd, at most [`FLUSH_WAIT`]. Call it before the process exits:
    /// the exit ends the task, also with events in its queue.
    pub(crate) async fn flush(&self) {
        let (done, wait) = tokio::sync::oneshot::channel();
        if self.commands.send(Command::Flush(done)).is_err() {
            return;
        }
        if tokio::time::timeout(FLUSH_WAIT, wait).await.is_err() {
            tracing::debug!("the events did not leave for pentd in time");
        }
    }

    /// Send a deny of the agent for the question `id` of this session, and
    /// wait for the reply of pentd, at most [`AGENT_WAIT`]. pentd checks
    /// that the question belongs to this session.
    pub(crate) async fn agent_deny(&self, id: QuestionId) -> AgentOutcome {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.agent(Command::AgentDeny(id, reply), result).await
    }

    /// Send a justification of the agent, as [`Session::agent_deny`] does.
    pub(crate) async fn agent_justify(&self, justification: Justify) -> AgentOutcome {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.agent(Command::Justify(justification, reply), result)
            .await
    }

    async fn agent(
        &self,
        command: Command,
        result: tokio::sync::oneshot::Receiver<AgentOutcome>,
    ) -> AgentOutcome {
        if self.commands.send(command).is_err() {
            return Err(AgentFailure::NoPentd);
        }
        match tokio::time::timeout(AGENT_WAIT, result).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => Err(AgentFailure::NoPentd),
            Err(_) => Err(AgentFailure::NoReply),
        }
    }

    /// Send the layers of the policy of the run to pentd, for
    /// `pent monitor`. Without pentd they go nowhere.
    pub(crate) fn send_layers(&self, layers: Vec<pent_rules::LayerInfo>) {
        if self.commands.send(Command::Layers(layers)).is_err() {
            tracing::debug!("the session ended; the layers go nowhere");
        }
    }

    /// Ask the human about the project policy `ask`, and wait for the
    /// choice with no limit. `None` when pentd is not reachable or the
    /// connection ends first.
    pub(crate) async fn ask_policy(&self, ask: PolicyAsk) -> Option<PolicyChoice> {
        let (reply, choice) = tokio::sync::oneshot::channel();
        self.commands
            .send(Command::Policy(Box::new(ask), reply))
            .ok()?;
        choice.await.ok().flatten()
    }

    /// Ask `ask` and wait for the verdict, at most until its deadline when
    /// it has one.
    pub(crate) async fn ask(&self, ask: Ask) -> Outcome {
        let deadline = ask
            .deadline
            .map(|d| tokio::time::Instant::now() + d.duration());
        let (reply, mut steps) = mpsc::unbounded_channel();
        if self
            .commands
            .send(Command::Ask(Box::new(ask), reply))
            .is_err()
        {
            return Outcome::Unavailable;
        }
        let mut number = None;
        loop {
            let step = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, steps.recv()).await,
                None => Ok(steps.recv().await),
            };
            match step {
                Ok(Some(Step::Numbered(id))) => number = Some(id),
                Ok(Some(Step::Done(Some(verdict)))) => return Outcome::Answered(verdict),
                Ok(Some(Step::Done(None)) | None) => return Outcome::Unavailable,
                Err(_) => return Outcome::Deadline(number),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)] // a test fails on a branch that it must not reach
mod tests;
