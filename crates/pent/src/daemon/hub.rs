//! The shared state of pentd: the queue, the sessions, the watchers and
//! the count of connections and open questions.
//!
//! Each connection has a role, which its first `Hold` decides:
//!
//! | Role | May send | Gets |
//! |---|---|---|
//! | session (`Hold::Run`) | `Ask`, `Event` | `Question` (with its number), `Verdict` |
//! | holder (`Hold::Daemon`, `Hold::Unit`) | as a client | as a client |
//! | client (no hold) | `Answer`, `Watch`, `Questions`, `Denials`, `Forget` | `Verdict` for its answer, the replies, `Rejected` |
//!
//! A session cannot answer, watch, read the questions or the refusals, or
//! forget a rule, so a bug in `pent run` cannot allow its own access or mix
//! the questions of other runs into its own. Only a session sends events,
//! and pentd puts the number of that session in each event. pentd is the
//! only writer of the rules, one write at a time.
//!
//! Each connection has a bounded [`Outbox`]. A client that does not read
//! fills it, and pentd then closes that connection: a lost message would
//! break the order of the numbers, and an unbounded outbox would let a
//! client make pentd grow without a limit. One item of the outbox is a
//! [`Batch`] of encoded lines: a reply with a list (`Questions`, `Denials`,
//! the first questions of `Watch`) and the verdicts of one answer for one
//! connection take one item, so a long list does not fill the outbox.
//! pentd encodes each message one time, and the writer only writes.
//!
//! Each live connection keeps pentd alive, and so does each open question.
//! Thus pentd never stops between the accept of a connection and its first
//! message, and it stays while `pent monitor` is open.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use pent_profile::Class;
use pent_profile::{
    Answer, Decision, EventsDropped, Forget, Forgotten, Hold, Message, QuestionId, RejectReason,
    Rejected, Rule, RuleKey, Scope, SessionId, SessionInfo, Skip, Source, Target, Verdict,
};

use super::classes::Classes;
use pent_settings::RuleStore;
use tokio::sync::{mpsc, watch, Notify};

use super::denials::Denials;
use super::queue::{Plan, Queue};
use super::random;

/// How many messages wait for one connection before pentd closes it.
pub(crate) const OUTBOX_LEN: usize = 256;

/// How often pentd sends the new events to the watchers.
pub(crate) const FLUSH_EVERY: std::time::Duration = std::time::Duration::from_millis(200);

/// The free places that an outbox keeps for the questions and the verdicts.
/// pentd sends a batch of events only to an outbox with more free places,
/// so the events never close a connection.
const EVENT_RESERVE: usize = 64;

/// The most events that wait for the next flush. Above it, pentd counts the
/// events as dropped for each watcher.
const MAX_PENDING: usize = 4096;

/// One or more encoded lines, each with its `\n`, for one write.
#[derive(Debug, Clone, Default)]
pub(crate) struct Batch(String);

impl Batch {
    /// Encode `message` and add its line. A message that cannot be one line
    /// is not added: the hub checks the length of each question before it
    /// queues it, so this does not break the order of the numbers.
    fn push(&mut self, message: &Message) {
        match message.encode_line() {
            Ok(line) => self.0.push_str(&line),
            Err(e) => tracing::warn!("pentd cannot encode a message: {e}"),
        }
    }

    /// A batch of one message.
    fn of(message: &Message) -> Self {
        let mut batch = Self::default();
        batch.push(message);
        batch
    }

    /// Return true if the batch has no line.
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The text of the lines.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// The messages to one connection. When the client does not read and the
/// outbox is full, the outbox asks the connection to close.
#[derive(Debug, Clone)]
pub(crate) struct Outbox {
    tx: mpsc::Sender<Batch>,
    close: Arc<Notify>,
}

impl Outbox {
    /// A new outbox, the receiver for the writer of the connection, and the
    /// signal to close the connection.
    pub(crate) fn new() -> (Self, mpsc::Receiver<Batch>, Arc<Notify>) {
        let (tx, rx) = mpsc::channel(OUTBOX_LEN);
        let close = Arc::new(Notify::new());
        (
            Self {
                tx,
                close: Arc::clone(&close),
            },
            rx,
            close,
        )
    }

    /// Send `batch`. Returns false when the connection is gone or full;
    /// a full connection gets the signal to close. An empty batch is not
    /// sent.
    fn send(&self, batch: Batch) -> bool {
        if batch.is_empty() {
            return true;
        }
        match self.tx.try_send(batch) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.close.notify_one();
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Send `batch` only when the outbox keeps more than `reserve` free
    /// places. Returns false when pentd did not send it. A full outbox does
    /// not close the connection here: the caller counts what it dropped.
    fn send_spare(&self, batch: Batch, reserve: usize) -> bool {
        if self.tx.capacity() <= reserve {
            return false;
        }
        self.tx.try_send(batch).is_ok()
    }

    /// Return true if `self` and `other` reach the same connection.
    fn same(&self, other: &Self) -> bool {
        self.tx.same_channel(&other.tx)
    }
}

/// A connection that watches, and the events that it did not get.
#[derive(Debug)]
struct Watcher {
    outbox: Outbox,
    /// The events that pentd dropped for this watcher since its last batch
    /// of events.
    dropped: u64,
}

impl Watcher {
    /// Send `batch`, as [`Outbox::send`].
    fn send(&self, batch: Batch) -> bool {
        self.outbox.send(batch)
    }

    /// Return true if this watcher is the connection of `outbox`.
    fn same(&self, outbox: &Outbox) -> bool {
        self.outbox.same(outbox)
    }
}

/// What keeps pentd alive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Activity {
    /// The live connections.
    pub(crate) connections: usize,
    /// The open questions. A question of an ended session keeps pentd
    /// alive, so a late answer can still become a rule.
    pub(crate) questions: usize,
    /// The count of connections since the start. The `watch` channel can
    /// merge an open and a close into one change; this count still shows
    /// that a connection came.
    pub(crate) opened: u64,
}

impl Activity {
    /// Return true when nothing keeps pentd alive.
    pub(crate) const fn is_idle(self) -> bool {
        self.connections == 0 && self.questions == 0
    }
}

/// The state behind the lock.
struct State {
    queue: Queue,
    denials: Denials,
    sessions: HashMap<SessionId, Outbox>,
    watchers: Vec<Watcher>,
    /// The events for the watchers since the last flush.
    /// The encoded line of each event.
    pending: Vec<String>,
    /// The events above [`MAX_PENDING`] since the last flush.
    pending_lost: u64,
    /// The proposals of the judge that wait for the human, with the
    /// connection of the session that waits for them.
    proposals: HashMap<pent_profile::ProposalId, (pent_profile::Proposal, Outbox)>,
    /// The deadline timer of each open proposal. A proposal that closes in
    /// another way stops its timer ([`State::take_proposal`]).
    proposal_timers: HashMap<pent_profile::ProposalId, tokio::task::AbortHandle>,
    /// The grants that the judge gave each session in the mode `auto`. Only
    /// these can become rules at the end of the run.
    predicted: HashMap<SessionId, Vec<Target>>,
}

impl State {
    /// Remove the open proposal `id`, and stop its deadline timer.
    fn take_proposal(
        &mut self,
        id: pent_profile::ProposalId,
    ) -> Option<(pent_profile::Proposal, Outbox)> {
        if let Some(timer) = self.proposal_timers.remove(&id) {
            timer.abort();
        }
        self.proposals.remove(&id)
    }

    /// Return true if `outbox` is a watcher.
    fn watches(&self, outbox: &Outbox) -> bool {
        self.watchers.iter().any(|w| w.same(outbox))
    }
}

/// The shared state of pentd.
pub(crate) struct Hub {
    state: Mutex<State>,
    activity: watch::Sender<Activity>,
    rules: Option<RuleStore>,
    /// The classes of the user. pentd computes the class and the menu of
    /// each question itself, so a faulty session cannot make a sensitive
    /// access look normal or offer a wide target for it.
    classes: Option<Classes>,
    /// One answer at a time from the queue to the rule file, so the file
    /// gets the answers in the order of the queue.
    writes: tokio::sync::Mutex<()>,
    /// The count of new questions, for the notification hook.
    new_questions: watch::Sender<u64>,
    /// The judge, when the settings name one.
    judge: std::sync::OnceLock<JudgeHandle>,
    /// The places for a call to the judge: a burst of questions waits
    /// here, and does not open a connection to the server for each one.
    judge_slots: tokio::sync::Semaphore,
}

/// The longest wait of a run for the answer to its proposal: the longest
/// deadline of a question. Then the run starts with no grant.
pub(crate) const PROPOSAL_DEADLINE: std::time::Duration = pent_profile::MAX_DEADLINE;

/// The most calls to the judge at one time. A llama.cpp server answers few
/// requests at one time; the others only wait at the server.
pub(crate) const JUDGE_CALLS: usize = 2;

/// The judge of pentd and its mode.
pub(crate) struct JudgeHandle {
    /// The model, or a fake one in the tests.
    pub(crate) advisor: Arc<dyn crate::judge::Advisor>,
    /// What the judge may do.
    pub(crate) mode: pent_settings::JudgeMode,
}

/// The role of one connection.
#[derive(Debug)]
pub(crate) enum Role {
    /// No message yet.
    Client,
    /// A client that sent a message other than a hold first. It may not
    /// hold any more: a hold is only the first message, so a watcher never
    /// becomes a session.
    Plain,
    /// A holder that is not a session.
    Holder,
    /// A run of `pent run`.
    Session {
        /// The number that pentd gave the session.
        id: SessionId,
        /// The key of the run.
        key: RuleKey,
    },
}

/// One live connection. The count goes down when the value drops, also
/// when the task of the connection ends with an error.
pub(crate) struct ConnectionGuard(Arc<Hub>);

impl std::fmt::Debug for ConnectionGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectionGuard")
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0
            .activity
            .send_modify(|a| a.connections = a.connections.saturating_sub(1));
    }
}

impl Hub {
    /// Give the hub the judge, and ask it about each open question that
    /// came before. A second judge changes nothing. Call it inside the
    /// runtime of pentd.
    pub(crate) fn set_judge(self: &Arc<Self>, judge: JudgeHandle) {
        if self.judge.set(judge).is_err() {
            tracing::debug!("pentd has a judge already");
            return;
        }
        type Waiting = (
            pent_profile::Question,
            Vec<String>,
            Option<pent_profile::AgentReason>,
        );
        let waiting: Vec<Waiting> = {
            let state = self.lock();
            let advised: std::collections::HashSet<QuestionId> =
                state.queue.advices().map(|a| a.id).collect();
            let mut reasons: HashMap<QuestionId, pent_profile::AgentReason> =
                state.queue.skips().map(|s| (s.id, s.reason)).collect();
            state
                .queue
                .open()
                .filter(|q| !advised.contains(&q.id))
                .map(|q| {
                    let command = state
                        .denials
                        .info(q.ask.session)
                        .map(|info| info.command)
                        .unwrap_or_default();
                    (q.clone(), command, reasons.remove(&q.id))
                })
                .collect()
        };
        // A question with a skip of the agent keeps its reason, so the
        // judge reads it, as after a skip (see `skip`).
        for (question, command, reason) in waiting {
            self.consult(question, command, reason);
        }
    }

    /// A new hub. `rules` is `None` when pent cannot find the rule files;
    /// then an answer with the scope `remember` holds only for this run.
    /// `classes` is `None` when pent does not know the home directory; then
    /// pentd refuses each question with `NoAnswer`.
    pub(crate) fn new(rules: Option<RuleStore>, classes: Option<Classes>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                queue: Queue::default(),
                denials: Denials::default(),
                sessions: HashMap::new(),
                watchers: Vec::new(),
                pending: Vec::new(),
                pending_lost: 0,
                proposals: HashMap::new(),
                proposal_timers: HashMap::new(),
                predicted: HashMap::new(),
            }),
            activity: watch::Sender::new(Activity::default()),
            rules,
            classes,
            writes: tokio::sync::Mutex::new(()),
            new_questions: watch::Sender::new(0),
            judge: std::sync::OnceLock::new(),
            judge_slots: tokio::sync::Semaphore::new(JUDGE_CALLS),
        })
    }

    /// Watch the activity.
    pub(crate) fn subscribe(&self) -> watch::Receiver<Activity> {
        self.activity.subscribe()
    }

    /// Count a new connection until the guard drops. The accept loop takes
    /// the guard before it starts the task of the connection.
    pub(crate) fn connection(self: &Arc<Self>) -> ConnectionGuard {
        self.activity.send_modify(|a| {
            a.connections = a.connections.saturating_add(1);
            a.opened = a.opened.wrapping_add(1);
        });
        ConnectionGuard(Arc::clone(self))
    }

    /// Watch the count of new questions. The receiver sees a change for
    /// each question since its last look.
    pub(crate) fn watch_new_questions(&self) -> watch::Receiver<u64> {
        self.new_questions.subscribe()
    }

    /// The number of open questions.
    pub(crate) fn open_questions(&self) -> usize {
        self.lock().queue.len()
    }

    /// The lock of the state. A panic in another task cannot leave the
    /// state half changed (each change is one call), so pentd takes the
    /// state also from a poisoned lock.
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish the number of open questions.
    fn publish(&self, state: &State) {
        let questions = state.queue.len();
        self.activity.send_if_modified(|a| {
            let changed = a.questions != questions;
            a.questions = questions;
            changed
        });
    }

    /// Handle `message` from a connection with the role `role`, which
    /// `outbox` reaches.
    pub(crate) async fn handle(
        self: &Arc<Self>,
        role: &mut Role,
        outbox: &Outbox,
        message: Message,
    ) {
        if matches!(role, Role::Client) && !matches!(message, Message::Hold(_)) {
            *role = Role::Plain;
        }
        match message {
            Message::Hold(hold) => self.hold(role, outbox, hold),
            Message::Ask(ask) => {
                let Role::Session { id, key } = role else {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                };
                self.ask(*id, key, outbox, ask);
            }
            Message::Answer(answer) => {
                if matches!(role, Role::Session { .. }) {
                    reject(outbox, Some(answer.id), RejectReason::NotPermitted);
                    return;
                }
                self.answer(outbox, &answer).await;
            }
            Message::Event(event) => {
                let Role::Session { id, .. } = role else {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                };
                let mut state = self.lock();
                if let Some(line) = state.denials.record(*id, event) {
                    if state.watchers.is_empty() {
                        // Nobody watches: the log of the session keeps it.
                    } else if state.pending.len() < MAX_PENDING {
                        state.pending.push(line);
                    } else {
                        state.pending_lost = state.pending_lost.saturating_add(1);
                    }
                }
            }
            Message::Questions => {
                if matches!(role, Role::Session { .. }) {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                }
                let mut batch = Batch::default();
                let state = self.lock();
                for question in state.queue.open() {
                    batch.push(&Message::Question(question.clone()));
                }
                for skip in state.queue.skips() {
                    batch.push(&Message::Skip(skip));
                }
                for advice in state.queue.advices() {
                    batch.push(&Message::Advice(advice.clone()));
                }
                for (proposal, _) in state.proposals.values() {
                    batch.push(&Message::Proposal(proposal.clone()));
                }
                drop(state);
                batch.push(&Message::End);
                outbox.send(batch);
            }
            Message::Denials(session) => {
                if matches!(role, Role::Session { .. }) {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                }
                let Some(denials) = self.lock().denials.list(session) else {
                    reject(outbox, None, RejectReason::UnknownSession);
                    return;
                };
                let mut batch = Batch::default();
                for denial in denials {
                    batch.push(&Message::Denial(denial));
                }
                batch.push(&Message::End);
                outbox.send(batch);
            }
            Message::Forget(forget) => {
                if matches!(role, Role::Session { .. }) {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                }
                self.forget(outbox, forget).await;
            }
            Message::Watch => {
                if matches!(role, Role::Session { .. }) {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                }
                let mut state = self.lock();
                // A second `Watch` changes nothing: one connection is one
                // watcher, so it gets each message one time.
                if state.watches(outbox) {
                    return;
                }
                // The other watchers get the waiting events first, so the new
                // watcher gets them only in the recent events below.
                flush(&mut state);
                let mut batch = Batch::default();
                for info in state.denials.sessions() {
                    batch.push(&Message::Session(info));
                }
                for question in state.queue.open() {
                    batch.push(&Message::Question(question.clone()));
                }
                for skip in state.queue.skips() {
                    batch.push(&Message::Skip(skip));
                }
                for advice in state.queue.advices() {
                    batch.push(&Message::Advice(advice.clone()));
                }
                for (proposal, _) in state.proposals.values() {
                    batch.push(&Message::Proposal(proposal.clone()));
                }
                for event in state.denials.recent() {
                    batch.push(&Message::Event(event));
                }
                if outbox.send(batch) {
                    state.watchers.push(Watcher {
                        outbox: outbox.clone(),
                        dropped: 0,
                    });
                }
            }
            Message::Predict(predict) => {
                let Role::Session { id, key } = role else {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                };
                self.predict(*id, key, outbox, predict);
            }
            Message::Accept(accept) => {
                if matches!(role, Role::Session { .. }) {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                }
                self.accept(outbox, accept).await;
            }
            Message::Used(used) => {
                let Role::Session { id, key } = role else {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                };
                self.used(*id, key, used).await;
            }
            Message::AgentDeny(id) => {
                let Role::Session { id: session, .. } = role else {
                    reject(outbox, Some(id), RejectReason::NotPermitted);
                    return;
                };
                self.agent_deny(*session, outbox, id).await;
            }
            Message::Skip(skip) => {
                let Role::Session { id: session, .. } = role else {
                    reject(outbox, Some(skip.id), RejectReason::NotPermitted);
                    return;
                };
                self.skip(*session, outbox, skip);
            }
            other => tracing::debug!("pentd does not take {other:?} from a client"),
        }
    }

    /// Take the hold of a connection. Only the first message may hold; a
    /// later hold gets `NotPermitted`.
    fn hold(&self, role: &mut Role, outbox: &Outbox, hold: Hold) {
        if !matches!(role, Role::Client) {
            reject(outbox, None, RejectReason::NotPermitted);
            return;
        }
        *role = match hold {
            Hold::Run { key, command } => {
                let mut state = self.lock();
                // A code that no live session and no list of refusals has.
                let id = SessionId(random::fresh(|v| {
                    let id = SessionId(v);
                    state.sessions.contains_key(&id) || state.denials.knows(id)
                }));
                state.sessions.insert(id, outbox.clone());
                state.denials.start(id, key.clone(), command);
                if let Some(info) = state.denials.info(id) {
                    broadcast(&mut state.watchers, &Batch::of(&Message::Session(info)));
                }
                Role::Session { id, key }
            }
            Hold::Daemon | Hold::Unit => Role::Holder,
        };
    }

    /// Queue the question `ask` of the session `session`. pentd replaces
    /// the class and the menu of the ask with its own. An access in the pent
    /// class gets `NoAnswer`: nobody answers it.
    fn ask(
        self: &Arc<Self>,
        session: SessionId,
        key: &RuleKey,
        outbox: &Outbox,
        mut ask: pent_profile::Ask,
    ) {
        let Some(classes) = &self.classes else {
            reject(outbox, None, RejectReason::NoAnswer);
            return;
        };
        (ask.class, ask.menu) = classes.decide(&ask.request);
        if ask.class == Class::Pent {
            reject(outbox, None, RejectReason::NoAnswer);
            return;
        }
        let mut state = self.lock();
        let (question, new) = match state.queue.ask(session, key, ask) {
            Ok(asked) => asked,
            Err(reason) => {
                reject(outbox, None, reason);
                return;
            }
        };
        let id = question.id;
        let consult = new.then(|| question.clone());
        // pentd adds the number and the key, so a question can be too long
        // for one line where its ask was not. The session then gets a
        // refusal in its place, and the order of the numbers stays true.
        let Ok(line) = Message::Question(question).encode_line() else {
            if new {
                state.queue.remove(id);
            }
            reject(outbox, None, RejectReason::TooLong);
            self.publish(&state);
            return;
        };
        let batch = Batch(line);
        outbox.send(batch.clone());
        if new {
            broadcast(&mut state.watchers, &batch);
            self.new_questions.send_modify(|n| *n = n.wrapping_add(1));
        }
        let command = state
            .denials
            .info(session)
            .map(|info| info.command)
            .unwrap_or_default();
        self.publish(&state);
        drop(state);
        if let Some(question) = consult {
            self.consult(question, command, None);
        }
    }

    /// Ask the judge about the new question `question`, in a blocking
    /// thread, and take its answer (see [`Hub::advised`]). Without a judge
    /// nothing happens: the question waits for the human.
    fn consult(
        self: &Arc<Self>,
        question: pent_profile::Question,
        command: Vec<String>,
        reason: Option<pent_profile::AgentReason>,
    ) {
        let Some(judge) = self.judge.get() else {
            return;
        };
        let Some(ticket) = self.lock().queue.begin_consult(question.id) else {
            return;
        };
        let advisor = Arc::clone(&judge.advisor);
        let mode = judge.mode;
        let store = self.rules.clone();
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(_slot) = hub.judge_slots.acquire().await else {
                return;
            };
            // The question can close, or get a newer consult, while this one
            // waits for a place: then the judge has nothing to do.
            if !hub.lock().queue.is_consult(question.id, ticket) {
                return;
            }
            let asked = question.clone();
            let answer = tokio::task::spawn_blocking(move || {
                let ask = &asked.ask;
                let rules = store
                    .and_then(|s| s.load(&ask.key).ok())
                    .map(|set| set.rules)
                    .unwrap_or_default();
                let case = crate::judge::advice::Case {
                    key: &ask.key,
                    command: &command,
                    program: &ask.program,
                    request: &ask.request,
                    class: ask.class,
                    menu: &ask.menu,
                    rules: &rules,
                    reason: reason.as_ref(),
                };
                advisor.advise(&case, mode)
            })
            .await;
            match answer {
                Ok(Ok(answer)) => hub.advised(&question, answer, mode, ticket).await,
                Ok(Err(e)) => tracing::warn!("question {}: {e}", question.id),
                Err(e) => tracing::error!("question {}: the judge failed: {e}", question.id),
            }
        });
    }

    /// Take the answer of the judge for `question`: each watcher gets the
    /// advice, and the open question keeps it. In the mode `auto`, for a
    /// normal access and a choice `allow` or `deny`, the answer also
    /// decides, with the scope `remember` and the source `model`. A
    /// sensitive access gets only the advice, in each mode.
    pub(crate) async fn advised(
        self: &Arc<Self>,
        question: &pent_profile::Question,
        answer: crate::judge::advice::Answer,
        mode: pent_settings::JudgeMode,
        ticket: u32,
    ) {
        let advice = pent_profile::Advice {
            id: question.id,
            choice: answer.choice,
            width: pent_profile::MenuIndex(answer.width),
            reason: answer.reason,
        };
        {
            let mut state = self.lock();
            if !state.queue.set_advice(&advice, ticket) {
                // A human answered first, or a newer consult runs.
                return;
            }
            broadcast(
                &mut state.watchers,
                &Batch::of(&Message::Advice(advice.clone())),
            );
        }
        let decision = match advice.choice {
            pent_profile::Choice::Allow => pent_profile::Decision::Allow,
            pent_profile::Choice::Deny => pent_profile::Decision::Deny,
            pent_profile::Choice::Skip => return,
        };
        if mode != pent_settings::JudgeMode::Auto || question.ask.class != Class::Normal {
            return;
        }
        let _write = self.writes.lock().await;
        let plan = match self
            .lock()
            .queue
            .check_model(question.id, decision, advice.width)
        {
            Ok(plan) => plan,
            Err(reason) => {
                tracing::debug!(
                    "question {}: the judge cannot answer: {reason}",
                    question.id
                );
                return;
            }
        };
        self.apply(None, plan, Answerer::Judge).await;
    }

    /// Check `answer`, write the rule, then resolve the questions and send
    /// each verdict.
    ///
    /// One answer at a time takes this path, so the rule file gets the
    /// answers in the order of the queue. pentd resolves the questions only
    /// after the write: when the write fails, the answer holds only for the
    /// run of the question, as an answer with the scope `run` does, and the
    /// client that answered gets `RuleNotKept` before the verdicts. A
    /// question that came during the write is resolved too. When the
    /// answered question went during the write, see [`answer_end`].
    ///
    /// Each connection gets the verdicts of one answer as one batch, so a
    /// wide answer that resolves many questions does not fill an outbox.
    async fn answer(&self, outbox: &Outbox, answer: &Answer) {
        let _write = self.writes.lock().await;
        let plan = match self.lock().queue.check(answer) {
            Ok(plan) => plan,
            Err(reason) => {
                reject(outbox, Some(answer.id), reason);
                return;
            }
        };
        self.apply(Some(outbox), plan, Answerer::Client).await;
    }

    /// The deny of the agent of `session` for its question `id`
    /// ([`super::queue::Queue::check_agent_deny`]). The session gets the
    /// verdict as the session of the question; a refusal goes to it with
    /// the number. The deny has the scope `run` and writes no rule, so it
    /// does not wait for `writes`: a slow write of another answer must not
    /// make the agent wait past its time.
    async fn agent_deny(&self, session: SessionId, outbox: &Outbox, id: QuestionId) {
        let plan = match self.lock().queue.check_agent_deny(session, id) {
            Ok(plan) => plan,
            Err(reason) => {
                reject(outbox, Some(id), reason);
                return;
            }
        };
        self.apply(Some(outbox), plan, Answerer::Session).await;
    }

    /// Keep the reason of a skip of the agent of `session`, and send the
    /// skip to the session and to each watcher.
    fn skip(self: &Arc<Self>, session: SessionId, outbox: &Outbox, skip: Skip) {
        let mut state = self.lock();
        if let Err(reason) = state.queue.skip(session, &skip) {
            reject(outbox, Some(skip.id), reason);
            return;
        }
        let batch = Batch::of(&Message::Skip(skip.clone()));
        outbox.send(batch.clone());
        broadcast(&mut state.watchers, &batch);
        // In the mode `recommend` the judge reads the reason of the agent
        // and gives its advice again. In the mode `auto` the judge does not
        // read the reason, which can steer it to allow: a consult that
        // still runs or waits for a place can decide, as without the skip.
        let recommends = self
            .judge
            .get()
            .is_some_and(|j| j.mode == pent_settings::JudgeMode::Recommend);
        let question = state.queue.question(skip.id).cloned();
        let command = state
            .denials
            .info(session)
            .map(|info| info.command)
            .unwrap_or_default();
        drop(state);
        if let (true, Some(question)) = (recommends, question) {
            self.consult(question, command, Some(skip.reason));
        }
    }

    /// Resolve the checked answer `plan`, write its rule for `remember`,
    /// and send the verdicts. The caller holds `writes` when the scope is
    /// `remember`.
    async fn apply(&self, outbox: Option<&Outbox>, plan: Plan, answerer: Answerer) {
        let answer_id = plan.id;
        let scope = match plan.scope {
            Scope::Remember if self.write_rule(&plan).await => Scope::Remember,
            Scope::Remember | Scope::Run => Scope::Run,
        };
        let mut state = self.lock();
        let verdicts = state.queue.resolve(&plan, scope);
        self.publish(&state);
        let mut to_answerer = Batch::default();
        match answer_end(plan.id, &verdicts, plan.scope, scope) {
            AnswerEnd::Verdicts => {}
            AnswerEnd::NotKept => to_answerer.push(&rejected(answer_id, RejectReason::RuleNotKept)),
            AnswerEnd::Gone => {
                to_answerer.push(&rejected(answer_id, RejectReason::UnknownQuestion))
            }
            AnswerEnd::GoneButKept => to_answerer.push(&Message::Verdict(plan.verdict(scope))),
        }
        let mut to_sessions: HashMap<SessionId, Batch> = HashMap::new();
        let mut to_watchers = Batch::default();
        for (session, verdict) in verdicts {
            let message = Message::Verdict(verdict);
            let line = Batch::of(&message);
            to_sessions.entry(session).or_default().0.push_str(&line.0);
            to_watchers.0.push_str(&line.0);
        }
        for (session, batch) in to_sessions {
            if let Some(target) = state.sessions.get(&session) {
                target.send(batch);
            }
        }
        // A watcher gets the verdicts with the other watchers, and a
        // session gets them as the session of its question; one copy is
        // enough.
        if outbox.is_some_and(|o| answerer == Answerer::Client && !state.watches(o)) {
            to_answerer.0.push_str(&to_watchers.0);
        }
        // The answerer gets its batch first: when it watches, its
        // `RuleNotKept` must come before the verdicts of the broadcast.
        if let Some(outbox) = outbox {
            outbox.send(to_answerer);
        }
        broadcast(&mut state.watchers, &to_watchers);
    }

    /// Remove the rules of `forget` from the rule file of its key, and send
    /// the count. One write at a time takes this path, as for an answer.
    async fn forget(&self, outbox: &Outbox, forget: Forget) {
        let _write = self.writes.lock().await;
        let Some(store) = self.rules.clone() else {
            tracing::warn!("pentd cannot find the rule files; nothing to forget");
            reject(outbox, None, RejectReason::RulesNotWritten);
            return;
        };
        let Forget { key, target } = forget;
        let file_key = key.clone();
        // The store removes the file when no rule is left, and it creates
        // no file for a key with no rule.
        let write = tokio::task::spawn_blocking(move || store.forget(&file_key, target.as_ref()));
        match write.await {
            Ok(Ok(count)) => send(
                outbox,
                &Message::Forgotten(Forgotten {
                    key,
                    count: u32::try_from(count).unwrap_or(u32::MAX),
                }),
            ),
            Ok(Err(e)) => {
                tracing::warn!("pentd cannot change the rules of {key}: {e}");
                reject(outbox, None, RejectReason::RulesNotWritten);
            }
            Err(e) => {
                tracing::warn!("the change of the rules of {key} failed: {e}");
                reject(outbox, None, RejectReason::RulesNotWritten);
            }
        }
    }

    /// Write the rule of `plan` in the rule file of its key, outside the
    /// threads of the runtime. A rule for the same target takes the place of
    /// the old one. Returns true when the rule is in the file.
    async fn write_rule(&self, plan: &Plan) -> bool {
        self.write_rules(&plan.key, vec![plan.rule()]).await
    }

    /// Write `rules` into the rule file of `key`, in one update. A rule
    /// replaces a rule of the same target. The caller holds `writes`.
    async fn write_rules(&self, key: &RuleKey, rules: Vec<Rule>) -> bool {
        let Some(store) = self.rules.clone() else {
            tracing::warn!("pentd cannot find the rule files; the answer is not kept");
            return false;
        };
        let file_key = key.clone();
        let write = tokio::task::spawn_blocking(move || {
            store.update(&file_key, |set| {
                for rule in rules {
                    set.rules.retain(|r| r.target != rule.target);
                    set.rules.push(rule);
                }
            })
        });
        match write.await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                tracing::warn!("pentd cannot write the rules of {key}: {e}");
                false
            }
            Err(e) => {
                tracing::warn!("the write of the rules of {key} failed: {e}");
                false
            }
        }
    }

    /// The prediction of the judge before a run (`docs/design/pent.md`,
    /// section 8.4). Without a judge, or when the key has rules already, the
    /// session gets no grant at once. Else the judge predicts in a blocking
    /// thread, and [`Hub::screen`] drops each target that is too wide. In
    /// the mode `auto` the session gets the targets as grants; in the mode
    /// `recommend` each watcher gets one proposal, and the session waits
    /// for the answer of the human ([`Hub::accept`]).
    fn predict(
        self: &Arc<Self>,
        session: SessionId,
        key: &RuleKey,
        outbox: &Outbox,
        predict: pent_profile::Predict,
    ) {
        let none = || {
            Batch::of(&Message::Granted(pent_profile::Granted {
                targets: Vec::new(),
                source: None,
            }))
        };
        let Some(judge) = self.judge.get() else {
            outbox.send(none());
            return;
        };
        let advisor = Arc::clone(&judge.advisor);
        let mode = judge.mode;
        let store = self.rules.clone();
        let hub = Arc::clone(self);
        let session_box = outbox.clone();
        let key = key.clone();
        let command = self
            .lock()
            .denials
            .info(session)
            .map(|info| info.command)
            .unwrap_or_default();
        let names: Vec<String> = predict
            .names
            .into_iter()
            .take(pent_profile::MAX_PREDICT_NAMES)
            .filter(|n| n.len() <= pent_profile::MAX_PREDICT_NAME)
            .collect();
        tokio::spawn(async move {
            let ask_key = key.clone();
            let ask_command = command.clone();
            let rules_key = key.clone();
            let known = tokio::task::spawn_blocking(move || {
                store
                    .and_then(|s| s.load(&rules_key).ok())
                    .is_some_and(|set| !set.rules.is_empty())
            })
            .await
            .unwrap_or(false);
            if known {
                // The rules of the key hold what earlier runs needed, and
                // a known program starts at once, with no wait for a place.
                session_box.send(none());
                return;
            }
            // A prediction takes a place as an advice does (JUDGE_CALLS).
            let Ok(_slot) = hub.judge_slots.acquire().await else {
                session_box.send(none());
                return;
            };
            let predicted = tokio::task::spawn_blocking(move || {
                let home = dirs::home_dir();
                advisor.predict(&crate::judge::advice::Prediction {
                    key: &ask_key,
                    command: &ask_command,
                    names: &names,
                    home: home.as_deref(),
                })
            })
            .await;
            let targets = match predicted {
                Ok(Ok(targets)) => hub.screen(targets, mode),
                Ok(Err(e)) => {
                    tracing::warn!("the prediction of {key}: {e}");
                    Vec::new()
                }
                Err(e) => {
                    tracing::error!("the prediction of {key} failed: {e}");
                    Vec::new()
                }
            };
            if targets.is_empty() {
                session_box.send(none());
                return;
            }
            let mut state = hub.lock();
            if !state.sessions.contains_key(&session) {
                return;
            }
            match mode {
                pent_settings::JudgeMode::Auto => {
                    let grants: Vec<Target> = targets.into_iter().map(|p| p.target).collect();
                    state.predicted.insert(session, grants.clone());
                    session_box.send(Batch::of(&Message::Granted(pent_profile::Granted {
                        targets: grants,
                        source: Some(Source::Model),
                    })));
                }
                pent_settings::JudgeMode::Recommend => {
                    let id = pent_profile::ProposalId(random::fresh(|v| {
                        state.proposals.contains_key(&pent_profile::ProposalId(v))
                    }));
                    let proposal = pent_profile::Proposal {
                        id,
                        session,
                        key,
                        command,
                        targets,
                    };
                    let batch = Batch::of(&Message::Proposal(proposal.clone()));
                    session_box.send(batch.clone());
                    broadcast(&mut state.watchers, &batch);
                    state.proposals.insert(id, (proposal, session_box));
                    hub.new_questions.send_modify(|n| *n = n.wrapping_add(1));
                    // With no answer in time, the run starts with no grant.
                    // The timer holds no strong reference to the hub.
                    let expiring = Arc::downgrade(&hub);
                    let timer = tokio::spawn(async move {
                        tokio::time::sleep(PROPOSAL_DEADLINE).await;
                        if let Some(hub) = expiring.upgrade() {
                            hub.expire_proposal(id);
                        }
                    });
                    state.proposal_timers.insert(id, timer.abort_handle());
                }
            }
        });
    }

    /// The predicted targets that may reach a run or a human. Pent drops a
    /// target in the pent class, and a subtree of `/`, of a directory
    /// directly below `/` or of the home directory: no command needs such a
    /// grant, and a small model writes them. In the mode `auto` it also
    /// drops a sensitive target and a subtree that holds a sensitive place:
    /// only the human answers for them, during the run. A prediction names
    /// only files and domains, so a Unix socket or a port goes in each
    /// mode.
    fn screen(
        &self,
        targets: Vec<pent_profile::ProposedTarget>,
        mode: pent_settings::JudgeMode,
    ) -> Vec<pent_profile::ProposedTarget> {
        let Some(classes) = &self.classes else {
            return Vec::new();
        };
        targets
            .into_iter()
            .filter(|p| {
                let (kind, width) = match &p.target {
                    pent_profile::Target::File { kind, width } => (kind, width),
                    pent_profile::Target::Domain(_) => return true,
                    pent_profile::Target::UnixSocket(_) | pent_profile::Target::Localhost(_) => {
                        return false
                    }
                };
                let (pent_profile::PathWidth::Exact(base) | pent_profile::PathWidth::Subtree(base)) =
                    width;
                let path = base.as_path();
                let request = pent_profile::Request::File {
                    kind: *kind,
                    path: base.clone(),
                };
                let class = classes.decide(&request).0;
                if class == Class::Pent {
                    return false;
                }
                if let pent_profile::PathWidth::Subtree(_) = width {
                    let too_wide = path.parent().is_none_or(|p| p == std::path::Path::new("/"))
                        || classes.is_home(path);
                    if too_wide {
                        return false;
                    }
                    if mode == pent_settings::JudgeMode::Auto
                        && classes.subtree_holds_guard(path, *kind)
                    {
                        return false;
                    }
                }
                mode != pent_settings::JudgeMode::Auto || class == Class::Normal
            })
            .collect()
    }

    /// The answer of the human to a proposal: the accepted targets become
    /// grants of the run, and rules for the scope `remember` (with the
    /// source `human`, who accepted them). An empty list rejects. The
    /// session gets its grants, and each watcher and the answerer learn
    /// that the proposal is closed.
    async fn accept(&self, outbox: &Outbox, accept: pent_profile::Accept) {
        let _write = self.writes.lock().await;
        let Some((proposal, session_box)) = self.lock().take_proposal(accept.id) else {
            reject(outbox, None, RejectReason::UnknownQuestion);
            return;
        };
        let mut targets: Vec<Target> = Vec::new();
        for place in &accept.accepted {
            let Some(p) = proposal.targets.get(usize::from(place.0)) else {
                // The proposal stays closed; a wrong place refuses all.
                reject(outbox, None, RejectReason::BadWidth);
                session_box.send(Batch::of(&Message::Granted(pent_profile::Granted {
                    targets: Vec::new(),
                    source: Some(Source::Human),
                })));
                self.close_proposal(outbox, accept.id);
                return;
            };
            if !targets.contains(&p.target) {
                targets.push(p.target.clone());
            }
        }
        if accept.scope == Scope::Remember && !targets.is_empty() {
            let rules = targets
                .iter()
                .map(|t| Rule {
                    target: t.clone(),
                    decision: Decision::Allow,
                    source: Source::Human,
                    created: std::time::SystemTime::now(),
                })
                .collect();
            if !self.write_rules(&proposal.key, rules).await {
                reject(outbox, None, RejectReason::RuleNotKept);
            }
        }
        session_box.send(Batch::of(&Message::Granted(pent_profile::Granted {
            targets,
            source: Some(Source::Human),
        })));
        self.close_proposal(outbox, accept.id);
    }

    /// Close the proposal `id` when nobody answered it in
    /// [`PROPOSAL_DEADLINE`]: the session gets no grant and starts, and
    /// each watcher learns that the proposal is closed.
    fn expire_proposal(&self, id: pent_profile::ProposalId) {
        let mut state = self.lock();
        // The caller is the timer of this proposal: to stop it changes
        // nothing, because it ends here.
        let Some((_, session_box)) = state.take_proposal(id) else {
            return;
        };
        tracing::info!("proposal {id}: no answer in time; the run starts with no grant");
        // Nobody chose: the source is empty.
        session_box.send(Batch::of(&Message::Granted(pent_profile::Granted {
            targets: Vec::new(),
            source: None,
        })));
        broadcast(&mut state.watchers, &Batch::of(&Message::ProposalDone(id)));
    }

    /// Tell each watcher and `outbox` that the proposal `id` is closed.
    fn close_proposal(&self, outbox: &Outbox, id: pent_profile::ProposalId) {
        let batch = Batch::of(&Message::ProposalDone(id));
        let mut state = self.lock();
        if !state.watches(outbox) {
            outbox.send(batch.clone());
        }
        broadcast(&mut state.watchers, &batch);
    }

    /// At the end of a run of the mode `auto`, keep each grant of the judge
    /// that an access used as a rule, with the source `model`. A target
    /// that pentd did not grant to this session is ignored.
    async fn used(&self, session: SessionId, key: &RuleKey, used: pent_profile::Used) {
        let granted = self.lock().predicted.remove(&session).unwrap_or_default();
        let rules: Vec<Rule> = used
            .targets
            .into_iter()
            .filter(|t| granted.contains(t))
            .map(|target| Rule {
                target,
                decision: Decision::Allow,
                source: Source::Model,
                created: std::time::SystemTime::now(),
            })
            .collect();
        if rules.is_empty() {
            return;
        }
        let _write = self.writes.lock().await;
        self.write_rules(key, rules).await;
    }

    /// The connection of `role`, which `outbox` reached, ended. Its
    /// watcher goes too, so the writer of the connection can end.
    pub(crate) fn end(&self, role: Role, outbox: &Outbox) {
        let mut state = self.lock();
        state.watchers.retain(|w| !w.same(outbox));
        if let Role::Session { id, .. } = role {
            let now = std::time::Instant::now();
            state.sessions.remove(&id);
            state.predicted.remove(&id);
            let closed: Vec<pent_profile::ProposalId> = state
                .proposals
                .iter()
                .filter(|(_, (p, _))| p.session == id)
                .map(|(pid, _)| *pid)
                .collect();
            for pid in closed {
                state.take_proposal(pid);
                broadcast(&mut state.watchers, &Batch::of(&Message::ProposalDone(pid)));
            }
            state.queue.end_session(id, now);
            // The watchers get the last events of the run before its end.
            flush(&mut state);
            let info = state.denials.info(id);
            state.denials.end(id, now);
            if let Some(info) = info {
                let ended = Message::Session(SessionInfo {
                    live: false,
                    ..info
                });
                broadcast(&mut state.watchers, &Batch::of(&ended));
            }
        }
        self.publish(&state);
    }

    /// Drop the orphans that are too old.
    pub(crate) fn expire(&self) {
        self.expire_at(std::time::Instant::now());
    }

    /// Drop what is too old at `now`. Each watcher gets `Gone` for each
    /// dropped question, so `pent monitor` does not keep it on the screen.
    fn expire_at(&self, now: std::time::Instant) {
        let mut state = self.lock();
        let dropped = state.queue.expire(now);
        state.denials.expire(now);
        if !dropped.is_empty() {
            tracing::debug!(
                "pentd drops {} old questions of ended sessions",
                dropped.len()
            );
            let mut batch = Batch::default();
            for id in dropped {
                batch.push(&Message::Gone(id));
            }
            broadcast(&mut state.watchers, &batch);
        }
        state.watchers.retain(|w| !w.outbox.tx.is_closed());
        self.publish(&state);
    }

    /// Send the new events to the watchers. The server calls this every
    /// [`FLUSH_EVERY`].
    pub(crate) fn flush_events(&self) {
        flush(&mut self.lock());
    }
}

/// Send the waiting events to each watcher in one batch. A watcher whose
/// outbox has no room above [`EVENT_RESERVE`] does not get the batch:
/// pentd counts its events as dropped and sends the count with the next
/// batch that fits, so a loss is never silent.
fn flush(state: &mut State) {
    let events = std::mem::take(&mut state.pending);
    let lost = std::mem::take(&mut state.pending_lost);
    // The lines are encoded already (`Denials::record`).
    let lines = Batch(events.concat());
    let count = u64::try_from(events.len()).unwrap_or(u64::MAX);
    for watcher in &mut state.watchers {
        let missed = watcher.dropped.saturating_add(lost);
        let mut batch = Batch::default();
        if missed > 0 {
            batch.push(&Message::EventsDropped(EventsDropped { count: missed }));
        }
        batch.0.push_str(&lines.0);
        if batch.is_empty() {
            continue;
        }
        if watcher.outbox.send_spare(batch, EVENT_RESERVE) {
            watcher.dropped = 0;
        } else {
            watcher.dropped = missed.saturating_add(count);
        }
    }
}

/// Who sent an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answerer {
    /// A client of `pentd.sock` (`pent monitor`, `pent deny`).
    Client,
    /// A session, for its agent.
    Session,
    /// The judge, in the mode `auto`.
    Judge,
}

/// What the client that answered gets besides the verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnswerEnd {
    /// The verdicts name the question, and the answer holds as asked.
    Verdicts,
    /// pentd did not keep the rule: `RuleNotKept` comes before the
    /// verdicts.
    NotKept,
    /// The question went during the write (its session ended long ago, and
    /// the queue dropped it), but pentd kept the rule: the client gets a
    /// verdict for its question, so it does not report a failure for a rule
    /// that holds.
    GoneButKept,
    /// The question went during the write, and nothing holds:
    /// `UnknownQuestion`, so the client does not wait for a verdict that
    /// never comes.
    Gone,
}

/// The end of the answer to `id`, from the verdicts of the queue, the scope
/// that the answer asked for and the scope that holds after the write.
fn answer_end(
    id: QuestionId,
    verdicts: &[(SessionId, Verdict)],
    asked: Scope,
    holds: Scope,
) -> AnswerEnd {
    let named = verdicts.iter().any(|(_, v)| v.id == id);
    match (named, holds) {
        (false, Scope::Remember) => AnswerEnd::GoneButKept,
        (false, Scope::Run) => AnswerEnd::Gone,
        (true, _) if asked != holds => AnswerEnd::NotKept,
        (true, _) => AnswerEnd::Verdicts,
    }
}

/// Send `message` to one connection. A closed or a full connection is not
/// an error here: its task ends soon.
fn send(outbox: &Outbox, message: &Message) {
    // A false result means that the connection ends; nothing else to do.
    let _ = outbox.send(Batch::of(message));
}

/// Send `batch` to each watcher, and forget each watcher that is gone or
/// full.
fn broadcast(watchers: &mut Vec<Watcher>, batch: &Batch) {
    if batch.is_empty() {
        return;
    }
    watchers.retain(|w| w.send(batch.clone()));
}

/// The refusal of the answer to `id`.
fn rejected(id: QuestionId, reason: RejectReason) -> Message {
    Message::Rejected(Rejected {
        id: Some(id),
        reason,
    })
}

/// Refuse a message of a client.
fn reject(outbox: &Outbox, id: Option<QuestionId>, reason: RejectReason) {
    send(outbox, &Message::Rejected(Rejected { id, reason }));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // a test fails on a value that it must not get
mod tests {
    use std::num::NonZeroU16;

    use pent_profile::{DecidedBy, Decision, Event, MenuIndex, Request, Source, Target, Timestamp};

    use super::*;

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

    #[tokio::test]
    async fn a_watcher_gets_the_sessions_and_the_events_in_batches_and_each_loss() {
        let hub = Hub::new(None, None);
        let (watcher, mut watched, _close) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        assert!(drain(&mut watched).is_empty(), "nothing to dump yet");

        let (session, _rx, _c) = Outbox::new();
        let mut role = Role::Client;
        let hold = Hold::Run {
            key: "cargo".parse().unwrap(),
            command: vec!["cargo".into()],
        };
        hub.handle(&mut role, &session, Message::Hold(hold)).await;
        let Role::Session { id, .. } = role else {
            panic!("no session");
        };
        let batches = drain(&mut watched);
        assert!(
            matches!(&batches[..], [b] if matches!(&b[..], [Message::Session(i)] if i.id == id && i.live))
        );

        // Three events wait for the flush, then come in one batch with the
        // code of the session.
        for t in 0..3 {
            hub.handle(&mut role, &session, event(t)).await;
        }
        assert!(drain(&mut watched).is_empty());
        hub.flush_events();
        let batches = drain(&mut watched);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 3);
        assert!(batches[0]
            .iter()
            .all(|m| matches!(m, Message::Event(e) if e.session == id)));

        // The outbox has no room above the reserve: the events are dropped
        // for this watcher, and the connection stays.
        for _ in 0..(OUTBOX_LEN - EVENT_RESERVE) {
            assert!(watcher.send(Batch::of(&Message::End)));
        }
        for t in 3..5 {
            hub.handle(&mut role, &session, event(t)).await;
        }
        hub.flush_events();
        assert_eq!(drain(&mut watched).len(), OUTBOX_LEN - EVENT_RESERVE);
        assert!(hub.lock().watches(&watcher), "the watcher must stay");
        // The next batch that fits names the loss first.
        hub.handle(&mut role, &session, event(5)).await;
        hub.flush_events();
        let batches = drain(&mut watched);
        assert!(matches!(
            &batches[..],
            [b] if matches!(&b[..], [Message::EventsDropped(d), Message::Event(e)] if d.count == 2 && e.time.0 == 5)
        ));

        // The end of the session reaches the watcher after its events.
        hub.handle(&mut role, &session, event(6)).await;
        hub.end(role, &session);
        let batches = drain(&mut watched);
        let all: Vec<&Message> = batches.iter().flatten().collect();
        assert!(
            matches!(&all[..], [Message::Event(e), Message::Session(i)] if e.time.0 == 6 && !i.live)
        );
    }

    /// A hub with the classes of the home `/home/u` and the rule store
    /// `rules`.
    fn hub_with(rules: Option<RuleStore>) -> Arc<Hub> {
        Hub::new(
            rules,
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
            key: "cargo".parse().unwrap(),
            command: vec![],
        };
        hub.handle(&mut role, &session, Message::Hold(hold)).await;
        let port = NonZeroU16::new(port).unwrap();
        let ask = pent_profile::Ask {
            session: SessionId(0),
            key: "cargo".parse().unwrap(),
            program: "psql".into(),
            request: Request::Localhost(port),
            class: Class::Normal,
            menu: vec![],
            asked: Timestamp(0),
            deadline: pent_profile::Deadline::new(pent_profile::FILE_DEADLINE).unwrap(),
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

    fn reason(text: &str) -> pent_profile::AgentReason {
        pent_profile::AgentReason::try_from(text.to_string()).unwrap()
    }

    /// The agent of a session denies its own question for this run and for
    /// the exact target; it cannot touch the question of another session,
    /// and a client of `pentd.sock` cannot send its messages.
    #[tokio::test]
    async fn the_agent_of_a_session_denies_only_its_own_questions() {
        let hub = hub_with(None);
        let (watcher, mut watched, _c) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        let (mut role_a, session_a, mut rx_a, id_a) = ask_port_rx(&hub, 5432).await;
        let (mut role_b, session_b, mut rx_b, id_b) = ask_port_rx(&hub, 6379).await;
        drain(&mut watched);

        // The other session gets the refusal of an unknown code, and the
        // question stays open.
        hub.handle(&mut role_b, &session_b, Message::AgentDeny(id_a))
            .await;
        assert!(matches!(
            &messages(&mut rx_b)[..],
            [Message::Rejected(Rejected { id: Some(r), reason: RejectReason::UnknownQuestion })] if *r == id_a
        ));
        let skip = Skip {
            id: id_a,
            reason: reason("x"),
        };
        hub.handle(&mut role_b, &session_b, Message::Skip(skip.clone()))
            .await;
        assert!(matches!(
            &messages(&mut rx_b)[..],
            [Message::Rejected(Rejected {
                reason: RejectReason::UnknownQuestion,
                ..
            })]
        ));
        // A client of the socket may not send them.
        let (client, mut rx_c, _cc) = Outbox::new();
        let mut plain = Role::Client;
        hub.handle(&mut plain, &client, Message::AgentDeny(id_a))
            .await;
        hub.handle(&mut plain, &client, Message::Skip(skip)).await;
        let refused = messages(&mut rx_c);
        assert_eq!(refused.len(), 2);
        assert!(refused.iter().all(|m| matches!(
            m,
            Message::Rejected(Rejected {
                reason: RejectReason::NotPermitted,
                ..
            })
        )));
        assert_eq!(hub.lock().queue.len(), 2);
        assert!(drain(&mut watched).is_empty());

        // The own deny: one verdict for the session and one for the watcher,
        // with the scope `run`, the exact target and the source `agent`.
        hub.handle(&mut role_a, &session_a, Message::AgentDeny(id_a))
            .await;
        let port = NonZeroU16::new(5432).unwrap();
        let is_deny = |m: &Message| {
            matches!(m, Message::Verdict(v) if v.id == id_a
                && v.decision == Decision::Deny
                && v.scope == Scope::Run
                && v.source == Source::Agent
                && v.target == Target::Localhost(port))
        };
        let to_a = messages(&mut rx_a);
        assert!(matches!(&to_a[..], [m] if is_deny(m)), "{to_a:?}");
        let to_watcher = messages(&mut watched);
        assert!(
            matches!(&to_watcher[..], [m] if is_deny(m)),
            "{to_watcher:?}"
        );
        assert!(messages(&mut rx_b).is_empty());
        assert_eq!(hub.lock().queue.len(), 1);
        // The question of the other session is still open.
        assert!(hub.lock().queue.open().any(|q| q.id == id_b));
    }

    /// The deny of the agent names the exact target, also when the menu of
    /// the question has wider places.
    #[tokio::test]
    async fn the_deny_of_the_agent_names_the_exact_target() {
        let hub = hub_with(None);
        let (session, mut rx, _c) = Outbox::new();
        let mut role = Role::Client;
        let hold = Hold::Run {
            key: "cargo".parse().unwrap(),
            command: vec![],
        };
        hub.handle(&mut role, &session, Message::Hold(hold)).await;
        let path = pent_profile::RulePath::new("/home/u/proj/src/x.rs").unwrap();
        let request = Request::File {
            kind: pent_profile::FileKind::Read,
            path: path.clone(),
        };
        let ask = pent_profile::Ask {
            session: SessionId(0),
            key: "cargo".parse().unwrap(),
            program: "cat".into(),
            request,
            class: Class::Normal,
            menu: vec![],
            asked: Timestamp(0),
            deadline: pent_profile::Deadline::new(pent_profile::FILE_DEADLINE).unwrap(),
        };
        hub.handle(&mut role, &session, Message::Ask(ask)).await;
        let question = messages(&mut rx)
            .into_iter()
            .find_map(|m| match m {
                Message::Question(q) => Some(q),
                _ => None,
            })
            .unwrap();
        assert!(question.ask.menu.len() > 1, "{:?}", question.ask.menu);
        hub.handle(&mut role, &session, Message::AgentDeny(question.id))
            .await;
        let exact = Target::File {
            kind: pent_profile::FileKind::Read,
            width: pent_profile::PathWidth::Exact(path),
        };
        let replies = messages(&mut rx);
        assert!(
            matches!(&replies[..], [Message::Verdict(v)] if v.target == exact),
            "{replies:?}"
        );
    }

    /// A judge for the tests: it gives `answer` and keeps the reason of the
    /// agent of each case.
    struct FakeJudge {
        answer: crate::judge::advice::Answer,
        seen: std::sync::Mutex<Vec<Option<String>>>,
        prediction: Vec<pent_profile::ProposedTarget>,
    }

    impl crate::judge::Advisor for FakeJudge {
        fn advise(
            &self,
            case: &crate::judge::advice::Case<'_>,
            _mode: pent_settings::JudgeMode,
        ) -> Result<crate::judge::advice::Answer, crate::judge::JudgeError> {
            self.seen
                .lock()
                .unwrap()
                .push(case.reason.map(|r| r.as_str().to_string()));
            Ok(self.answer.clone())
        }

        fn predict(
            &self,
            _prediction: &crate::judge::advice::Prediction<'_>,
        ) -> Result<Vec<pent_profile::ProposedTarget>, crate::judge::JudgeError> {
            Ok(self.prediction.clone())
        }
    }

    /// A judge that takes 50 ms for each advice, and counts the calls that
    /// run at one time.
    #[derive(Default)]
    struct SlowJudge {
        now: std::sync::atomic::AtomicUsize,
        most: std::sync::atomic::AtomicUsize,
        done: std::sync::atomic::AtomicUsize,
    }

    impl crate::judge::Advisor for SlowJudge {
        fn advise(
            &self,
            _case: &crate::judge::advice::Case<'_>,
            _mode: pent_settings::JudgeMode,
        ) -> Result<crate::judge::advice::Answer, crate::judge::JudgeError> {
            use std::sync::atomic::Ordering::SeqCst;
            let now = self.now.fetch_add(1, SeqCst) + 1;
            self.most.fetch_max(now, SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(50));
            self.now.fetch_sub(1, SeqCst);
            self.done.fetch_add(1, SeqCst);
            Err(crate::judge::JudgeError::Infer("slow".into()))
        }

        fn predict(
            &self,
            _prediction: &crate::judge::advice::Prediction<'_>,
        ) -> Result<Vec<pent_profile::ProposedTarget>, crate::judge::JudgeError> {
            Ok(Vec::new())
        }
    }

    fn fake(choice: pent_profile::Choice, width: u16) -> Arc<FakeJudge> {
        Arc::new(FakeJudge {
            answer: crate::judge::advice::Answer {
                choice,
                width,
                reason: reason("the build needs it"),
            },
            seen: std::sync::Mutex::new(Vec::new()),
            prediction: Vec::new(),
        })
    }

    /// A judge that predicts `targets` before a run.
    fn predicting(targets: &[&str]) -> Arc<FakeJudge> {
        let mut judge = Arc::into_inner(fake(pent_profile::Choice::Skip, 0)).unwrap();
        judge.prediction = targets
            .iter()
            .map(|t| pent_profile::ProposedTarget {
                target: t.parse().unwrap(),
                reason: reason("the build needs it"),
            })
            .collect();
        Arc::new(judge)
    }

    /// The prediction of the fake judge of [`predicting`]: one narrow normal
    /// target, and targets that the screen drops in each mode or in `auto`.
    const PREDICTED: &[&str] = &[
        "read /home/u/.cargo/registry/**",
        "write /**",
        "list /home/**",
        "read /home/u/**",
        "read /home/u/.config/pent/pent.toml",
        "read /home/u/.ssh/id_ed25519",
        "domain crates.io",
        "unix-socket /run/docker.sock",
        "localhost 2375",
    ];

    /// Hold a session of `cargo` and send `Predict`.
    async fn predict_in(hub: &Arc<Hub>) -> (Role, Outbox, mpsc::Receiver<Batch>) {
        let (session, rx, _c) = Outbox::new();
        let mut role = Role::Client;
        let hold = Hold::Run {
            key: "cargo".parse().unwrap(),
            command: vec!["cargo".into(), "build".into()],
        };
        hub.handle(&mut role, &session, Message::Hold(hold)).await;
        let predict = pent_profile::Predict {
            names: vec!["Cargo.toml".into()],
        };
        hub.handle(&mut role, &session, Message::Predict(predict))
            .await;
        (role, session, rx)
    }

    fn granted(messages: &[Message]) -> Option<pent_profile::Granted> {
        messages.iter().find_map(|m| match m {
            Message::Granted(g) => Some(g.clone()),
            _ => None,
        })
    }

    /// Without a judge, or when the key has rules, the session gets no
    /// grant at once; only a session may send `Predict`.
    #[tokio::test]
    async fn a_run_with_no_judge_or_with_rules_gets_no_prediction() {
        let hub = hub_with(None);
        let (_role, _session, mut rx) = predict_in(&hub).await;
        let got = wait_for(&mut rx, |m| granted(m).is_some()).await;
        assert_eq!(granted(&got).map(|g| g.targets), Some(Vec::new()));

        let state = tempfile::tempdir().unwrap();
        let judged = judged_hub(
            state.path(),
            predicting(PREDICTED),
            pent_settings::JudgeMode::Auto,
        );
        let dirs = pent_settings::PentDirs::from_vars(
            None,
            Some(state.path().into()),
            Some(state.path().into()),
        )
        .unwrap();
        RuleStore::new(&dirs)
            .update(&"cargo".parse().unwrap(), |set| {
                set.rules.push(Rule {
                    target: "domain example.com".parse().unwrap(),
                    decision: Decision::Allow,
                    source: Source::Human,
                    created: std::time::SystemTime::now(),
                });
            })
            .unwrap();
        let (_r, _s, mut rx2) = predict_in(&judged).await;
        let got = wait_for(&mut rx2, |m| granted(m).is_some()).await;
        assert_eq!(granted(&got).map(|g| g.targets), Some(Vec::new()));

        let (client, mut rx_c, _cc) = Outbox::new();
        let predict = pent_profile::Predict { names: vec![] };
        hub.handle(&mut Role::Client, &client, Message::Predict(predict))
            .await;
        assert!(matches!(
            &messages(&mut rx_c)[..],
            [Message::Rejected(Rejected {
                reason: RejectReason::NotPermitted,
                ..
            })]
        ));
    }

    /// In the mode `auto` the session gets the narrow normal targets as
    /// grants of the model; the screen drops the wide, the pent and the
    /// sensitive ones. At the end, only a granted target that the run used
    /// becomes a rule of the model.
    #[tokio::test]
    async fn in_the_mode_auto_the_prediction_grants_only_narrow_normal_targets() {
        let state = tempfile::tempdir().unwrap();
        let hub = judged_hub(
            state.path(),
            predicting(PREDICTED),
            pent_settings::JudgeMode::Auto,
        );
        let (mut role, session, mut rx) = predict_in(&hub).await;
        let got = wait_for(&mut rx, |m| granted(m).is_some()).await;
        let g = granted(&got).unwrap();
        let names: Vec<String> = g.targets.iter().map(ToString::to_string).collect();
        assert_eq!(
            names,
            ["read /home/u/.cargo/registry/**", "domain crates.io"]
        );
        assert_eq!(g.source, Some(Source::Model));

        let used = pent_profile::Used {
            targets: vec![
                "read /home/u/.cargo/registry/**".parse().unwrap(),
                "write /**".parse().unwrap(),
            ],
        };
        hub.handle(&mut role, &session, Message::Used(used)).await;
        let dirs = pent_settings::PentDirs::from_vars(
            None,
            Some(state.path().into()),
            Some(state.path().into()),
        )
        .unwrap();
        let rules = RuleStore::new(&dirs)
            .load(&"cargo".parse().unwrap())
            .unwrap()
            .rules;
        let kept: Vec<(String, Source)> = rules
            .iter()
            .map(|r| (r.target.to_string(), r.source))
            .collect();
        assert_eq!(
            kept,
            [("read /home/u/.cargo/registry/**".to_string(), Source::Model)]
        );
    }

    /// In the mode `recommend` the prediction is one proposal for the human:
    /// the session and each watcher get it (with the sensitive target, but
    /// not the wide or the pent ones), and the session waits. An answer
    /// grants the accepted places, keeps them as rules of the human, and
    /// closes the proposal.
    #[tokio::test]
    async fn in_the_mode_recommend_the_prediction_waits_for_the_human() {
        let state = tempfile::tempdir().unwrap();
        let hub = judged_hub(
            state.path(),
            predicting(PREDICTED),
            pent_settings::JudgeMode::Recommend,
        );
        let (watcher, mut watched, _c) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        let (_role, _session, mut rx) = predict_in(&hub).await;
        let to_session = wait_for(&mut rx, |m| {
            m.iter().any(|m| matches!(m, Message::Proposal(_)))
        })
        .await;
        let proposal = to_session
            .iter()
            .find_map(|m| match m {
                Message::Proposal(p) => Some(p.clone()),
                _ => None,
            })
            .unwrap();
        assert!(granted(&to_session).is_none(), "the session must wait");
        let names: Vec<String> = proposal
            .targets
            .iter()
            .map(|p| p.target.to_string())
            .collect();
        assert_eq!(
            names,
            [
                "read /home/u/.cargo/registry/**",
                "read /home/u/.ssh/id_ed25519",
                "domain crates.io"
            ]
        );
        assert!(messages(&mut watched).contains(&Message::Proposal(proposal.clone())));

        // A session cannot accept.
        let (s2, mut rx_s2, _c2) = Outbox::new();
        let mut session_role = Role::Session {
            id: SessionId(1),
            key: "cargo".parse().unwrap(),
        };
        let accept = pent_profile::Accept {
            id: proposal.id,
            accepted: vec![pent_profile::MenuIndex(0)],
            scope: Scope::Remember,
        };
        hub.handle(&mut session_role, &s2, Message::Accept(accept.clone()))
            .await;
        assert!(matches!(
            &messages(&mut rx_s2)[..],
            [Message::Rejected(Rejected {
                reason: RejectReason::NotPermitted,
                ..
            })]
        ));

        let (client, mut rx_c, _cc) = Outbox::new();
        hub.handle(&mut Role::Client, &client, Message::Accept(accept))
            .await;
        let g = granted(&messages(&mut rx)).unwrap();
        let names: Vec<String> = g.targets.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["read /home/u/.cargo/registry/**"]);
        assert_eq!(g.source, Some(Source::Human));
        assert_eq!(messages(&mut rx_c), [Message::ProposalDone(proposal.id)]);
        assert_eq!(messages(&mut watched), [Message::ProposalDone(proposal.id)]);
        // The answer stops the deadline timer of the proposal.
        assert!(hub.lock().proposal_timers.is_empty());
        let dirs = pent_settings::PentDirs::from_vars(
            None,
            Some(state.path().into()),
            Some(state.path().into()),
        )
        .unwrap();
        let rules = RuleStore::new(&dirs)
            .load(&"cargo".parse().unwrap())
            .unwrap()
            .rules;
        assert!(
            matches!(&rules[..], [r] if r.source == Source::Human && r.target.to_string() == "read /home/u/.cargo/registry/**")
        );

        // The end of a session closes its proposal. The key has a rule now,
        // so a second hub with no rules makes the proposal.
        let fresh = tempfile::tempdir().unwrap();
        let other = judged_hub(
            fresh.path(),
            predicting(PREDICTED),
            pent_settings::JudgeMode::Recommend,
        );
        let (watcher2, mut watched2, _c3) = Outbox::new();
        other
            .handle(&mut Role::Client, &watcher2, Message::Watch)
            .await;
        let (role3, session3, mut rx3) = predict_in(&other).await;
        let got = wait_for(&mut rx3, |m| {
            m.iter().any(|x| matches!(x, Message::Proposal(_)))
        })
        .await;
        let id3 = got
            .iter()
            .find_map(|m| match m {
                Message::Proposal(p) => Some(p.id),
                _ => None,
            })
            .unwrap();
        drain(&mut watched2);
        other.end(role3, &session3);
        assert!(other.lock().proposals.is_empty());
        assert!(messages(&mut watched2).contains(&Message::ProposalDone(id3)));
    }

    /// A hub with the judge `judge` in the mode `mode`, a rule store in
    /// `state`, and a watcher.
    fn judged_hub(
        state: &std::path::Path,
        judge: Arc<FakeJudge>,
        mode: pent_settings::JudgeMode,
    ) -> Arc<Hub> {
        let dirs = pent_settings::PentDirs::from_vars(None, Some(state.into()), Some(state.into()))
            .unwrap();
        let hub = hub_with(Some(RuleStore::new(&dirs)));
        hub.set_judge(JudgeHandle {
            advisor: judge,
            mode,
        });
        hub
    }

    /// The messages that reach `rx` within two seconds, until `done`.
    async fn wait_for(
        rx: &mut mpsc::Receiver<Batch>,
        done: impl Fn(&[Message]) -> bool,
    ) -> Vec<Message> {
        let mut all = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while !done(&all) && tokio::time::Instant::now() < deadline {
            all.extend(messages(rx));
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        all
    }

    /// Ask for the file `path` in a new session of `cargo`.
    async fn ask_file(
        hub: &Arc<Hub>,
        path: &str,
    ) -> (Role, Outbox, mpsc::Receiver<Batch>, QuestionId) {
        let (session, mut rx, _c) = Outbox::new();
        let mut role = Role::Client;
        let hold = Hold::Run {
            key: "cargo".parse().unwrap(),
            command: vec!["cargo".into(), "build".into()],
        };
        hub.handle(&mut role, &session, Message::Hold(hold)).await;
        let ask = pent_profile::Ask {
            session: SessionId(0),
            key: "cargo".parse().unwrap(),
            program: "cargo".into(),
            request: Request::File {
                kind: pent_profile::FileKind::Read,
                path: pent_profile::RulePath::new(path).unwrap(),
            },
            class: Class::Normal,
            menu: vec![],
            asked: Timestamp(0),
            deadline: pent_profile::Deadline::new(pent_profile::FILE_DEADLINE).unwrap(),
        };
        hub.handle(&mut role, &session, Message::Ask(ask)).await;
        let id = messages(&mut rx)
            .into_iter()
            .find_map(|m| match m {
                Message::Question(q) => Some(q.id),
                _ => None,
            })
            .unwrap();
        (role, session, rx, id)
    }

    /// In the mode `recommend` the judge only advises: each watcher gets
    /// the advice, the question stays open, and `pent questions` and a new
    /// watcher get the advice too. A skip of the agent asks the judge
    /// again, with the reason.
    #[tokio::test]
    async fn in_the_mode_recommend_the_judge_only_advises() {
        let state = tempfile::tempdir().unwrap();
        let judge = fake(pent_profile::Choice::Allow, 1);
        let hub = judged_hub(
            state.path(),
            Arc::clone(&judge),
            pent_settings::JudgeMode::Recommend,
        );
        let (watcher, mut watched, _c) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        let (mut role, session, _rx, id) = ask_file(&hub, "/home/u/proj/a.rs").await;
        let got = wait_for(&mut watched, |m| {
            m.iter().any(|m| matches!(m, Message::Advice(_)))
        })
        .await;
        let advice = got
            .iter()
            .find_map(|m| match m {
                Message::Advice(a) => Some(a.clone()),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            (advice.id, advice.choice, advice.width),
            (id, pent_profile::Choice::Allow, pent_profile::MenuIndex(1))
        );
        assert!(
            !got.iter().any(|m| matches!(m, Message::Verdict(_))),
            "{got:?}"
        );
        assert_eq!(hub.lock().queue.len(), 1);
        let (client, mut rx_c, _cc) = Outbox::new();
        hub.handle(&mut Role::Client, &client, Message::Questions)
            .await;
        assert!(messages(&mut rx_c).contains(&Message::Advice(advice.clone())));

        let skip = Skip {
            id,
            reason: reason("the tests read it"),
        };
        hub.handle(&mut role, &session, Message::Skip(skip)).await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while judge.seen.lock().unwrap().len() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            *judge.seen.lock().unwrap(),
            [None, Some("the tests read it".to_string())]
        );
    }

    /// A question that came while the model loaded gets its advice when the
    /// hub gets the judge.
    #[tokio::test]
    async fn a_question_during_the_load_gets_its_advice_later() {
        let hub = hub_with(None);
        let (watcher, mut watched, _c) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        let (_role, _session, _rx, id) = ask_file(&hub, "/home/u/proj/a.rs").await;
        drain(&mut watched);
        hub.set_judge(JudgeHandle {
            advisor: fake(pent_profile::Choice::Allow, 0),
            mode: pent_settings::JudgeMode::Recommend,
        });
        let got = wait_for(&mut watched, |m| {
            m.iter().any(|m| matches!(m, Message::Advice(_)))
        })
        .await;
        assert!(
            got.iter()
                .any(|m| matches!(m, Message::Advice(a) if a.id == id)),
            "{got:?}"
        );
    }

    /// A proposal with no answer closes at its deadline: the session gets
    /// no grant and starts, and each watcher learns that it closed.
    #[tokio::test(start_paused = true)]
    async fn a_proposal_with_no_answer_closes_at_its_deadline() {
        let state = tempfile::tempdir().unwrap();
        let hub = judged_hub(
            state.path(),
            predicting(PREDICTED),
            pent_settings::JudgeMode::Recommend,
        );
        let (watcher, mut watched, _c) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        let (_role, _session, mut rx) = predict_in(&hub).await;
        let got = wait_for(&mut rx, |m| {
            m.iter().any(|m| matches!(m, Message::Proposal(_)))
        })
        .await;
        assert!(granted(&got).is_none(), "the session must wait");
        let id = got
            .iter()
            .find_map(|m| match m {
                Message::Proposal(p) => Some(p.id),
                _ => None,
            })
            .unwrap();
        drain(&mut watched);
        tokio::time::sleep(PROPOSAL_DEADLINE - std::time::Duration::from_secs(1)).await;
        assert!(granted(&messages(&mut rx)).is_none(), "too early");
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let g = granted(&messages(&mut rx)).unwrap();
        assert!(g.targets.is_empty());
        assert_eq!(g.source, None, "nobody chose");
        assert_eq!(messages(&mut watched), [Message::ProposalDone(id)]);
        assert!(hub.lock().proposals.is_empty());
        assert!(hub.lock().proposal_timers.is_empty());
    }

    /// A burst of questions calls the judge at most [`JUDGE_CALLS`] at one
    /// time; each question still gets its call.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_of_questions_calls_the_judge_a_few_at_a_time() {
        use std::sync::atomic::Ordering::SeqCst;
        let hub = hub_with(None);
        let mut held = Vec::new();
        for i in 0..6 {
            held.push(ask_file(&hub, &format!("/home/u/proj/{i}.rs")).await);
        }
        let judge = Arc::new(SlowJudge::default());
        hub.set_judge(JudgeHandle {
            advisor: judge.clone(),
            mode: pent_settings::JudgeMode::Recommend,
        });
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while judge.done.load(SeqCst) < 6 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(judge.done.load(SeqCst), 6);
        assert!(judge.most.load(SeqCst) <= JUDGE_CALLS, "{}", judge.most.load(SeqCst));
        drop(held);
    }

    /// In the mode `auto` the judge decides a normal access: the session
    /// gets a verdict with the source `model` and the target of its place
    /// in the menu, and pentd keeps the rule. A sensitive access gets only
    /// the advice, and a `skip` decides nothing.
    #[tokio::test]
    async fn in_the_mode_auto_the_judge_decides_only_a_normal_access() {
        let state = tempfile::tempdir().unwrap();
        let hub = judged_hub(
            state.path(),
            fake(pent_profile::Choice::Deny, 1),
            pent_settings::JudgeMode::Auto,
        );
        let (_role, _session, mut rx, id) = ask_file(&hub, "/home/u/proj/a.rs").await;
        let got = wait_for(&mut rx, |m| {
            m.iter().any(|m| matches!(m, Message::Verdict(_)))
        })
        .await;
        let verdict = got
            .iter()
            .find_map(|m| match m {
                Message::Verdict(v) => Some(v.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no verdict: {got:?}"));
        assert_eq!(verdict.id, id);
        assert_eq!(verdict.decision, Decision::Deny);
        assert_eq!(verdict.source, Source::Model);
        assert_eq!(verdict.scope, Scope::Remember);
        assert_eq!(verdict.target.to_string(), "read /home/u/proj/**");
        assert_eq!(hub.lock().queue.len(), 0);
        let dirs = pent_settings::PentDirs::from_vars(
            None,
            Some(state.path().into()),
            Some(state.path().into()),
        )
        .unwrap();
        let kept = std::fs::read_to_string(dirs.rules_dir().join("cargo.toml")).unwrap();
        assert!(kept.contains("model"), "{kept}");

        // A key of ssh is sensitive: only the human answers, also when the
        // judge chooses `allow` with the one place of its menu.
        let eager = judged_hub(
            state.path(),
            fake(pent_profile::Choice::Allow, 0),
            pent_settings::JudgeMode::Auto,
        );
        let (_r2, _s2, mut rx2, id2) = ask_file(&eager, "/home/u/.ssh/id_ed25519").await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!messages(&mut rx2)
            .iter()
            .any(|m| matches!(m, Message::Verdict(_))));
        assert!(eager.lock().queue.question(id2).is_some());

        let skipper = judged_hub(
            state.path(),
            fake(pent_profile::Choice::Skip, 0),
            pent_settings::JudgeMode::Auto,
        );
        let (_r3, _s3, mut rx3, id3) = ask_file(&skipper, "/home/u/proj/b.rs").await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!messages(&mut rx3)
            .iter()
            .any(|m| matches!(m, Message::Verdict(_))));
        assert!(skipper.lock().queue.question(id3).is_some());
    }

    /// A skip keeps its reason on the question: the session and each
    /// watcher get it, and so do `pent questions` and a new watcher.
    #[tokio::test]
    async fn a_skip_of_the_agent_reaches_each_watcher() {
        let hub = hub_with(None);
        let (watcher, mut watched, _c) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        let (mut role, session, mut rx, id) = ask_port_rx(&hub, 5432).await;
        drain(&mut watched);
        let skip = Skip {
            id,
            reason: reason("the tests need the database"),
        };
        hub.handle(&mut role, &session, Message::Skip(skip.clone()))
            .await;
        assert_eq!(messages(&mut rx), [Message::Skip(skip.clone())]);
        assert_eq!(messages(&mut watched), [Message::Skip(skip.clone())]);
        // The question stays open for the human.
        assert_eq!(hub.lock().queue.len(), 1);

        let (client, mut rx_c, _cc) = Outbox::new();
        hub.handle(&mut Role::Client, &client, Message::Questions)
            .await;
        let listed = messages(&mut rx_c);
        assert!(
            matches!(&listed[..], [Message::Question(q), Message::Skip(s), Message::End] if q.id == id && *s == skip),
            "{listed:?}"
        );
        let (late, mut rx_late, _cl) = Outbox::new();
        hub.handle(&mut Role::Client, &late, Message::Watch).await;
        assert!(messages(&mut rx_late).contains(&Message::Skip(skip)));
    }

    #[tokio::test]
    async fn each_watcher_learns_that_an_old_orphan_is_gone() {
        let hub = hub_with(None);
        let (watcher, mut watched, _c) = Outbox::new();
        hub.handle(&mut Role::Client, &watcher, Message::Watch)
            .await;
        let (role, session, id) = ask_port(&hub, 5432).await;
        let ended = std::time::Instant::now();
        hub.end(role, &session);
        drain(&mut watched);
        hub.expire_at(ended + super::super::queue::ORPHAN_TTL + std::time::Duration::from_secs(1));
        let all: Vec<Message> = drain(&mut watched).into_iter().flatten().collect();
        assert_eq!(all, [Message::Gone(id)]);
        assert_eq!(hub.open_questions(), 0);
    }

    #[tokio::test]
    async fn a_watcher_that_answers_gets_rule_not_kept_before_the_verdicts() {
        let state = tempfile::tempdir().unwrap();
        let dirs = pent_settings::PentDirs::from_vars(
            None,
            Some(state.path().into()),
            Some(state.path().into()),
        )
        .unwrap();
        std::fs::create_dir_all(dirs.rules_dir()).unwrap();
        std::fs::write(dirs.rules_dir().join("cargo.toml"), "not toml [").unwrap();
        let hub = hub_with(Some(RuleStore::new(&dirs)));
        let (_role, _session, id) = ask_port(&hub, 5432).await;
        let (monitor, mut rx, _c) = Outbox::new();
        let mut role = Role::Client;
        hub.handle(&mut role, &monitor, Message::Watch).await;
        drain(&mut rx);
        let answer = Answer {
            id,
            decision: Decision::Allow,
            width: MenuIndex(0),
            scope: Scope::Remember,
            source: Source::Human,
        };
        hub.handle(&mut role, &monitor, Message::Answer(answer))
            .await;
        let all: Vec<Message> = drain(&mut rx).into_iter().flatten().collect();
        assert!(
            matches!(
                &all[..],
                [Message::Rejected(r), Message::Verdict(v)]
                    if r.reason == RejectReason::RuleNotKept && v.id == id && v.scope == Scope::Run
            ),
            "{all:?}"
        );
    }

    #[tokio::test]
    async fn a_new_watcher_gets_the_sessions_the_questions_and_the_recent_events() {
        let hub = Hub::new(None, None);
        let (session, _rx, _c) = Outbox::new();
        let mut role = Role::Client;
        let hold = Hold::Run {
            key: "cargo".parse().unwrap(),
            command: vec![],
        };
        hub.handle(&mut role, &session, Message::Hold(hold)).await;
        let (first, mut first_rx, _c1) = Outbox::new();
        hub.handle(&mut Role::Client, &first, Message::Watch).await;
        drain(&mut first_rx);
        hub.handle(&mut role, &session, event(1)).await;
        // A second watcher before the flush: the first one gets the event
        // in a flush, the second one in its dump, and neither gets it two
        // times.
        let (second, mut second_rx, _c2) = Outbox::new();
        hub.handle(&mut Role::Client, &second, Message::Watch).await;
        hub.flush_events();
        let count = |rx: &mut mpsc::Receiver<Batch>| {
            drain(rx)
                .iter()
                .flatten()
                .filter(|m| matches!(m, Message::Event(_)))
                .count()
        };
        assert_eq!(count(&mut first_rx), 1);
        let dump = drain(&mut second_rx);
        assert!(matches!(dump[0][0], Message::Session(_)), "{dump:?}");
        assert_eq!(
            dump.iter()
                .flatten()
                .filter(|m| matches!(m, Message::Event(_)))
                .count(),
            1
        );
    }

    fn verdict(id: u64) -> (SessionId, Verdict) {
        (
            SessionId(0),
            Verdict {
                id: QuestionId(id),
                decision: Decision::Allow,
                target: Target::Localhost(NonZeroU16::MIN),
                scope: Scope::Run,
                source: Source::Human,
            },
        )
    }

    #[test]
    fn the_client_gets_an_end_when_its_question_went_or_its_rule_was_not_kept() {
        use Scope::{Remember, Run};
        let id = QuestionId(1);
        let with = [verdict(0), verdict(1)];
        let without = [verdict(0)];
        assert_eq!(answer_end(id, &with, Run, Run), AnswerEnd::Verdicts);
        assert_eq!(
            answer_end(id, &with, Remember, Remember),
            AnswerEnd::Verdicts
        );
        assert_eq!(answer_end(id, &with, Remember, Run), AnswerEnd::NotKept);
        assert_eq!(
            answer_end(id, &without, Remember, Remember),
            AnswerEnd::GoneButKept
        );
        assert_eq!(answer_end(id, &without, Remember, Run), AnswerEnd::Gone);
        assert_eq!(answer_end(id, &without, Run, Run), AnswerEnd::Gone);
        assert_eq!(answer_end(id, &[], Run, Run), AnswerEnd::Gone);
    }
}
