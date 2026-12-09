//! The shared state of pentd: the queue, the sessions, the watchers and
//! the count of connections and open questions.
//!
//! Each connection has a role, which its first `Hold` decides:
//!
//! | Role | May send | Gets |
//! |---|---|---|
//! | session (`Hold::Run`) | `Ask`, `Event` | `Question` (with its number), `Verdict` |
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

use pent_rules::Class;
use pent_rules::{
    Answer, EventsDropped, Forget, Forgotten, Hold, Message, QuestionId, RejectReason, Rejected,
    Rule, RuleKey, Scope, SessionId, SessionInfo, Skip, Verdict,
};

use super::classes::Classes;
use crate::commands::rules::run_rules;
use pent_settings::{ForgetRules, RuleStore};
use tokio::sync::{mpsc, watch, Notify};

use super::denials::Denials;
use super::queue::{Asked, Plan, Queue};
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
}

impl State {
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
    /// The profiles, for the rules that the advisor reads. Only the
    /// commands of the user write them.
    profiles: Option<RuleStore>,
    /// The classes of the user. pentd computes the class and the menu of
    /// each question itself, so a faulty session cannot make a sensitive
    /// access look normal or offer a wide target for it.
    classes: std::sync::RwLock<Option<Classes>>,
    /// The source of the classes, which pentd reads again at the start of
    /// each run: `pent run` reads the settings at its start too, so both
    /// see the same `[advisor] protect` and `[advisor] ports`. `None` from the
    /// source keeps the classes as they are.
    class_source: std::sync::OnceLock<ClassSource>,
    /// One answer at a time from the queue to the rule file, so the file
    /// gets the answers in the order of the queue.
    writes: tokio::sync::Mutex<()>,
    /// The count of new questions, for the notification hook.
    new_questions: watch::Sender<u64>,
    /// The advisor, when the settings name one. It only advises.
    advisor: std::sync::OnceLock<Arc<dyn crate::advisor::Advisor>>,
    /// The places for a call to the advisor: a burst of questions waits
    /// here, and does not open a connection to the server for each one.
    advisor_slots: tokio::sync::Semaphore,
}

/// A function that gives the classes of the user again, or `None` to keep
/// them.
pub(crate) type ClassSource = Box<dyn Fn() -> Option<Classes> + Send + Sync>;

/// The most calls to the advisor at one time. A llama.cpp server answers few
/// requests at one time; the others only wait at the server.
pub(crate) const ADVISOR_CALLS: usize = 2;

/// The role of one connection.
#[derive(Debug)]
pub(crate) enum Role {
    /// No message yet.
    Client,
    /// A client that sent a message other than a hold first. It may not
    /// hold any more: a hold is only the first message, so a watcher never
    /// becomes a session.
    Plain,
    /// A run of `pent run`.
    Session {
        /// The number that pentd gave the session.
        id: SessionId,
        /// The key of the run.
        key: RuleKey,
        /// The classes of the run when it has another home directory (see
        /// [`Hold::Run`]): the classes of pentd with the views of that
        /// home, built one time at the hold. `None`: the classes of pentd.
        classes: Option<Box<Classes>>,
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
    /// Give the hub the source of its classes (see [`ClassSource`]). A
    /// second source changes nothing.
    pub(crate) fn set_class_source(&self, source: ClassSource) {
        if self.class_source.set(source).is_err() {
            tracing::debug!("pentd has a source of classes already");
        }
    }

    /// Read the classes again from their source, if the hub has one.
    fn reload_classes(&self) {
        if let Some(classes) = self.class_source.get().and_then(|source| source()) {
            *self
                .classes
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(classes);
        }
    }

    /// Give the hub the advisor, and ask it about each open question that
    /// came before. A second advisor changes nothing. Call it inside the
    /// runtime of pentd.
    pub(crate) fn set_advisor(self: &Arc<Self>, advisor: Arc<dyn crate::advisor::Advisor>) {
        if self.advisor.set(advisor).is_err() {
            tracing::debug!("pentd has an advisor already");
            return;
        }
        type Waiting = (
            pent_rules::Question,
            Vec<String>,
            Option<pent_rules::AgentReason>,
        );
        let waiting: Vec<Waiting> = {
            let state = self.lock();
            let advised: std::collections::HashSet<QuestionId> =
                state.queue.advices().map(|a| a.id).collect();
            let mut reasons: HashMap<QuestionId, pent_rules::AgentReason> =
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
        // advisor reads it, as after a skip (see `skip`).
        for (question, command, reason) in waiting {
            self.consult(question, command, reason);
        }
    }

    /// A new hub. `rules` is `None` when pent cannot find the rule files;
    /// then an answer with the scope `remember` holds only for this run.
    /// `profiles` is the store of the profiles, `None` when pent cannot
    /// find it. `classes` is `None` when pent does not know the home
    /// directory; then pentd refuses each question with `NoAnswer`.
    pub(crate) fn new(
        rules: Option<RuleStore>,
        profiles: Option<RuleStore>,
        classes: Option<Classes>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                queue: Queue::default(),
                denials: Denials::default(),
                sessions: HashMap::new(),
                watchers: Vec::new(),
                pending: Vec::new(),
                pending_lost: 0,
            }),
            activity: watch::Sender::new(Activity::default()),
            rules,
            profiles,
            classes: std::sync::RwLock::new(classes),
            class_source: std::sync::OnceLock::new(),
            writes: tokio::sync::Mutex::new(()),
            new_questions: watch::Sender::new(0),
            advisor: std::sync::OnceLock::new(),
            advisor_slots: tokio::sync::Semaphore::new(ADVISOR_CALLS),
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
                let Role::Session { id, key, classes } = role else {
                    reject(outbox, None, RejectReason::NotPermitted);
                    return;
                };
                self.ask(*id, key, classes.as_deref(), outbox, ask);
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
            Hold::Run {
                key,
                command,
                home,
                workspace,
            } => {
                // The run read the settings at its start: so does pentd.
                self.reload_classes();
                // A run with another home gets its classes one time here,
                // not again for each question.
                let classes = home.and_then(|home| {
                    self.classes
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                        .map(|classes| Box::new(classes.with_home(home.as_path())))
                });
                let mut state = self.lock();
                // A code that no live session and no list of refusals has.
                let id = SessionId(random::fresh(|v| {
                    let id = SessionId(v);
                    state.sessions.contains_key(&id) || state.denials.knows(id)
                }));
                state.sessions.insert(id, outbox.clone());
                state.denials.start(id, key.clone(), command, workspace);
                if let Some(info) = state.denials.info(id) {
                    broadcast(&mut state.watchers, &Batch::of(&Message::Session(info)));
                }
                Role::Session { id, key, classes }
            }
        };
    }

    /// Queue the question `ask` of the session `session`. pentd replaces
    /// the class and the menu of the ask with its own, from the classes of
    /// the session (`session_classes`) or else its own classes. An access
    /// in the pent class gets `NoAnswer`: nobody answers it.
    fn ask(
        self: &Arc<Self>,
        session: SessionId,
        key: &RuleKey,
        session_classes: Option<&Classes>,
        outbox: &Outbox,
        mut ask: pent_rules::Ask,
    ) {
        let decided = match session_classes {
            Some(classes) => Some(classes.decide(&ask.request)),
            None => self
                .classes
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map(|classes| classes.decide(&ask.request)),
        };
        let Some(decided) = decided else {
            reject(outbox, None, RejectReason::NoAnswer);
            return;
        };
        (ask.class, ask.menu) = decided;
        if ask.class == Class::Pent {
            reject(outbox, None, RejectReason::NoAnswer);
            return;
        }
        let mut state = self.lock();
        let (question, asked) = match state.queue.ask(session, key, ask) {
            Ok(asked) => asked,
            Err(reason) => {
                reject(outbox, None, reason);
                return;
            }
        };
        let id = question.id;
        let new = asked == Asked::New;
        let consult = new.then(|| question.clone());
        // pentd adds the number, the key and its menu, so a question can be
        // too long for one line where its ask was not. The context goes
        // first, also in the queue, so the question still goes. Else the
        // session gets a refusal in its place, and the order of the
        // numbers stays true. An open question that took a new context
        // ([`Asked::Context`]) loses it again in the same way.
        let mut message = Message::Question(question);
        let encoded = message.encode_line_shedding_context();
        let shed = !matches!(encoded, Ok((_, false)));
        if shed && asked != Asked::Open {
            state.queue.drop_context(id);
        }
        let Ok((line, _)) = encoded else {
            if new {
                state.queue.remove(id);
            }
            reject(outbox, None, RejectReason::TooLong);
            self.publish(&state);
            return;
        };
        let batch = Batch(line);
        outbox.send(batch.clone());
        // A watcher gets a new question, and an open question again when it
        // took a context: the monitor puts it in the place of the old one.
        if new || (asked == Asked::Context && !shed) {
            broadcast(&mut state.watchers, &batch);
        }
        if new {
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

    /// Ask the advisor about the new question `question`, in a blocking
    /// thread, and take its answer (see [`Hub::advised`]). Without an advisor
    /// nothing happens: the question waits for the human.
    fn consult(
        self: &Arc<Self>,
        question: pent_rules::Question,
        command: Vec<String>,
        reason: Option<pent_rules::AgentReason>,
    ) {
        let Some(advisor) = self.advisor.get() else {
            return;
        };
        let Some(ticket) = self.lock().queue.begin_consult(question.id) else {
            return;
        };
        let advisor = Arc::clone(advisor);
        let store = self.rules.clone();
        let profiles = self.profiles.clone();
        let hub = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(_slot) = hub.advisor_slots.acquire().await else {
                return;
            };
            // The question can close, or get a newer consult, while this one
            // waits for a place: then the advisor has nothing to do.
            if !hub.lock().queue.is_consult(question.id, ticket) {
                return;
            }
            let asked = question.clone();
            // The workspace of the run: pentd knows it until the log of the
            // run expires.
            let workspace = hub.lock().denials.workspace(asked.ask.session);
            let answer = tokio::task::spawn_blocking(move || {
                let ask = &asked.ask;
                let rules = advisor_rules(
                    store.as_ref(),
                    profiles.as_ref(),
                    &ask.key,
                    workspace.as_ref(),
                );
                let case = crate::advisor::advice::Case {
                    key: &ask.key,
                    command: &command,
                    program: &ask.program,
                    request: &ask.request,
                    class: ask.class,
                    rules: &rules,
                    reason: reason.as_ref(),
                };
                advisor.annotate(&case)
            })
            .await;
            match answer {
                Ok(Ok(note)) => hub.advised(&question, note, ticket),
                Ok(Err(e)) => tracing::warn!("question {}: {e}", question.id),
                Err(e) => tracing::error!("question {}: the advisor failed: {e}", question.id),
            }
        });
    }

    /// Take the annotation of the advisor for `question`: each watcher gets
    /// it, and the open question keeps it. It decides nothing: the human
    /// answers.
    pub(crate) fn advised(
        &self,
        question: &pent_rules::Question,
        note: pent_rules::AdvisorNote,
        ticket: u32,
    ) {
        let advice = pent_rules::Advice {
            id: question.id,
            note,
        };
        let mut state = self.lock();
        if !state.queue.set_advice(&advice, ticket) {
            // A human answered first, or it keeps a newer advice.
            return;
        }
        broadcast(&mut state.watchers, &Batch::of(&Message::Advice(advice)));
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
        self.apply(outbox, plan, Answerer::Client).await;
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
        self.apply(outbox, plan, Answerer::Session).await;
    }

    /// Keep the reason of a skip of the agent of `session`, and send the
    /// skip to the session, and to each watcher when the reason is new.
    fn skip(self: &Arc<Self>, session: SessionId, outbox: &Outbox, skip: Skip) {
        let mut state = self.lock();
        let new = match state.queue.skip(session, &skip) {
            Ok(new) => new,
            Err(reason) => {
                reject(outbox, Some(skip.id), reason);
                return;
            }
        };
        let batch = Batch::of(&Message::Skip(skip.clone()));
        outbox.send(batch.clone());
        // A repeat of the same reason goes to no watcher and to no advisor.
        if !new {
            return;
        }
        broadcast(&mut state.watchers, &batch);
        // The advisor reads the reason of the agent and gives its advice
        // again (at most `MAX_CONSULTS` times). The advice decides nothing.
        let question = state.queue.question(skip.id).cloned();
        let command = state
            .denials
            .info(session)
            .map(|info| info.command)
            .unwrap_or_default();
        drop(state);
        if let Some(question) = question {
            self.consult(question, command, Some(skip.reason));
        }
    }

    /// Resolve the checked answer `plan`, write its rule for `remember`,
    /// and send the verdicts. The caller holds `writes` when the scope is
    /// `remember`.
    async fn apply(&self, outbox: &Outbox, plan: Plan, answerer: Answerer) {
        let answer_id = plan.id;
        // `remember here` needs the workspace of the run of the question;
        // without it, pentd keeps no rule, and the answer holds for this
        // run (`rule_not_kept`).
        let workspace = match plan.scope {
            Scope::RememberHere => self.lock().denials.workspace(plan.session),
            Scope::Run | Scope::Remember => None,
        };
        let scope = match plan.scope {
            Scope::Remember if self.write_rule(&plan, None).await => Scope::Remember,
            Scope::RememberHere
                if workspace.is_some() && self.write_rule(&plan, workspace).await =>
            {
                Scope::RememberHere
            }
            Scope::Remember | Scope::RememberHere | Scope::Run => Scope::Run,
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
        if answerer == Answerer::Client && !state.watches(outbox) {
            to_answerer.0.push_str(&to_watchers.0);
        }
        // The answerer gets its batch first: when it watches, its
        // `RuleNotKept` must come before the verdicts of the broadcast.
        outbox.send(to_answerer);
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
        let Forget {
            key,
            target,
            workspace,
        } = forget;
        let file_key = key.clone();
        // The store removes the file when no rule is left, and it creates
        // no file for a key with no rule. A rule number names one target in
        // one workspace: the rules of the same target in another workspace
        // stay.
        let write = tokio::task::spawn_blocking(move || {
            let which = match &target {
                Some(target) => ForgetRules::Rule {
                    target,
                    workspace: workspace.as_ref(),
                },
                None => ForgetRules::All,
            };
            store.forget(&file_key, which)
        });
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
    async fn write_rule(&self, plan: &Plan, workspace: Option<pent_rules::RulePath>) -> bool {
        self.write_rules(&plan.key, vec![plan.rule(workspace)])
            .await
    }

    /// Write `rules` into the rule file of `key`, in one update. A rule
    /// replaces a rule of the same target and the same workspace, so a rule
    /// of one workspace never removes the rule of another one or the rule
    /// of each workspace. The caller holds `writes`.
    async fn write_rules(&self, key: &RuleKey, rules: Vec<Rule>) -> bool {
        let Some(store) = self.rules.clone() else {
            tracing::warn!("pentd cannot find the rule files; the answer is not kept");
            return false;
        };
        let file_key = key.clone();
        let write = tokio::task::spawn_blocking(move || {
            store.update(&file_key, |set| {
                for rule in rules {
                    set.rules
                        .retain(|r| r.target != rule.target || r.workspace != rule.workspace);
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

    /// The connection of `role`, which `outbox` reached, ended. Its
    /// watcher goes too, so the writer of the connection can end.
    pub(crate) fn end(&self, role: Role, outbox: &Outbox) {
        let mut state = self.lock();
        state.watchers.retain(|w| !w.same(outbox));
        if let Role::Session { id, .. } = role {
            let now = std::time::Instant::now();
            state.sessions.remove(&id);
            state.queue.end_session(id, now);
            // The watchers get the last events of the run before its end.
            flush(&mut state);
            let info = state.denials.info(id);
            state.denials.end(id, now);
            // The message keeps the workspace: pentd knows it until the log
            // of the run expires, and a late answer with the scope
            // `remember here` still keeps a rule of it.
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
        (false, Scope::Remember | Scope::RememberHere) => AnswerEnd::GoneButKept,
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

/// The rules that the advisor reads for a question of `key` in the
/// workspace `workspace`: the rules of the run, as `pent run` loads them
/// ([`run_rules`]): the own rules of the key, then the rules of its
/// profiles, each only when it holds in the workspace. With no store of the
/// profiles, only the own rules. A file that pent cannot read gives no
/// rule: the advisor only annotates, and it decides nothing.
fn advisor_rules(
    rules: Option<&RuleStore>,
    profiles: Option<&RuleStore>,
    key: &RuleKey,
    workspace: Option<&pent_rules::RulePath>,
) -> Vec<Rule> {
    let Some(rules) = rules else {
        return Vec::new();
    };
    let set = match profiles {
        Some(profiles) => run_rules(rules, profiles, key, workspace)
            .map(|(set, _)| set)
            .map_err(|e| e.to_string()),
        None => rules.load(key).map_err(|e| e.to_string()).map(|mut set| {
            set.rules.retain(|r| r.holds_in(workspace));
            set
        }),
    };
    match set {
        Ok(set) => set.rules,
        Err(e) => {
            tracing::warn!("the advisor gets no rules of {key}: {e}");
            Vec::new()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // a test fails on a value that it must not get
mod tests;
