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

mod advisor;
mod answer;
mod outbox;
mod session;
mod watchers;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use pent_rules::{Message, RejectReason, RuleKey, SessionId, SessionInfo};
use pent_settings::RuleStore;
use tokio::sync::watch;

pub(crate) use outbox::Outbox;
use outbox::{broadcast, reject, Batch, Watcher};
use watchers::flush;

use super::classes::Classes;
use super::denials::Denials;
use super::queue::Queue;

/// How many messages wait for one connection before pentd closes it.
const OUTBOX_LEN: usize = 256;

/// How often pentd sends the new events to the watchers.
pub(crate) const FLUSH_EVERY: std::time::Duration = std::time::Duration::from_millis(200);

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
    /// The events above [`MAX_PENDING`](watchers::MAX_PENDING) since the last flush.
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
const ADVISOR_CALLS: usize = 2;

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
        /// [`Hold::Run`](pent_rules::Hold::Run)): the classes of pentd with the views of that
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
        let is_session = matches!(role, Role::Session { .. });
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
                if is_session {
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
                self.event(*id, event);
            }
            Message::Questions | Message::Denials(_) | Message::Forget(_) | Message::Watch
                if is_session =>
            {
                reject(outbox, None, RejectReason::NotPermitted);
            }
            Message::Questions => self.send_questions(outbox),
            Message::Denials(session) => self.send_denials(outbox, session),
            Message::Forget(forget) => self.forget(outbox, forget).await,
            Message::Watch => self.watch(outbox),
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // a test fails on a value that it must not get
mod tests;
