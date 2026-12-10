//! The sessions in pentd: the hold of a run, and the questions that it
//! asks. pentd computes the class and the menu of each question itself.

use std::sync::Arc;

use pent_rules::{Class, Hold, Message, RejectReason, RuleKey, SessionId};

use super::outbox::{broadcast, reject, Batch, Outbox};
use super::{Hub, Role};
use crate::daemon::classes::Classes;
use crate::daemon::queue::Asked;
use crate::daemon::random;

impl Hub {
    /// Take the hold of a connection. Only the first message may hold; a
    /// later hold gets `NotPermitted`.
    pub(super) fn hold(&self, role: &mut Role, outbox: &Outbox, hold: Hold) {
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
    pub(super) fn ask(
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
}
