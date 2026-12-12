//! The questions about project policies in pentd: a run waits at its start
//! for the human, and `pent monitor` signs the policy or declines it
//! (`docs/design/pent.md`, section 12.1).
//!
//! pentd only relays. It keeps no rule and decides nothing: `pent run`
//! checks the signature again after the answer, so an answer of
//! [`PolicyChoice::Signed`](pent_rules::PolicyChoice::Signed) with no valid
//! signature gives the run the last signed copy.

use pent_rules::{
    Message, PolicyAnswer, PolicyAsk, PolicyChoice, PolicyQuestion, QuestionId, RejectReason,
    RuleKey, SessionId,
};

use super::outbox::{broadcast, reject, Batch, Outbox};
use super::{Hub, State};

/// The most open questions about project policies for one session. A run
/// asks about one folder at a time.
pub(super) const MAX_FOR_SESSION: usize = 8;

impl Hub {
    /// Give the policy `ask` of the session `session` a number, and send
    /// the question to the session and to each watcher. A question that
    /// cannot be one line, or above [`MAX_FOR_SESSION`], gets the answer
    /// `Verified` at once: the run uses the last signed copy, as with no
    /// monitor. A refusal with no number would go to an access that
    /// waits.
    pub(super) fn policy_ask(
        &self,
        session: SessionId,
        key: &RuleKey,
        outbox: &Outbox,
        ask: PolicyAsk,
    ) {
        let mut state = self.lock();
        let open = state.policies.values().filter(|q| q.session == session);
        let full = open.count() >= MAX_FOR_SESSION;
        let id = state.queue.reserve();
        let verified = Message::PolicyAnswer(PolicyAnswer {
            id,
            choice: PolicyChoice::Verified,
        });
        if full {
            state.queue.release(id);
            outbox.send(Batch::of(&verified));
            return;
        }
        let question = PolicyQuestion {
            id,
            session,
            key: key.clone(),
            ask,
        };
        let Ok(line) = Message::PolicyQuestion(question.clone()).encode_line() else {
            state.queue.release(id);
            outbox.send(Batch::of(&verified));
            return;
        };
        state.policies.insert(id, question);
        let batch = Batch(line);
        outbox.send(batch.clone());
        broadcast(&mut state.watchers, &batch);
        self.new_questions.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// Take the answer of a client to a policy question: send it to the
    /// session that waits and to each watcher, and close the question.
    pub(super) fn policy_answer(&self, outbox: &Outbox, answer: PolicyAnswer) {
        let mut state = self.lock();
        let Some(question) = state.policies.remove(&answer.id) else {
            reject(outbox, Some(answer.id), RejectReason::UnknownQuestion);
            return;
        };
        state.queue.release(answer.id);
        let batch = Batch::of(&Message::PolicyAnswer(answer));
        if let Some(session) = state.sessions.get(&question.session) {
            session.send(batch.clone());
        }
        broadcast(&mut state.watchers, &batch);
        if !state.watches(outbox) {
            outbox.send(batch);
        }
    }
}

/// Close the policy questions of the session `session`, which ended. Each
/// watcher gets `Gone` for each one.
pub(super) fn end_policies(state: &mut State, session: SessionId) {
    let gone: Vec<QuestionId> = state
        .policies
        .values()
        .filter(|q| q.session == session)
        .map(|q| q.id)
        .collect();
    let mut batch = Batch::default();
    for id in gone {
        state.policies.remove(&id);
        state.queue.release(id);
        batch.push(&Message::Gone(id));
    }
    broadcast(&mut state.watchers, &batch);
}
