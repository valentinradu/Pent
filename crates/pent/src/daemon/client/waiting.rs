//! The questions and the requests of the agent that wait on one connection
//! of a session, and the reply of pentd that ends each one.

use std::collections::{HashMap, VecDeque};

use pent_rules::{AgentFailure, Message, QuestionId, Source};

use super::{
    AgentKind, AgentOutcome, AgentReply, KeptVerdicts, PolicyReply, Reply, Step, MAX_KEPT_VERDICTS,
};

/// The questions that wait on one connection.
#[derive(Default)]
pub(super) struct Waiting {
    /// The questions that pentd did not number yet, in the order of the
    /// asks. pentd numbers them in the same order.
    pub(super) unnumbered: VecDeque<Reply>,
    /// The numbered questions. The same access asked twice has one number.
    pub(super) numbered: HashMap<QuestionId, Vec<Reply>>,
    /// Each verdict that arrives, for [`Session::take_verdicts`](super::Session::take_verdicts).
    pub(super) kept: KeptVerdicts,
    /// The requests of the agent that wait, for each question in the order
    /// of the requests. pentd handles the messages of one connection in
    /// order, so the next reply for a question is for the first request.
    pub(super) agent: HashMap<QuestionId, VecDeque<(AgentKind, AgentReply)>>,
    /// The questions about project policies with no number yet, in the
    /// order of the asks.
    pub(super) policy: VecDeque<PolicyReply>,
    /// The numbered questions about project policies.
    pub(super) policy_numbered: HashMap<QuestionId, PolicyReply>,
}

impl Waiting {
    /// Give each waiting question the error of a refusal.
    pub(super) fn fail_all(&mut self) {
        for reply in self.unnumbered.drain(..) {
            // The caller can be gone after its deadline.
            let _ = reply.send(Step::Done(None));
        }
        for reply in self.numbered.drain().flat_map(|(_, r)| r) {
            // The caller can be gone after its deadline.
            let _ = reply.send(Step::Done(None));
        }
        for (_, reply) in self.agent.drain().flat_map(|(_, r)| r) {
            // The agent can be gone after its wait.
            let _ = reply.send(Err(AgentFailure::NoPentd));
        }
        let policies = self.policy.drain(..);
        for reply in policies.chain(self.policy_numbered.drain().map(|(_, r)| r)) {
            // The run can be gone.
            let _ = reply.send(None);
        }
    }

    /// End the first request of the agent for `id`, when it has the kind
    /// `kind` (or any kind for `None`), with `outcome`.
    pub(super) fn end_agent(
        &mut self,
        id: QuestionId,
        kind: Option<AgentKind>,
        outcome: AgentOutcome,
    ) {
        let Some(waiting) = self.agent.get_mut(&id) else {
            return;
        };
        if waiting
            .front()
            .is_some_and(|(k, _)| kind.is_none_or(|want| *k == want))
        {
            if let Some((_, reply)) = waiting.pop_front() {
                // The agent can be gone after its wait.
                let _ = reply.send(outcome);
            }
        }
        if waiting.is_empty() {
            self.agent.remove(&id);
        }
    }

    /// Forget each numbered question whose callers are gone: their deadline
    /// passed. Thus a long run with many unanswered questions does not
    /// grow. The unnumbered replies stay, because their order matters.
    pub(super) fn forget_gone(&mut self) {
        self.numbered.retain(|_, replies| {
            replies.retain(|reply| !reply.is_closed());
            !replies.is_empty()
        });
    }

    /// Handle one message of pentd.
    pub(super) fn take(&mut self, message: Message) {
        match message {
            Message::Question(question) => {
                if let Some(reply) = self.unnumbered.pop_front() {
                    // The caller can be gone after its deadline.
                    let _ = reply.send(Step::Numbered(question.id));
                    self.numbered.entry(question.id).or_default().push(reply);
                }
                self.forget_gone();
            }
            Message::Verdict(verdict) => {
                if verdict.source == Source::Agent {
                    self.end_agent(verdict.id, Some(AgentKind::Deny), Ok(()));
                }
                for reply in self.numbered.remove(&verdict.id).unwrap_or_default() {
                    // The caller can be gone after its deadline.
                    let _ = reply.send(Step::Done(Some(verdict.clone())));
                }
                let mut kept = self
                    .kept
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if kept.len() >= MAX_KEPT_VERDICTS {
                    kept.pop_front();
                }
                kept.push_back(verdict);
            }
            // pentd refused an ask in place of a number. A refusal with a
            // number is for a request of the agent.
            Message::Rejected(rejected) => match rejected.id {
                None => {
                    if let Some(reply) = self.unnumbered.pop_front() {
                        // The caller can be gone after its deadline.
                        let _ = reply.send(Step::Done(None));
                    }
                }
                Some(id) => {
                    self.end_agent(id, None, Err(AgentFailure::Rejected(rejected.reason)));
                }
            },
            Message::Justify(justification) => {
                self.end_agent(justification.id, Some(AgentKind::Justify), Ok(()))
            }
            Message::PolicyQuestion(question) => {
                if let Some(reply) = self.policy.pop_front() {
                    self.policy_numbered.insert(question.id, reply);
                }
            }
            // pentd answers at once, with no number before it, when it
            // cannot keep the question.
            Message::PolicyAnswer(answer) => {
                let reply = match self.policy_numbered.remove(&answer.id) {
                    Some(reply) => Some(reply),
                    None => self.policy.pop_front(),
                };
                if let Some(reply) = reply {
                    // The run can be gone.
                    let _ = reply.send(Some(answer.choice));
                }
            }
            other => tracing::debug!("the session does not take {other:?}"),
        }
    }
}
