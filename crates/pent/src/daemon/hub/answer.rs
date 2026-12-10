//! The answers in pentd: the check of an answer, the write of its rule, the
//! verdicts, the deny and the skip of the agent, and the forget of rules.

use std::collections::HashMap;
use std::sync::Arc;

use pent_rules::{
    Answer, Forget, Forgotten, Message, QuestionId, RejectReason, Rule, RuleKey, Scope, SessionId,
    Skip, Verdict,
};
use pent_settings::ForgetRules;

use super::outbox::{broadcast, reject, rejected, send, Batch, Outbox};
use super::Hub;
use crate::daemon::queue::Plan;

impl Hub {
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
    pub(super) async fn answer(&self, outbox: &Outbox, answer: &Answer) {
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
    /// ([`crate::daemon::queue::Queue::check_agent_deny`]). The session gets the
    /// verdict as the session of the question; a refusal goes to it with
    /// the number. The deny has the scope `run` and writes no rule, so it
    /// does not wait for `writes`: a slow write of another answer must not
    /// make the agent wait past its time.
    pub(super) async fn agent_deny(&self, session: SessionId, outbox: &Outbox, id: QuestionId) {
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
    pub(super) fn skip(self: &Arc<Self>, session: SessionId, outbox: &Outbox, skip: Skip) {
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
    pub(super) async fn forget(&self, outbox: &Outbox, forget: Forget) {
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
}

/// Who sent an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Answerer {
    /// A client of `pentd.sock` (`pent monitor`, `pent deny`).
    Client,
    /// A session, for its agent.
    Session,
}

/// What the client that answered gets besides the verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AnswerEnd {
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
pub(super) fn answer_end(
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
