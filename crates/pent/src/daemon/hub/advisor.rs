//! The advisor in pentd: the call for each new question, and the advice
//! that each watcher gets. The advisor gives an opinion; only a key of the
//! human accepts it.

use std::collections::HashMap;
use std::sync::Arc;

use pent_rules::{Message, QuestionId, Rule, RuleKey};
use pent_settings::RuleStore;

use super::outbox::{broadcast, Batch};
use super::Hub;
use crate::commands::rules::run_rules;

impl Hub {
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

    /// Ask the advisor about the new question `question`, in a blocking
    /// thread, and take its answer (see [`Hub::advised`]). Without an advisor
    /// nothing happens: the question waits for the human.
    pub(super) fn consult(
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
                // The start of a normal file, or the names of a normal
                // directory, for a summary of the content.
                let content = crate::advisor::content::content_of(&ask.request, ask.class);
                let case = crate::advisor::advice::Case {
                    key: &ask.key,
                    command: &command,
                    program: &ask.program,
                    request: &ask.request,
                    class: ask.class,
                    rules: &rules,
                    reason: reason.as_ref(),
                    content: content.as_deref(),
                };
                advisor.annotate(&case)
            })
            .await;
            match answer {
                Ok(Ok(opinion)) => hub.advised(&question, opinion, ticket),
                Ok(Err(e)) => tracing::warn!("question {}: {e}", question.id),
                Err(e) => tracing::error!("question {}: the advisor failed: {e}", question.id),
            }
        });
    }

    /// Take the opinion of the advisor for `question`: each watcher gets
    /// it, and the open question keeps it. It decides nothing: only a key of
    /// the human accepts it.
    fn advised(
        &self,
        question: &pent_rules::Question,
        opinion: crate::advisor::advice::Opinion,
        ticket: u32,
    ) {
        let advice = pent_rules::Advice {
            id: question.id,
            note: opinion.note,
            recommendation: Some(opinion.recommendation),
        };
        let mut state = self.lock();
        if !state.queue.set_advice(&advice, ticket) {
            // A human answered first, or it keeps a newer advice.
            return;
        }
        broadcast(&mut state.watchers, &Batch::of(&Message::Advice(advice)));
    }
}

/// The rules that the advisor reads for a question of `key` in the
/// workspace `workspace`: the rules of the run, as `pent run` loads them
/// ([`run_rules`]): the own rules of the key, then the rules of its
/// profiles, each only when it holds in the workspace. With no store of the
/// profiles, only the own rules. A file that pent cannot read gives no
/// rule: the advisor only advises, and it decides nothing.
pub(super) fn advisor_rules(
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
