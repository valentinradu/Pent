//! The chain of deciders of `pent run` (`docs/design/pent.md`, section 7),
//! and the grants that the rules give to the static layers.
//!
//! The order of the chain: the pent class, the layers of the policy
//! ([`Policy`]: the flags of `pent run`, then the global layer, and the
//! project layers that can only narrow), the answers of this run, and last
//! a question to pentd. The flags come before the global layer: the user
//! gave them for this run. A verdict of `ask` goes on to the answers.
//!
//! The rules also go into the static layers at the start: Landlock, the
//! list of the proxy, the list of the Unix sockets and the list of the
//! ports. A static layer cannot make a hole in a grant, so an allow rule
//! with a deny rule inside its width does not go into a static layer
//! (`RuleSet::is_whole`).

mod events;
mod flags;
mod grants;
mod proxy;
mod recent;
mod sandbox;

use std::sync::Mutex;
use std::time::Duration;

use pent_rules::{
    is_exact, Access, Ask, Class, Context, Deadline, DecidedBy, Decision, Layer, LayerSource,
    Policy, PolicyVerdict, QuestionId, Request, Rule, RuleKey, RuleSet, Sensitivity, SessionId,
    Timestamp,
};
use pent_sandbox::Caller;

use crate::daemon::classes::Classes;
use crate::daemon::client::{self, Session};

pub(crate) use flags::{flag_warnings, FlagLists};
pub(crate) use grants::{Grants, HeldBack, PathKind};
pub(crate) use proxy::ProxyDecider;
use recent::Recent;
pub(crate) use sandbox::{question_limit, SandboxDecider};

/// The answers of one run: the rules of the verdicts, and the question of
/// each rule at the same place.
struct Answers {
    rules: RuleSet,
    questions: Vec<QuestionId>,
    /// The same questions, for a quick check of a verdict that came before.
    kept: std::collections::HashSet<QuestionId>,
}

impl Answers {
    /// Keep the verdict `verdict`, one time for each question.
    fn keep(&mut self, verdict: &pent_rules::Verdict) {
        if !self.kept.insert(verdict.id) {
            return;
        }
        self.rules.rules.push(Rule {
            target: verdict.target.clone(),
            decision: verdict.decision,
            workspace: None,
        });
        self.questions.push(verdict.id);
    }
}

/// The index of the flags in the user layers of [`Decider::policy`].
pub(crate) const FLAGS: usize = 0;
/// The index of the global layer in the user layers of
/// [`Decider::policy`].
pub(crate) const GLOBAL: usize = 1;

/// The chain of deciders of one run.
pub(crate) struct Decider {
    /// The key of the run.
    key: RuleKey,
    /// The layers: the flags of `pent run` and the global layer (as `pent
    /// run` read it at the start), then the project layers.
    policy: Policy,
    /// The answers of this run, of each scope, with their questions. pentd
    /// writes the rules of the scope "remember"; this list applies them at
    /// once.
    answers: Mutex<Answers>,
    /// The classes of the user, or `None` when the home directory is not
    /// known.
    classes: Option<Classes>,
    /// The hold on pentd, or `None` when the run has no key.
    session: Option<Session>,
    /// The recent decisions of the hooks, oldest first, at most
    /// [`MAX_HOOKED`]. The event of a hook comes later from the static
    /// layer (the proxy), and it takes its cause from here: an answer or a
    /// deadline has a question that the chain alone cannot know again.
    hooked: Mutex<std::collections::VecDeque<Hooked>>,
    /// The refusals of the run, for `run.sock`. No decision reads them.
    refusals: Mutex<crate::agent::DenialLog>,
    /// The recent decisions of each program: the earlier accesses in the
    /// context of a question. No decision reads them.
    recent: Mutex<Recent>,
    /// The requests with a question that waits now. A second question for
    /// the same request reads no facts: pentd keeps the first one.
    asking: Mutex<std::collections::HashSet<Request>>,
}

/// A request in [`Decider::asking`] while its question waits. The drop
/// takes it out, also when the wait ends early.
struct Asking<'a> {
    set: &'a Mutex<std::collections::HashSet<Request>>,
    request: Request,
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        self.set
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.request);
    }
}

/// The most hook decisions that wait for their event.
const MAX_HOOKED: usize = 1024;

/// How long a hook decision waits for its event. The event comes at once
/// after the decision; an entry that waits longer has no event (for
/// example a TLS SNI name, whose event names the request), and a later
/// event must not take its cause.
const HOOKED_LIFE: Duration = Duration::from_secs(10);

/// One hook decision that waits for its event.
struct Hooked {
    request: Request,
    decided_by: DecidedBy,
    at: std::time::Instant,
}

impl Decider {
    /// A chain with the flags `flags` and the global layer `rules`, and no
    /// project layer.
    pub(crate) fn new(
        flags: RuleSet,
        rules: RuleSet,
        classes: Option<Classes>,
        session: Option<Session>,
    ) -> Self {
        let answers = RuleSet::new(rules.key.clone());
        Self {
            key: rules.key.clone(),
            policy: Policy {
                user: vec![
                    Layer {
                        source: LayerSource::Flags,
                        set: flags,
                    },
                    Layer {
                        source: LayerSource::Global,
                        set: rules,
                    },
                ],
                narrow: Vec::new(),
            },
            answers: Mutex::new(Answers {
                rules: answers,
                questions: Vec::new(),
                kept: std::collections::HashSet::new(),
            }),
            classes,
            session,
            hooked: Mutex::new(std::collections::VecDeque::new()),
            refusals: Mutex::new(crate::agent::DenialLog::default()),
            recent: Mutex::new(Recent::default()),
            asking: Mutex::new(std::collections::HashSet::new()),
        }
    }

    /// The refusals of the run for the agent, and the number of refusals
    /// that left the list (see [`crate::agent::DenialLog`]).
    pub(crate) fn agent_denials(&self) -> (Vec<pent_rules::AgentDenial>, u64) {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .list()
    }

    /// The refusals of the run at or after the mark of the client, for
    /// `pent denials --new` (see [`crate::agent::DenialLog::since`]).
    pub(crate) fn agent_new_denials(
        &self,
        mark: Option<pent_rules::Mark>,
    ) -> (Vec<pent_rules::AgentDenial>, pent_rules::Mark, bool) {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .since(mark)
    }

    /// Relay a deny of the agent to pentd (see [`Session::agent_deny`]).
    pub(crate) async fn agent_deny(&self, id: QuestionId) -> crate::daemon::client::AgentOutcome {
        match &self.session {
            Some(session) => session.agent_deny(id).await,
            None => Err(pent_rules::AgentFailure::NoPentd),
        }
    }

    /// Relay a justification of the agent to pentd (see [`Session::agent_justify`]).
    pub(crate) async fn agent_justify(
        &self,
        justification: pent_rules::Justify,
    ) -> crate::daemon::client::AgentOutcome {
        match &self.session {
            Some(session) => session.agent_justify(justification).await,
            None => Err(pent_rules::AgentFailure::NoPentd),
        }
    }

    /// The key of the run.
    pub(crate) const fn key(&self) -> &RuleKey {
        &self.key
    }

    /// The chain with the project layers `layers`: each can only narrow.
    pub(crate) fn with_projects(mut self, layers: Vec<Layer>) -> Self {
        self.policy.narrow = layers;
        self
    }

    /// The layers of the run.
    pub(crate) const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The classes of the user, or `None` when the home directory is not
    /// known.
    pub(crate) const fn classes(&self) -> Option<&Classes> {
        self.classes.as_ref()
    }

    /// The rules of the user layer `index` ([`FLAGS`] or [`GLOBAL`]).
    fn user_set(&self, index: usize) -> Option<&RuleSet> {
        self.policy.user.get(index).map(|layer| &layer.set)
    }

    /// Wait until the events of the run left for pentd. See
    /// [`Session::flush`].
    pub(crate) async fn flush(&self) {
        if let Some(session) = &self.session {
            session.flush().await;
        }
    }

    /// What decides `request` with no question, or `None` when only a
    /// question can decide it.
    ///
    /// Only an exact rule or an exact answer allows a sensitive access; a
    /// wider one that contains it does not. A deny of any width refuses
    /// it. A flag allows it: the user named the path for this run. A
    /// verdict of `ask` of the layers goes on to the answers of the run.
    pub(crate) fn known(&self, request: &Request) -> Option<DecidedBy> {
        let class = self.class(request);
        if class == Some(Class::Pent) {
            return Some(match request {
                Request::File { .. } => DecidedBy::Hidden,
                _ => DecidedBy::Base(Decision::Deny),
            });
        }
        let sensitive = matches!(class, Some(Class::Sensitive(_)));
        let access = request.as_access();
        if let Some(found) = self.policy.verdict(&access, sensitivity_of(class)) {
            let decision = match found.verdict {
                PolicyVerdict::Allow => Some(Decision::Allow),
                PolicyVerdict::Deny => Some(Decision::Deny),
                PolicyVerdict::Ask => None,
            };
            if let Some(decision) = decision {
                return Some(match found.layer.source {
                    LayerSource::Flags => DecidedBy::Flag(decision),
                    LayerSource::Global | LayerSource::Project(_) => DecidedBy::Rule(decision),
                });
            }
        }
        let mut answers = self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A late verdict (its access stopped the wait at the deadline)
        // applies now, so a later try gets the answer with no new question.
        if let Some(session) = &self.session {
            for verdict in session.take_verdicts() {
                answers.keep(&verdict);
            }
        }
        let decision = decide_in(&answers.rules, &access, sensitive)?;
        // The event names one answer that alone gives the same decision:
        // the first that covers the access with that decision, in one pass.
        // For a sensitive access, only an exact answer allows, but a deny
        // of any width refuses (see `decide_in`).
        answers
            .rules
            .rules
            .iter()
            .zip(&answers.questions)
            .find(|(rule, _)| {
                rule.decision == decision
                    && (decision == Decision::Deny || !sensitive || is_exact(&rule.target))
                    && rule.covers(&access)
            })
            .map(|(_, question)| DecidedBy::Answer {
                question: *question,
                decision,
            })
    }

    /// Decide `request` of `caller` for a hook: with the chain when it
    /// knows the answer, else with a question to pentd that waits until
    /// the answer, or at most `limit` in a test. A drop of the future stops
    /// the wait; the question stays open. The hook sends no event itself: its static layer sends
    /// one, and [`Decider::report_watch`] gives it this cause.
    pub(crate) async fn decide(
        &self,
        caller: &Caller,
        request: Request,
        limit: Option<Duration>,
    ) -> DecidedBy {
        let decided_by = match self.known(&request) {
            Some(known) => known,
            None => self.ask(caller, &request, limit).await,
        };
        let mut hooked = self
            .hooked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if hooked.len() >= MAX_HOOKED {
            hooked.pop_front();
        }
        hooked.push_back(Hooked {
            request,
            decided_by,
            at: std::time::Instant::now(),
        });
        decided_by
    }

    /// Take the oldest hook decision of `request` with the decision
    /// `decision`.
    fn take_hooked(&self, request: &Request, decision: Decision) -> Option<DecidedBy> {
        let mut hooked = self
            .hooked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hooked.retain(|h| h.at.elapsed() < HOOKED_LIFE);
        let refusal = decision == Decision::Deny;
        let place = hooked
            .iter()
            .position(|h| h.request == *request && h.decided_by.is_refusal() == refusal)?;
        hooked.remove(place).map(|h| h.decided_by)
    }

    /// The context of a question of `caller` for `request` of the class
    /// `class`, and the mark of the wait of the question. Only the first
    /// question of a request that waits reads `/proc`, and a request in the
    /// pent class reads nothing: pentd refuses it, so nobody sees the
    /// facts.
    fn context_of<'a>(
        &'a self,
        caller: &Caller,
        request: &Request,
        class: Class,
    ) -> (Context, Option<Asking<'a>>) {
        let first = self
            .asking
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(request.clone());
        if !first {
            return (Context::default(), None);
        }
        let asking = Asking {
            set: &self.asking,
            request: request.clone(),
        };
        if class == Class::Pent {
            return (Context::default(), Some(asking));
        }
        let (chain, cwd) = caller.facts();
        let earlier = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .of(caller.name());
        (Context::new(chain, cwd, earlier), Some(asking))
    }

    /// Ask pentd, and keep the verdict for the rest of the run.
    async fn ask(&self, caller: &Caller, request: &Request, limit: Option<Duration>) -> DecidedBy {
        let (Some(session), Ok(deadline)) = (&self.session, limit.map(Deadline::new).transpose())
        else {
            return DecidedBy::Base(Decision::Deny);
        };
        // pentd replaces the class and the menu with its own; these are
        // only for a reader of the line.
        let (class, menu) = self.classes.as_ref().map_or_else(
            || {
                (
                    Class::Normal,
                    vec![pent_rules::exact_target(&request.as_access())],
                )
            },
            |classes| classes.decide(request),
        );
        // The facts come from `/proc` only here, when a question is
        // necessary.
        let (context, _asking) = self.context_of(caller, request, class);
        let ask = Ask {
            session: SessionId(0),
            key: self.key.clone(),
            program: caller.name().to_string(),
            context,
            request: request.clone(),
            class,
            menu,
            asked: Timestamp::now(),
            deadline,
        };
        match session.ask(ask).await {
            client::Outcome::Answered(verdict) => {
                self.answers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .keep(&verdict);
                DecidedBy::Answer {
                    question: verdict.id,
                    decision: verdict.decision,
                }
            }
            client::Outcome::Deadline(Some(question)) => DecidedBy::Deadline { question },
            // No number and no verdict: no question covers the access.
            client::Outcome::Deadline(None) | client::Outcome::Unavailable => {
                DecidedBy::Base(Decision::Deny)
            }
        }
    }

    /// The class of `request`, or `None` when the home directory is not
    /// known.
    fn class(&self, request: &Request) -> Option<Class> {
        self.classes.as_ref().map(|c| c.decide(request).0)
    }
}

/// The class of an access for the allow rules.
pub(crate) const fn sensitivity_of(class: Option<Class>) -> Sensitivity {
    if matches!(class, Some(Class::Sensitive(_))) {
        Sensitivity::Sensitive
    } else {
        Sensitivity::Normal
    }
}

/// The decision of `rules` for `access`. For a sensitive access, an allow
/// counts only when an exact rule gives it.
fn decide_in(rules: &RuleSet, access: &Access<'_>, sensitive: bool) -> Option<Decision> {
    let decision = rules.decide(access)?;
    if decision == Decision::Deny || !sensitive {
        return Some(decision);
    }
    rules.decide_where(access, |rule| is_exact(&rule.target))
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
