//! The queue of questions in pentd. The module has no I/O, so the tests
//! cover each rule without a socket.
//!
//! - **The codes and the order.** Each question gets a random code
//!   ([`random::fresh`]) that no open question has. The queue keeps the
//!   questions in the order of the asks, not in the order of the codes.
//!
//! - **One question for a group.** The same access of the same session is
//!   one question. An answer resolves each open question of the same key
//!   that its target covers: with the scope `remember` in each session,
//!   with the scope `run` only in the session of the question.
//! - **A sensitive question** is resolved only by an answer that names its
//!   exact target. pentd computes that target from the access, not from the
//!   menu that the session sent, so a menu with a wider entry does not help.
//!   A wider answer to another question never resolves it either.
//! - **pentd checks each answer:** the question exists, the `MenuIndex` is
//!   in its menu, the source is the human (the advisor runs in pentd), and
//!   the target has the kind of the access and covers it.
//! - **One run has at most [`MAX_OPEN_PER_SESSION`] open questions.** An
//!   index finds the same access again without a scan.
//! - **The deadline is the work of `pent run`:** the access gets the error
//!   of a refusal there, and the question stays open here. A late answer
//!   with the scope `remember` becomes a rule.
//! - **A question of a session that ended** stays open for [`ORPHAN_TTL`],
//!   so a late answer still becomes a rule. Then the queue drops it.
//! - **The agent of a session** can deny or skip only a question of that
//!   session ([`Queue::check_agent_deny`], [`Queue::skip`]). Its deny holds
//!   for this run and for the exact target.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

use super::random;
use pent_rules::{
    exact_target, Access, Advice, AgentReason, Answer, Ask, Class, Decision, MenuIndex, Question,
    QuestionId, RejectReason, Request, Rule, RuleKey, RuleSet, Scope, SessionId, Skip, Source,
    Target, Verdict,
};

/// How long a question of a session that ended stays open.
pub(crate) const ORPHAN_TTL: Duration = Duration::from_secs(5 * 60);

/// One open question.
#[derive(Debug, Clone)]
struct Entry {
    question: Question,
    /// When the session of the question ended, or `None` while it runs.
    orphaned: Option<std::time::Instant>,
    /// The reason of the agent of the session, after a skip. It is
    /// untrusted.
    reason: Option<AgentReason>,
    /// The advice of the advisor.
    advice: Option<Advice>,
    /// The number of the newest consult of the advisor.
    consult: u32,
    /// The number of the consult of `advice`. An advice replaces only an
    /// advice of an older consult, so a slow old consult cannot replace a
    /// newer advice, and an old advice stays until a newer one comes.
    advised: u32,
}

/// The most consults of the advisor for one question: the first one, and
/// one for each of three new reasons of the agent.
pub(crate) const MAX_CONSULTS: u32 = 4;

/// The most open questions of one session. A run waits on far fewer; the
/// limit stops a faulty run from making pentd grow without a limit.
pub(crate) const MAX_OPEN_PER_SESSION: usize = 1024;

/// An answer that [`Queue::check`] accepted, before pentd resolves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The answered question.
    pub(crate) id: QuestionId,
    /// The key of the answered question.
    pub(crate) key: RuleKey,
    /// The session of the answered question.
    pub(crate) session: SessionId,
    /// The target of the answer.
    pub(crate) target: Target,
    /// Allow or deny.
    pub(crate) decision: Decision,
    /// The scope that the answer asks for.
    pub(crate) scope: Scope,
    /// Who answered.
    pub(crate) source: Source,
}

impl Plan {
    /// The rule of the answer, for the workspace `workspace` (`None`: each
    /// workspace).
    pub(crate) fn rule(&self, workspace: Option<pent_rules::RulePath>) -> Rule {
        Rule {
            target: self.target.clone(),
            decision: self.decision,
            source: self.source,
            created: SystemTime::now(),
            workspace,
        }
    }

    /// The verdict of the answer for its own question, with `scope`.
    pub(crate) fn verdict(&self, scope: Scope) -> Verdict {
        Verdict {
            id: self.id,
            decision: self.decision,
            target: self.target.clone(),
            scope,
            source: self.source,
        }
    }
}

/// An answer as it resolves the open questions: the key and the session of
/// the answered question, the target, the decision and the scope.
/// `pent monitor` uses the same rule to count what an answer would resolve.
#[derive(Debug, Clone)]
pub(crate) struct Resolving<'a> {
    key: &'a RuleKey,
    session: SessionId,
    target: &'a Target,
    scope: Scope,
    /// A rule set with the one rule of the answer, built one time.
    covering: RuleSet,
}

impl<'a> Resolving<'a> {
    /// An answer for the question of `key` and `session`, with `target`,
    /// `decision` and the scope that holds.
    pub(crate) fn new(
        key: &'a RuleKey,
        session: SessionId,
        target: &'a Target,
        decision: Decision,
        scope: Scope,
    ) -> Self {
        Self {
            key,
            session,
            target,
            scope,
            covering: covering_set(key, target, decision),
        }
    }

    /// Return true if this answer resolves the open question `other`: the
    /// same key, and with the scope `run` the same session; the target
    /// covers the access; and a sensitive question needs its own exact
    /// target.
    pub(crate) fn resolves(&self, other: &Ask) -> bool {
        let same_group = other.key == *self.key
            && (self.scope == Scope::Remember || other.session == self.session);
        let access = other.request.as_access();
        let covered = self.covering.decide(&access).is_some();
        let allowed =
            !matches!(other.class, Class::Sensitive(_)) || exact_target(&access) == *self.target;
        same_group && covered && allowed
    }
}

/// The result of an accepted answer, for the tests.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Resolution {
    /// The key of the answered question.
    pub(crate) key: RuleKey,
    /// The rule to write, for the scope `remember`.
    pub(crate) rule: Option<Rule>,
    /// Each resolved question, its session and its verdict.
    pub(crate) verdicts: Vec<(SessionId, Verdict)>,
}

/// What [`Queue::ask`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// A new question.
    New,
    /// The question was open already, with no change.
    Open,
    /// The question was open with no context, and it took the context of
    /// the new ask.
    Context,
}

/// The queue.
#[derive(Debug, Default)]
pub(crate) struct Queue {
    /// The place of the next question in the order of the asks.
    next_seq: u64,
    /// The open questions, in the order of the asks.
    open: BTreeMap<u64, Entry>,
    /// The place of each open question in `open`.
    seq_of: HashMap<QuestionId, u64>,
    /// The open question of each access of each session.
    index: HashMap<(SessionId, Request), QuestionId>,
    /// The number of open questions of each session.
    per_session: HashMap<SessionId, usize>,
}

impl Queue {
    /// Add the question `ask` of `session`, with the key of that session.
    /// pentd gives the session and the key, so the values in `ask` do not
    /// count. Returns the question and what changed. The same access of the
    /// same session gives the open question again. When the open question
    /// has no context and `ask` has one, the question takes that context
    /// ([`Asked::Context`]): the first caller of a request can send its ask
    /// with no context while a second caller reads `/proc`.
    ///
    /// # Errors
    /// Returns `TooMany` when the session has [`MAX_OPEN_PER_SESSION`] open
    /// questions.
    pub(crate) fn ask(
        &mut self,
        session: SessionId,
        key: &RuleKey,
        mut ask: Ask,
    ) -> Result<(Question, Asked), RejectReason> {
        ask.session = session;
        ask.key = key.clone();
        if let Some(id) = self.index.get(&(session, ask.request.clone())).copied() {
            if let Some(entry) = self.entry_mut(id) {
                let open = &mut entry.question.ask.context;
                if open.is_empty() && !ask.context.is_empty() {
                    *open = ask.context;
                    return Ok((entry.question.clone(), Asked::Context));
                }
                return Ok((entry.question.clone(), Asked::Open));
            }
        }
        let count = self.per_session.entry(session).or_default();
        if *count >= MAX_OPEN_PER_SESSION {
            return Err(RejectReason::TooMany);
        }
        *count = count.saturating_add(1);
        let id = QuestionId(random::fresh(|v| self.seq_of.contains_key(&QuestionId(v))));
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.seq_of.insert(id, seq);
        self.index.insert((session, ask.request.clone()), id);
        let question = Question { id, ask };
        self.open.insert(
            seq,
            Entry {
                question: question.clone(),
                orphaned: None,
                reason: None,
                advice: None,
                consult: 0,
                advised: 0,
            },
        );
        Ok((question, Asked::New))
    }

    /// Check `answer` without a change to the queue.
    ///
    /// # Errors
    /// Returns the reason when the source is not the human, when the
    /// question is not open, when the `MenuIndex` is not in its menu, or
    /// when the target does not fit the question: a sensitive question
    /// takes only its exact target, and each target must have the kind of
    /// the access and cover it. pentd computes these from the access, not
    /// from the menu that the session sent.
    pub(crate) fn check(&self, answer: &Answer) -> Result<Plan, RejectReason> {
        if answer.source != Source::Human {
            return Err(RejectReason::NotHuman);
        }
        let entry = self.entry(answer.id).ok_or(RejectReason::UnknownQuestion)?;
        let ask = &entry.question.ask;
        let target = ask
            .menu
            .get(usize::from(answer.width.0))
            .cloned()
            .ok_or(RejectReason::BadWidth)?;
        let access = ask.request.as_access();
        if matches!(ask.class, Class::Sensitive(_)) && target != exact_target(&access) {
            return Err(RejectReason::BadWidth);
        }
        let same_kind = match (&target, &access) {
            (Target::File { kind, .. }, Access::File { kind: want, .. }) => kind == want,
            _ => true,
        };
        let covers = covering_set(&ask.key, &target, answer.decision)
            .decide(&access)
            .is_some();
        if !same_kind || !covers {
            return Err(RejectReason::BadWidth);
        }
        Ok(Plan {
            id: answer.id,
            key: ask.key.clone(),
            session: ask.session,
            target,
            decision: answer.decision,
            scope: answer.scope,
            source: answer.source,
        })
    }

    /// Resolve `plan` with `scope`: the answered question, and each open
    /// question of the same key that the target covers, in each session for
    /// `remember` and in the session of the question for `run`. pentd calls
    /// this after the write of the rule, with `run` when the write failed.
    pub(crate) fn resolve(&mut self, plan: &Plan, scope: Scope) -> Vec<(SessionId, Verdict)> {
        let answer = Resolving::new(&plan.key, plan.session, &plan.target, plan.decision, scope);
        let resolved: Vec<QuestionId> = self
            .open
            .values()
            .filter(|e| e.question.id == plan.id || answer.resolves(&e.question.ask))
            .map(|e| e.question.id)
            .collect();
        let mut verdicts = Vec::with_capacity(resolved.len());
        for id in resolved {
            if let Some(entry) = self.take(id) {
                verdicts.push((
                    entry.question.ask.session,
                    Verdict {
                        id,
                        ..plan.verdict(scope)
                    },
                ));
            }
        }
        verdicts
    }

    /// Check `answer` and resolve it with its own scope, for the tests.
    ///
    /// # Errors
    /// Returns the errors of [`Queue::check`].
    #[cfg(test)]
    pub(crate) fn answer(&mut self, answer: &Answer) -> Result<Resolution, RejectReason> {
        let plan = self.check(answer)?;
        let verdicts = self.resolve(&plan, plan.scope);
        Ok(Resolution {
            key: plan.key.clone(),
            rule: (plan.scope == Scope::Remember).then(|| plan.rule(None)),
            verdicts,
        })
    }

    /// Remove the question `id`, for a question that pentd cannot send.
    pub(crate) fn remove(&mut self, id: QuestionId) {
        self.take(id);
    }

    /// Remove the context of the open question `id`: its line with the
    /// context is too long.
    pub(crate) fn drop_context(&mut self, id: QuestionId) {
        if let Some(entry) = self.seq_of.get(&id).and_then(|seq| self.open.get_mut(seq)) {
            entry.question.ask.context = pent_rules::Context::default();
        }
    }

    /// The open question `id`.
    fn entry(&self, id: QuestionId) -> Option<&Entry> {
        self.seq_of.get(&id).and_then(|seq| self.open.get(seq))
    }

    /// The open question `id` of the live session `session`. A question of
    /// another session, or of a session that ended, gives
    /// `UnknownQuestion`, as a code that does not exist: the agent of one
    /// run learns nothing of the questions of another run.
    fn own_entry(&self, session: SessionId, id: QuestionId) -> Result<&Entry, RejectReason> {
        self.entry(id)
            .filter(|e| e.question.ask.session == session && e.orphaned.is_none())
            .ok_or(RejectReason::UnknownQuestion)
    }

    /// Check a deny of the agent of `session` for its question `id`,
    /// without a change to the queue. The deny holds for this run
    /// ([`Scope::Run`]) and for the exact target (the first place of the
    /// menu), and its source is [`Source::Agent`].
    ///
    /// # Errors
    /// Returns `UnknownQuestion` when `id` is not an open question of
    /// `session`, and the reasons of [`Queue::check`].
    pub(crate) fn check_agent_deny(
        &self,
        session: SessionId,
        id: QuestionId,
    ) -> Result<Plan, RejectReason> {
        self.own_entry(session, id)?;
        let mut plan = self.check(&Answer {
            id,
            decision: Decision::Deny,
            width: MenuIndex(0),
            scope: Scope::Run,
            source: Source::Human,
        })?;
        plan.source = Source::Agent;
        Ok(plan)
    }

    /// Keep the reason of a skip of the agent of `session`. A later skip
    /// of the same question replaces the reason. Returns true when the
    /// reason is new: a repeat of the same reason changes nothing.
    ///
    /// # Errors
    /// Returns `UnknownQuestion` when the question is not an open question
    /// of `session`.
    pub(crate) fn skip(&mut self, session: SessionId, skip: &Skip) -> Result<bool, RejectReason> {
        self.own_entry(session, skip.id)?;
        let entry = self
            .seq_of
            .get(&skip.id)
            .and_then(|seq| self.open.get_mut(seq))
            .ok_or(RejectReason::UnknownQuestion)?;
        if entry.reason.as_ref() == Some(&skip.reason) {
            return Ok(false);
        }
        entry.reason = Some(skip.reason.clone());
        Ok(true)
    }

    /// Start a new consult of the advisor for the open question `id`, and
    /// return its number. Returns `None` when the question is not open, or
    /// when it had [`MAX_CONSULTS`] consults: the skips of an agent cannot
    /// keep the advisor busy with one question.
    pub(crate) fn begin_consult(&mut self, id: QuestionId) -> Option<u32> {
        let entry = self.entry_mut(id)?;
        if entry.consult >= MAX_CONSULTS {
            return None;
        }
        entry.consult = entry.consult.saturating_add(1);
        Some(entry.consult)
    }

    /// Return true if `ticket` is the newest consult of the open question
    /// `id`.
    pub(crate) fn is_consult(&self, id: QuestionId, ticket: u32) -> bool {
        self.entry(id).is_some_and(|e| e.consult == ticket)
    }

    /// Keep the advice of the consult `ticket` on its open question.
    /// Returns false when the question is not open any more, or when it
    /// keeps the advice of a newer consult already. An older consult can
    /// thus give the advice while a newer one runs, or when the newer one
    /// fails.
    pub(crate) fn set_advice(&mut self, advice: &Advice, ticket: u32) -> bool {
        let Some(entry) = self.entry_mut(advice.id) else {
            return false;
        };
        if entry.advice.is_some() && ticket <= entry.advised {
            return false;
        }
        entry.advice = Some(advice.clone());
        entry.advised = ticket;
        true
    }

    /// The entry of the open question `id`, to change.
    fn entry_mut(&mut self, id: QuestionId) -> Option<&mut Entry> {
        self.seq_of.get(&id).and_then(|seq| self.open.get_mut(seq))
    }

    /// The open question `id`.
    pub(crate) fn question(&self, id: QuestionId) -> Option<&Question> {
        self.entry(id).map(|e| &e.question)
    }

    /// The advice of each open question that has one, in the order of the
    /// questions.
    pub(crate) fn advices(&self) -> impl Iterator<Item = &Advice> + '_ {
        self.open.values().filter_map(|e| e.advice.as_ref())
    }

    /// The skip of each open question that has a reason, in the order of
    /// the questions.
    pub(crate) fn skips(&self) -> impl Iterator<Item = Skip> + '_ {
        self.open.values().filter_map(|e| {
            e.reason.as_ref().map(|reason| Skip {
                id: e.question.id,
                reason: reason.clone(),
            })
        })
    }

    /// Remove the question `id` from the queue and from the index.
    fn take(&mut self, id: QuestionId) -> Option<Entry> {
        let seq = self.seq_of.remove(&id)?;
        let entry = self.open.remove(&seq)?;
        let ask = &entry.question.ask;
        self.index.remove(&(ask.session, ask.request.clone()));
        if let Some(count) = self.per_session.get_mut(&ask.session) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_session.remove(&ask.session);
            }
        }
        Some(entry)
    }

    /// Mark the questions of `session` as orphans: the session ended.
    pub(crate) fn end_session(&mut self, session: SessionId, now: std::time::Instant) {
        for entry in self.open.values_mut() {
            if entry.question.ask.session == session && entry.orphaned.is_none() {
                entry.orphaned = Some(now);
            }
        }
    }

    /// Drop each orphan older than [`ORPHAN_TTL`]. Returns the dropped
    /// questions, so pentd can tell the watchers.
    pub(crate) fn expire(&mut self, now: std::time::Instant) -> Vec<QuestionId> {
        let old: Vec<QuestionId> = self
            .open
            .values()
            .filter(|e| {
                e.orphaned
                    .is_some_and(|t| now.saturating_duration_since(t) >= ORPHAN_TTL)
            })
            .map(|e| e.question.id)
            .collect();
        for id in &old {
            self.take(*id);
        }
        old
    }

    /// The open questions, in the order of the asks.
    pub(crate) fn open(&self) -> impl Iterator<Item = &Question> {
        self.open.values().map(|e| &e.question)
    }

    /// The number of open questions.
    pub(crate) fn len(&self) -> usize {
        self.open.len()
    }
}

/// A rule set with one rule, to ask if the answer covers an access with the
/// same decision.
fn covering_set(key: &RuleKey, target: &Target, decision: Decision) -> RuleSet {
    RuleSet {
        key: key.clone(),
        rules: vec![Rule {
            target: target.clone(),
            decision,
            source: Source::Human,
            created: SystemTime::UNIX_EPOCH,
            workspace: None,
        }],
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)] // a test fails on a branch that it must not reach
mod tests;
