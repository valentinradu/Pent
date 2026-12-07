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
mod tests {
    use std::time::Instant;

    use pent_rules::{
        Deadline, FileKind, MenuIndex, PathWidth, Request, RulePath, Sensitive, Timestamp,
        FILE_DEADLINE,
    };

    use super::*;

    fn key(k: &str) -> RuleKey {
        k.parse().unwrap()
    }

    fn path(p: &str) -> RulePath {
        RulePath::new(p).unwrap()
    }

    /// A read of `p` with the menu: the exact path, then the subtree of
    /// each parent below `/home`.
    fn read(p: &str) -> Ask {
        let rp = path(p);
        let mut menu = vec![Target::File {
            kind: FileKind::Read,
            width: PathWidth::Exact(rp.clone()),
        }];
        for dir in rp.as_path().ancestors().skip(1) {
            if dir.components().count() <= 2 {
                break;
            }
            menu.push(Target::File {
                kind: FileKind::Read,
                width: PathWidth::Subtree(path(dir.to_str().unwrap())),
            });
        }
        Ask {
            // pentd replaces the session and the key.
            session: SessionId(999),
            key: key("ignored"),
            program: "cat".into(),
            context: pent_rules::Context::default(),
            request: Request::File {
                kind: FileKind::Read,
                path: rp,
            },
            class: Class::Normal,
            menu,
            asked: Timestamp(0),
            deadline: Deadline::new(FILE_DEADLINE).unwrap(),
        }
    }

    fn answer(id: QuestionId, decision: Decision, width: u16, scope: Scope) -> Answer {
        Answer {
            id,
            decision,
            width: MenuIndex(width),
            scope,
            source: Source::Human,
        }
    }

    const S1: SessionId = SessionId(1);
    const S2: SessionId = SessionId(2);

    /// An advice replaces only the advice of an older consult: a slow old
    /// consult cannot replace the advice that read the reason of the
    /// agent, but an old advice shows while the newer consult runs, and
    /// stays when the newer one fails.
    /// `remember here` resolves only the questions of the same run, as
    /// `this run`: a run in another workspace must not get the answer.
    #[test]
    fn remember_here_resolves_only_the_same_run() {
        let target = Target::File {
            kind: FileKind::Read,
            width: PathWidth::Subtree(path("/home/u")),
        };
        let key = key("cargo");
        let mut other = read("/home/u/b");
        other.key = key.clone();
        other.session = SessionId(2);
        let mut same = other.clone();
        same.session = S1;
        for (scope, resolves_other) in [
            (Scope::Run, false),
            (Scope::RememberHere, false),
            (Scope::Remember, true),
        ] {
            let answer = Resolving::new(&key, S1, &target, Decision::Allow, scope);
            assert!(answer.resolves(&same), "{scope:?}");
            assert_eq!(answer.resolves(&other), resolves_other, "{scope:?}");
        }
    }

    #[test]
    fn a_question_can_lose_its_context_in_the_queue() {
        let mut q = Queue::default();
        let mut ask = read("/home/u/a");
        ask.context = pent_rules::Context::new(Vec::new(), Some("/w".into()), Vec::new());
        let (a, _) = q.ask(S1, &key("cargo"), ask).unwrap();
        assert!(!a.ask.context.is_empty());
        q.drop_context(a.id);
        assert!(q.question(a.id).unwrap().ask.context.is_empty());
        // An unknown number changes nothing.
        q.drop_context(QuestionId(a.id.0.wrapping_add(1)));
    }

    /// The first ask of a request can come with no context while a second
    /// caller reads `/proc`: the open question takes the context of the
    /// later ask, and a later ask never replaces a context.
    #[test]
    fn an_open_question_with_no_context_takes_the_context_of_a_later_ask() {
        let mut q = Queue::default();
        let (a, asked) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
        assert_eq!(asked, Asked::New);
        assert!(a.ask.context.is_empty());
        let with = |cwd: &str| {
            let mut ask = read("/home/u/a");
            ask.context = pent_rules::Context::new(Vec::new(), Some(cwd.into()), Vec::new());
            ask
        };
        let (b, asked) = q.ask(S1, &key("cargo"), with("/w")).unwrap();
        assert_eq!(asked, Asked::Context);
        assert_eq!(b.id, a.id);
        assert_eq!(b.ask.context, with("/w").context);
        assert_eq!(q.question(a.id).unwrap().ask.context, with("/w").context);
        // A second context does not replace the first one, and an ask with
        // no context changes nothing.
        let (c, asked) = q.ask(S1, &key("cargo"), with("/other")).unwrap();
        assert_eq!(asked, Asked::Open);
        assert_eq!(c.ask.context, with("/w").context);
        let (_, asked) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
        assert_eq!(asked, Asked::Open);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn only_the_newest_consult_keeps_its_advice() {
        let mut q = Queue::default();
        let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
        let advice = |why: &str| Advice {
            id: a.id,
            note: pent_rules::AdvisorNote::try_from(why.to_string()).unwrap(),
        };
        let first = q.begin_consult(a.id).unwrap();
        let second = q.begin_consult(a.id).unwrap();
        assert!(!q.is_consult(a.id, first) && q.is_consult(a.id, second));
        assert!(q.set_advice(&advice("new"), second));
        assert!(!q.set_advice(&advice("old"), first));
        let kept: Vec<&str> = q.advices().map(|a| a.note.as_str()).collect();
        assert_eq!(kept, ["new"]);
        // The old consult ends first: its advice shows, and the newer one
        // replaces it. When the newer one fails, the old advice stays.
        let (b, _) = q.ask(S1, &key("cargo"), read("/home/u/b")).unwrap();
        let first = q.begin_consult(b.id).unwrap();
        let second = q.begin_consult(b.id).unwrap();
        let of_b = |why: &str| Advice {
            id: b.id,
            ..advice(why)
        };
        assert!(q.set_advice(&of_b("old"), first));
        assert!(q.set_advice(&of_b("new"), second));
        assert!(!q.set_advice(&of_b("older"), first));
        let kept: Vec<&str> = q
            .advices()
            .filter(|x| x.id == b.id)
            .map(|x| x.note.as_str())
            .collect();
        assert_eq!(kept, ["new"]);
        assert!(q
            .begin_consult(QuestionId(a.id.0.wrapping_add(1)))
            .is_none());
    }

    /// A question has at most `MAX_CONSULTS` consults, and a skip with the
    /// same reason again is no new reason.
    #[test]
    fn the_consults_of_one_question_have_a_limit() {
        let mut q = Queue::default();
        let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
        for _ in 0..MAX_CONSULTS {
            assert!(q.begin_consult(a.id).is_some());
        }
        assert!(q.begin_consult(a.id).is_none());
        let skip = |why: &str| Skip {
            id: a.id,
            reason: AgentReason::try_from(why.to_string()).unwrap(),
        };
        assert_eq!(q.skip(S1, &skip("one")), Ok(true));
        assert_eq!(q.skip(S1, &skip("one")), Ok(false));
        assert_eq!(q.skip(S1, &skip("two")), Ok(true));
    }

    #[test]
    fn pentd_gives_the_number_the_session_and_the_key() {
        let mut q = Queue::default();
        let (a, new_a) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
        let (b, new_b) = q.ask(S1, &key("cargo"), read("/home/u/b")).unwrap();
        assert!(new_a == Asked::New && new_b == Asked::New);
        // Two codes, and the queue keeps the order of the asks.
        assert_ne!(a.id, b.id);
        assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), [a.id, b.id]);
        assert_eq!(a.ask.session, S1);
        assert_eq!(a.ask.key, key("cargo"));
        // The same access of the same session is the same question.
        let (again, new) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
        assert_eq!(new, Asked::Open);
        assert_eq!(again.id, a.id);
        // Another session gets its own question.
        let (other, new) = q.ask(S2, &key("cargo"), read("/home/u/a")).unwrap();
        assert_eq!(new, Asked::New);
        assert_ne!(other.id, a.id);
        assert_eq!(q.len(), 3);
    }

    #[test]
    fn an_answer_is_checked() {
        let mut q = Queue::default();
        let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/x/a")).unwrap();
        assert_eq!(
            q.answer(&answer(QuestionId(42), Decision::Allow, 0, Scope::Run)),
            Err(RejectReason::UnknownQuestion)
        );
        assert_eq!(
            q.answer(&answer(a.id, Decision::Allow, 9, Scope::Run)),
            Err(RejectReason::BadWidth)
        );
        let mut model = answer(a.id, Decision::Allow, 0, Scope::Run);
        model.source = Source::Model;
        assert_eq!(q.answer(&model), Err(RejectReason::NotHuman));
        // A refused answer leaves the question open.
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn a_wide_answer_resolves_each_question_inside_its_width() {
        let mut q = Queue::default();
        let (a, _) = q
            .ask(S1, &key("cargo"), read("/home/u/reg/src/a.rs"))
            .unwrap();
        let (b, _) = q
            .ask(S1, &key("cargo"), read("/home/u/reg/src/b.rs"))
            .unwrap();
        let (c, _) = q.ask(S1, &key("cargo"), read("/home/u/other/c")).unwrap();
        // Width 2: the subtree `/home/u/reg`.
        let res = q
            .answer(&answer(a.id, Decision::Allow, 2, Scope::Run))
            .unwrap();
        let ids: Vec<QuestionId> = res.verdicts.iter().map(|(_, v)| v.id).collect();
        assert_eq!(ids, vec![a.id, b.id]);
        assert!(res.rule.is_none(), "the scope run writes no rule");
        assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![c.id]);
        for (_, v) in &res.verdicts {
            assert_eq!(
                v.target,
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Subtree(path("/home/u/reg")),
                }
            );
        }
    }

    #[test]
    fn the_scope_decides_which_sessions_share_the_answer() {
        let mut q = Queue::default();
        let (a1, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
        let (a2, _) = q.ask(S2, &key("cargo"), read("/home/u/reg/b")).unwrap();
        let (other_key, _) = q.ask(S2, &key("npm"), read("/home/u/reg/c")).unwrap();
        let res = q
            .answer(&answer(a1.id, Decision::Allow, 1, Scope::Run))
            .unwrap();
        assert_eq!(
            res.verdicts.len(),
            1,
            "run: only the session of the question"
        );
        assert_eq!(res.verdicts[0].0, S1);

        let (a1b, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/d")).unwrap();
        let res = q
            .answer(&answer(a1b.id, Decision::Deny, 1, Scope::Remember))
            .unwrap();
        let mut got: Vec<(SessionId, QuestionId)> =
            res.verdicts.iter().map(|(s, v)| (*s, v.id)).collect();
        got.sort();
        assert_eq!(got, vec![(S1, a1b.id), (S2, a2.id)]);
        assert!(res
            .verdicts
            .iter()
            .all(|(_, v)| v.decision == Decision::Deny));
        let rule = res.rule.unwrap();
        assert_eq!(rule.decision, Decision::Deny);
        assert_eq!(rule.source, Source::Human);
        assert_eq!(res.key, key("cargo"));
        // Another key never shares an answer.
        assert_eq!(
            q.open().map(|x| x.id).collect::<Vec<_>>(),
            vec![other_key.id]
        );
    }

    #[test]
    fn a_wide_answer_does_not_resolve_a_sensitive_question() {
        let mut q = Queue::default();
        let (normal, _) = q
            .ask(S1, &key("sh"), read("/home/u/.ssh/known_hosts"))
            .unwrap();
        let mut secret = read("/home/u/.ssh/id_ed25519");
        secret.class = Class::Sensitive(Sensitive::Credential);
        secret.menu.truncate(1);
        let (secret, _) = q.ask(S1, &key("sh"), secret).unwrap();
        // The subtree `/home/u/.ssh` covers both paths.
        let res = q
            .answer(&answer(normal.id, Decision::Allow, 1, Scope::Remember))
            .unwrap();
        assert_eq!(res.verdicts.len(), 1);
        assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![secret.id]);
        // Its own exact answer resolves it.
        let res = q
            .answer(&answer(secret.id, Decision::Deny, 0, Scope::Remember))
            .unwrap();
        assert_eq!(res.verdicts.len(), 1);
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn a_sensitive_question_takes_only_its_exact_target_whatever_its_menu() {
        let mut q = Queue::default();
        // A faulty session sends a wide entry in the menu of a sensitive
        // question.
        let mut secret = read("/home/u/.ssh/id_ed25519");
        secret.class = Class::Sensitive(Sensitive::Credential);
        let (secret, _) = q.ask(S1, &key("sh"), secret).unwrap();
        assert!(secret.ask.menu.len() > 1);
        assert_eq!(
            q.answer(&answer(secret.id, Decision::Allow, 1, Scope::Remember)),
            Err(RejectReason::BadWidth)
        );
        // A faulty menu with a wide entry first is refused too.
        let mut swapped = read("/home/u/.aws/credentials");
        swapped.class = Class::Sensitive(Sensitive::Credential);
        swapped.menu.reverse();
        let (swapped, _) = q.ask(S1, &key("sh"), swapped).unwrap();
        assert_eq!(
            q.answer(&answer(swapped.id, Decision::Allow, 0, Scope::Remember)),
            Err(RejectReason::BadWidth)
        );
        let exact = u16::try_from(swapped.ask.menu.len() - 1).unwrap();
        let res = q
            .answer(&answer(swapped.id, Decision::Allow, exact, Scope::Remember))
            .unwrap();
        assert_eq!(res.verdicts.len(), 1);
        // The first one is still open, and its exact target works.
        let res = q
            .answer(&answer(secret.id, Decision::Deny, 0, Scope::Run))
            .unwrap();
        assert_eq!(res.verdicts.len(), 1);
    }

    #[test]
    fn a_target_must_have_the_kind_of_the_access_and_cover_it() {
        let mut q = Queue::default();
        // A faulty session puts a write rule on `/home` and a rule for
        // another path in the menu of a read question.
        let mut faulty = read("/home/u/a");
        faulty.menu.push(Target::File {
            kind: FileKind::Write,
            width: PathWidth::Subtree(path("/home/u")),
        });
        faulty.menu.push(Target::File {
            kind: FileKind::Read,
            width: PathWidth::Exact(path("/etc/shadow")),
        });
        let (faulty, _) = q.ask(S1, &key("sh"), faulty).unwrap();
        let last = u16::try_from(faulty.ask.menu.len() - 1).unwrap();
        for width in [last - 1, last] {
            assert_eq!(
                q.answer(&answer(faulty.id, Decision::Allow, width, Scope::Remember)),
                Err(RejectReason::BadWidth),
                "width {width}"
            );
        }
        assert!(q
            .answer(&answer(faulty.id, Decision::Allow, 0, Scope::Run))
            .is_ok());
    }

    #[test]
    fn a_failed_write_resolves_only_the_session_of_the_question() {
        let mut q = Queue::default();
        let (a1, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
        let (a2, _) = q.ask(S2, &key("cargo"), read("/home/u/reg/b")).unwrap();
        let plan = q
            .check(&answer(a1.id, Decision::Allow, 1, Scope::Remember))
            .unwrap();
        // pentd could not write the rule: it resolves with `run`.
        let verdicts = q.resolve(&plan, Scope::Run);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].0, S1);
        assert_eq!(verdicts[0].1.scope, Scope::Run);
        assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![a2.id]);
    }

    #[test]
    fn a_question_that_comes_during_the_write_is_resolved_too() {
        let mut q = Queue::default();
        let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
        let plan = q
            .check(&answer(a.id, Decision::Allow, 1, Scope::Remember))
            .unwrap();
        // The write takes time; the session asks inside the width.
        let (late, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/late")).unwrap();
        let ids: Vec<QuestionId> = q
            .resolve(&plan, Scope::Remember)
            .iter()
            .map(|(_, v)| v.id)
            .collect();
        assert_eq!(ids, vec![a.id, late.id]);
    }

    #[test]
    fn a_question_that_goes_during_the_write_gets_no_verdict() {
        let mut q = Queue::default();
        let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/reg/a")).unwrap();
        let (b, _) = q.ask(S2, &key("cargo"), read("/home/u/reg/b")).unwrap();
        let plan = q
            .check(&answer(a.id, Decision::Allow, 1, Scope::Remember))
            .unwrap();
        // The write takes time. The session of `a` ended long ago, and the
        // queue drops its orphan meanwhile.
        let t0 = Instant::now();
        q.end_session(S1, t0);
        assert_eq!(q.expire(t0 + ORPHAN_TTL).len(), 1);
        // The kept rule still resolves the other question inside the width,
        // but the answered question gets no verdict.
        let ids: Vec<QuestionId> = q
            .resolve(&plan, Scope::Remember)
            .iter()
            .map(|(_, v)| v.id)
            .collect();
        assert_eq!(ids, vec![b.id]);
    }

    #[test]
    fn one_session_has_at_most_the_limit_of_open_questions() {
        let mut q = Queue::default();
        for i in 0..MAX_OPEN_PER_SESSION {
            assert!(q
                .ask(S1, &key("sh"), read(&format!("/home/u/f{i}")))
                .is_ok());
        }
        assert_eq!(
            q.ask(S1, &key("sh"), read("/home/u/one-more"))
                .map(|(q, _)| q.id),
            Err(RejectReason::TooMany)
        );
        // The same access again is no new question, and another session
        // has its own limit.
        assert!(q.ask(S1, &key("sh"), read("/home/u/f0")).is_ok());
        assert!(q.ask(S2, &key("sh"), read("/home/u/f0")).is_ok());
        // An answer makes room.
        let first = q.open().next().map(|x| x.id).unwrap();
        q.answer(&answer(first, Decision::Allow, 0, Scope::Run))
            .unwrap();
        assert!(q.ask(S1, &key("sh"), read("/home/u/one-more")).is_ok());
    }

    #[test]
    fn a_deny_does_not_resolve_a_question_with_another_kind() {
        let mut q = Queue::default();
        let (r, _) = q.ask(S1, &key("sh"), read("/home/u/x/a")).unwrap();
        let mut write = read("/home/u/x/b");
        write.request = Request::File {
            kind: FileKind::Write,
            path: path("/home/u/x/b"),
        };
        let (w, _) = q.ask(S1, &key("sh"), write).unwrap();
        // A read rule on the subtree does not cover a write.
        let res = q
            .answer(&answer(r.id, Decision::Allow, 1, Scope::Run))
            .unwrap();
        assert_eq!(res.verdicts.len(), 1);
        assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![w.id]);
    }

    #[test]
    fn a_question_of_an_ended_session_stays_for_a_late_answer_then_goes() {
        let mut q = Queue::default();
        let (a, _) = q.ask(S1, &key("cargo"), read("/home/u/a")).unwrap();
        let (b, _) = q.ask(S1, &key("cargo"), read("/home/u/b")).unwrap();
        let (live, _) = q.ask(S2, &key("cargo"), read("/home/u/c")).unwrap();
        let t0 = Instant::now();
        q.end_session(S1, t0);
        assert_eq!(q.expire(t0 + ORPHAN_TTL - Duration::from_secs(1)).len(), 0);
        // A late answer becomes a rule.
        let res = q
            .answer(&answer(a.id, Decision::Allow, 0, Scope::Remember))
            .unwrap();
        assert!(res.rule.is_some());
        assert_eq!(q.expire(t0 + ORPHAN_TTL).len(), 1, "the other orphan goes");
        assert_eq!(q.open().map(|x| x.id).collect::<Vec<_>>(), vec![live.id]);
        assert!(!q.open().any(|x| x.id == b.id));
    }
}
