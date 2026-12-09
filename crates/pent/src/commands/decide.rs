//! The chain of deciders of `pent run` (`docs/design/pent.md`, section 7),
//! and the grants that the rules give to the static layers.
//!
//! The order of the chain: the pent class, the flags of `pent run` (the
//! answers in advance), the rules of the key, the answers of this run, and
//! last a question to pentd. The flags come before the rules: the user gave
//! them for this run.
//!
//! The rules also go into the static layers at the start: Landlock, the
//! list of the proxy, the list of the Unix sockets and the list of the
//! ports. A static layer cannot make a hole in a grant, so an allow rule
//! with a deny rule inside its width does not go into a static layer
//! (`RuleSet::is_whole`).

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use pent_rules::{
    Access, Ask, Class, Context, Deadline, DecidedBy, Decision, DomainWidth, Earlier, Event,
    FileKind, Outcome, PathWidth, QuestionId, Request, Rule, RuleKey, RulePath, RuleSet, SessionId,
    Source, Target, Timestamp, WatchEvent,
};
use pent_sandbox::Caller;
use pent_settings::SandboxPaths;

use crate::daemon::classes::Classes;
use crate::daemon::client::{self, Session};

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
            source: verdict.source,
            created: SystemTime::now(),
            workspace: None,
        });
        self.questions.push(verdict.id);
    }
}

/// The chain of deciders of one run.
pub(crate) struct Decider {
    /// The answers in advance: the flags of `pent run`.
    flags: RuleSet,
    /// The rules of the key, as `pent run` read them at the start.
    rules: RuleSet,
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
    /// The refusals of the run, for `agent.sock`. No decision reads them.
    refusals: Mutex<crate::agent::DenialLog>,
    /// The recent decisions of each program: the earlier accesses in the
    /// context of a question. No decision reads them.
    recent: Mutex<Recent>,
    /// The requests with a question that waits now. A second question for
    /// the same request reads no facts: pentd keeps the first one.
    asking: Mutex<std::collections::HashSet<Request>>,
}

/// The most programs that [`Recent`] keeps.
const MAX_PROGRAMS: usize = 64;

/// The recent decisions of each program of a run, for the context of a
/// question. Each program keeps its own newest decisions, so a busy program
/// does not push out the decisions of another one.
#[derive(Default)]
struct Recent {
    /// The newest decisions of each program, oldest first, at most
    /// [`pent_rules::MAX_EARLIER`] for each one.
    by_program: std::collections::HashMap<String, std::collections::VecDeque<Earlier>>,
    /// The programs in the order of their last decision. Above
    /// [`MAX_PROGRAMS`], the program with the oldest last decision goes, so
    /// a program that stays busy keeps its history.
    order: std::collections::VecDeque<String>,
}

impl Recent {
    /// Keep the decision `decision` of `request` for `program`. A repeat
    /// of the newest decision of the program adds nothing.
    fn record(&mut self, program: &str, request: &Request, decision: Decision) {
        if let Some(list) = self.by_program.get_mut(program) {
            if let Some(place) = self.order.iter().position(|p| p == program) {
                if let Some(name) = self.order.remove(place) {
                    self.order.push_back(name);
                }
            }
            if list
                .back()
                .is_some_and(|e| e.request == *request && e.decision == decision)
            {
                return;
            }
            if list.len() >= pent_rules::MAX_EARLIER {
                list.pop_front();
            }
            list.push_back(Earlier {
                request: request.clone(),
                decision,
            });
            return;
        }
        if self.order.len() >= MAX_PROGRAMS {
            if let Some(oldest) = self.order.pop_front() {
                self.by_program.remove(&oldest);
            }
        }
        self.order.push_back(program.to_string());
        self.by_program.insert(
            program.to_string(),
            std::collections::VecDeque::from([Earlier {
                request: request.clone(),
                decision,
            }]),
        );
    }

    /// The earlier decisions of `program`, oldest first.
    fn of(&self, program: &str) -> Vec<Earlier> {
        self.by_program
            .get(program)
            .map(|list| list.iter().cloned().collect())
            .unwrap_or_default()
    }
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
    /// A chain with the flags `flags` and the rules `rules`.
    pub(crate) fn new(
        flags: RuleSet,
        rules: RuleSet,
        classes: Option<Classes>,
        session: Option<Session>,
    ) -> Self {
        let answers = RuleSet::new(rules.key.clone());
        Self {
            flags,
            rules,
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

    /// Relay a skip of the agent to pentd (see [`Session::agent_skip`]).
    pub(crate) async fn agent_skip(
        &self,
        skip: pent_rules::Skip,
    ) -> crate::daemon::client::AgentOutcome {
        match &self.session {
            Some(session) => session.agent_skip(skip).await,
            None => Err(pent_rules::AgentFailure::NoPentd),
        }
    }

    /// The key of the run.
    pub(crate) const fn key(&self) -> &RuleKey {
        &self.rules.key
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
    /// it. A flag allows it: the user named the path for this run.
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
        if let Some(decision) = self.flags.decide(&access) {
            return Some(DecidedBy::Flag(decision));
        }
        if let Some(decision) = decide_in(&self.rules, &access, sensitive) {
            return Some(DecidedBy::Rule(decision));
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
    /// knows the answer, else with a question to pentd that waits at most
    /// `deadline`. The hook sends no event itself: its static layer sends
    /// one, and [`Decider::report_watch`] gives it this cause.
    pub(crate) async fn decide(
        &self,
        caller: &Caller,
        request: Request,
        deadline: Duration,
    ) -> DecidedBy {
        let decided_by = match self.known(&request) {
            Some(known) => known,
            None => self.ask(caller, &request, deadline).await,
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
    async fn ask(&self, caller: &Caller, request: &Request, deadline: Duration) -> DecidedBy {
        let (Some(session), Ok(deadline)) = (&self.session, Deadline::new(deadline)) else {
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
            key: self.rules.key.clone(),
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

    /// Send the event of a decision to pentd. pentd puts the number of the
    /// session in it.
    fn report(&self, program: &str, request: Request, decided_by: DecidedBy) {
        if decided_by.is_refusal() {
            self.refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record(program, &request, decided_by);
        }
        self.recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(program, &request, decided_by.decision());
        let Some(session) = &self.session else {
            return;
        };
        session.send_event(Event {
            session: SessionId(0),
            time: Timestamp::now(),
            program: program.to_string(),
            request,
            decided_by,
        });
    }

    /// Send the event of an access that a static layer decided: the proxy,
    /// the supervisor or Landlock. The cause is the hook decision of the
    /// same request and decision, when one waits, else the chain. An access that the program cannot name as
    /// a request (an IP address, an abstract socket) gives no event.
    pub(crate) fn report_watch(&self, event: &WatchEvent) {
        let Some((program, request, decision)) = request_of(event, self.key()) else {
            tracing::debug!("no event for {event:?}: it is not a request");
            return;
        };
        let decided_by = self
            .take_hooked(&request, decision)
            .unwrap_or_else(|| self.static_cause(&request, decision));
        self.report(&program, request, decided_by);
    }

    /// What made a static layer give `decision` to `request`: the layer of
    /// the chain with the same decision, else the base.
    fn static_cause(&self, request: &Request, decision: Decision) -> DecidedBy {
        match self.known(request) {
            Some(known) if known.is_refusal() == (decision == Decision::Deny) => known,
            _ => DecidedBy::Base(decision),
        }
    }

    /// The plan of a graft of `target` (see
    /// `pent_sandbox::AccessDecider::graft_plan`): `None` for no graft, or
    /// the holes of the graft. A graft needs a subtree of files that is in
    /// the normal class, with no deny rule of a flag, a rule or an answer
    /// inside it and no file of pent inside it. Each existing sensitive
    /// directory inside it becomes a hole; another sensitive location
    /// keeps the width with FUSE (`Classes::graft_holes`). Without the
    /// classes of the user no graft is safe.
    pub(crate) fn graft_plan(&self, target: &Target) -> Option<Vec<PathBuf>> {
        let Target::File { kind, width } = target else {
            return None;
        };
        let PathWidth::Subtree(base) = width else {
            return None;
        };
        let classes = self.classes.as_ref()?;
        let answers = self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for set in [&self.flags, &self.rules, &answers.rules] {
            match file_held_back(set, *kind, width, Some(classes), PathKind::of) {
                None | Some(HeldBack::Sensitive) => {}
                Some(_) => return None,
            }
        }
        drop(answers);
        let mut holes = Vec::new();
        for &given in static_kinds(*kind) {
            let request = Request::File {
                kind: given,
                path: base.clone(),
            };
            // The base alone: a sensitive place below it becomes a hole, and
            // the mount of a graft cannot move (`EBUSY`).
            if classes.decide_alone(&request) != Class::Normal {
                return None;
            }
            holes.extend(classes.graft_holes(base.as_path(), given)?);
        }
        holes.sort();
        holes.dedup();
        Some(holes)
    }

    /// The target of the flag, the rule or the answer that allowed
    /// `request` with the cause `decided`, or `None` for another cause.
    pub(crate) fn target_of(&self, request: &Request, decided: DecidedBy) -> Option<Target> {
        let access = request.as_access();
        let find = |set: &RuleSet| {
            set.rules
                .iter()
                .find(|r| {
                    r.decision == Decision::Allow
                        && set.decide_where(&access, |x| std::ptr::eq(x, *r))
                            == Some(Decision::Allow)
                })
                .map(|r| r.target.clone())
        };
        match decided {
            DecidedBy::Flag(Decision::Allow) => find(&self.flags),
            DecidedBy::Rule(Decision::Allow) => find(&self.rules),
            DecidedBy::Answer {
                question,
                decision: Decision::Allow,
            } => {
                let answers = self
                    .answers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let at = answers.questions.iter().position(|q| *q == question)?;
                answers.rules.rules.get(at).map(|r| r.target.clone())
            }
            _ => None,
        }
    }

    /// Return true if `path` is in the pent class: the FUSE server gives
    /// `ENOENT` for it. The server asks this for each request, with a path
    /// that has no link in it (see `Classes::is_pent_unlinked`).
    pub(crate) fn hidden(&self, path: &Path) -> bool {
        let Ok(path) = RulePath::new(path.to_path_buf()) else {
            return false;
        };
        let request = Request::File {
            kind: FileKind::Read,
            path,
        };
        self.classes
            .as_ref()
            .is_some_and(|c| c.is_pent_unlinked(&request))
    }

    /// Return true if a write of `path` is in the normal class: then a
    /// temporary sibling at `path` may take the answer of its target (see
    /// `pent_sandbox::AccessDecider::normal_write`). Without the classes
    /// of the user no path is normal.
    pub(crate) fn normal_write(&self, path: &Path) -> bool {
        let Ok(path) = RulePath::new(path.to_path_buf()) else {
            return false;
        };
        let request = Request::File {
            kind: FileKind::Write,
            path,
        };
        self.class(&request) == Some(Class::Normal)
    }

    /// Return true if a directory that moves from `from` to `to` can carry
    /// a name of the guard list that its class does not show (see
    /// `pent_sandbox::AccessDecider::moves_guard`). Without the classes of
    /// the user no directory can: the guard list then has no path, and no
    /// class check is made at all.
    pub(crate) fn moves_guard(&self, from: &Path, to: &Path) -> bool {
        self.classes
            .as_ref()
            .is_some_and(|c| c.moves_name(from, to))
    }

    /// The class of `request`, or `None` when the home directory is not
    /// known.
    fn class(&self, request: &Request) -> Option<Class> {
        self.classes.as_ref().map(|c| c.decide(request).0)
    }
}

/// The chain of deciders as the decider of the proxy. The proxy does not
/// know the process of a connection, so a question names the key as the
/// program, and its context has only the earlier connections of the run.
pub(crate) struct ProxyDecider(pub std::sync::Arc<Decider>);

impl std::fmt::Debug for ProxyDecider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ProxyDecider").field(self.0.key()).finish()
    }
}

impl pent_proxy::DomainDecider for ProxyDecider {
    fn known(&self, name: &pent_rules::DomainName) -> Option<pent_proxy::DomainVerdict> {
        self.0
            .known(&Request::Domain(name.clone()))
            .map(|decided_by| match decided_by.decision() {
                Decision::Allow => pent_proxy::DomainVerdict::Allow,
                Decision::Deny => pent_proxy::DomainVerdict::Deny,
            })
    }

    fn decide<'a>(
        &'a self,
        name: &'a pent_rules::DomainName,
        deadline: Duration,
    ) -> pent_proxy::DecisionFuture<'a> {
        Box::pin(async move {
            let caller = Caller::named(self.0.key().to_string());
            let decided_by = self
                .0
                .decide(&caller, Request::Domain(name.clone()), deadline)
                .await;
            match decided_by {
                DecidedBy::Deadline { .. } => pent_proxy::DomainVerdict::Deadline,
                d => match d.decision() {
                    Decision::Allow => pent_proxy::DomainVerdict::Allow,
                    Decision::Deny => pent_proxy::DomainVerdict::Deny,
                },
            }
        })
    }
}

/// The chain of deciders as the decider of the supervisor (Unix sockets
/// and ports). The supervisor calls it in a worker thread, which waits on
/// the runtime of `pent run` for the decision.
pub(crate) struct SandboxDecider {
    /// The chain of the run.
    pub decider: std::sync::Arc<Decider>,
    /// The runtime of `pent run`, where the worker thread waits.
    pub runtime: tokio::runtime::Handle,
    /// The longest wait of a file question (see [`file_deadline`]).
    pub file_deadline: Duration,
}

/// The variable that shortens the deadline of a file question, in
/// milliseconds. The tests set it: a refused file asks, and
/// a test that only probes a refusal must not wait 120 s for an answer that
/// nobody gives.
pub(crate) const FILE_DEADLINE_VAR: &str = "PENT_FILE_DEADLINE_MS";

/// The longest wait of a file question: [`pent_rules::FILE_DEADLINE`],
/// or a shorter time from [`FILE_DEADLINE_VAR`].
pub(crate) fn file_deadline() -> Duration {
    std::env::var(FILE_DEADLINE_VAR)
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis)
        .map_or(pent_rules::FILE_DEADLINE, |d| {
            d.min(pent_rules::FILE_DEADLINE)
        })
}

impl std::fmt::Debug for SandboxDecider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SandboxDecider")
            .field(self.decider.key())
            .finish()
    }
}

impl pent_sandbox::AccessDecider for SandboxDecider {
    fn known(&self, request: &Request) -> Option<Decision> {
        self.decider.known(request).map(DecidedBy::decision)
    }

    /// A runtime that stops while the question waits (an error path of
    /// `pent run`) ends the task of the session, and the question ends
    /// with a deny.
    fn decide(&self, caller: &Caller, request: Request, deadline: Duration) -> Decision {
        self.decide_target(caller, request, deadline).0
    }

    fn hidden(&self, path: &Path) -> bool {
        self.decider.hidden(path)
    }

    fn normal_write(&self, path: &Path) -> bool {
        self.decider.normal_write(path)
    }

    fn moves_guard(&self, from: &Path, to: &Path) -> bool {
        self.decider.moves_guard(from, to)
    }

    fn graft_plan(&self, target: &Target) -> Option<Vec<PathBuf>> {
        self.decider.graft_plan(target)
    }

    fn decide_target(
        &self,
        caller: &Caller,
        request: Request,
        deadline: Duration,
    ) -> (Decision, Option<Target>) {
        let deadline = match request {
            Request::File { .. } => deadline.min(self.file_deadline),
            _ => deadline,
        };
        let decided = self
            .runtime
            .block_on(self.decider.decide(caller, request.clone(), deadline));
        (
            decided.decision(),
            self.decider.target_of(&request, decided),
        )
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

/// Return true if `target` names one path, one name, one socket or one
/// port.
const fn is_exact(target: &Target) -> bool {
    match target {
        Target::File { width, .. } => matches!(width, PathWidth::Exact(_)),
        Target::Domain(width) => matches!(width, DomainWidth::Exact(_)),
        Target::UnixSocket(_) | Target::Localhost(_) => true,
    }
}

/// The program, the request and the decision of a static event. The proxy
/// does not know the process, so a network event names the key.
fn request_of(event: &WatchEvent, key: &RuleKey) -> Option<(String, Request, Decision)> {
    let decision = |outcome: Outcome| match outcome {
        Outcome::Allowed => Decision::Allow,
        Outcome::Denied => Decision::Deny,
    };
    match event {
        WatchEvent::Fs {
            op,
            path,
            process,
            outcome,
        } => {
            let kind = FileKind::from(*op);
            let path = RulePath::new(path.clone()).ok()?;
            Some((
                process.name.clone(),
                Request::File { kind, path },
                decision(*outcome),
            ))
        }
        WatchEvent::UnixConnect {
            target,
            process,
            outcome,
        } => Some((
            process.name.clone(),
            Request::UnixSocket(RulePath::new(target.as_str()).ok()?),
            decision(*outcome),
        )),
        WatchEvent::Dns { name, outcome, .. } => Some((
            key.to_string(),
            Request::Domain(name.parse().ok()?),
            decision(*outcome),
        )),
        WatchEvent::LocalhostConnect {
            port,
            process,
            outcome,
        } => Some((
            process.name.clone(),
            Request::Localhost(NonZeroU16::new(*port)?),
            decision(*outcome),
        )),
        WatchEvent::Connect {
            host,
            port,
            outcome,
            ..
        } => {
            let address = host.parse::<std::net::IpAddr>().ok();
            // The shared checks: an IPv4-mapped loopback and a name below
            // `localhost` reach the loopback too.
            let loopback =
                pent_rules::is_localhost_name(host) || address.is_some_and(pent_rules::is_loopback);
            let request = if loopback {
                Request::Localhost(NonZeroU16::new(*port)?)
            } else if address.is_some() {
                // A rule names a domain, never an address.
                return None;
            } else {
                Request::Domain(host.parse().ok()?)
            };
            Some((key.to_string(), request, decision(*outcome)))
        }
    }
}

// ── The flags ───────────────────────────────────────────────────────────────

/// The flags of `pent run` that give an access, as the rules of the flag
/// layer. A path flag covers its subtree, as Landlock does. A relative path
/// resolves against `workspace`, and a leading `~` against the home
/// directory. A flag that is not a valid target stays out of the chain;
/// the static layer still gets it.
pub(crate) struct FlagLists<'a> {
    /// The workspace of `-w`, as the user wrote it: list, read, write and
    /// exec in its subtree.
    pub workspace: Option<&'a Path>,
    /// `--read`.
    pub read: &'a [PathBuf],
    /// `--write`.
    pub write: &'a [PathBuf],
    /// `--execute`.
    pub execute: &'a [PathBuf],
    /// `--allow`.
    pub allow: &'a [String],
    /// `--unix-socket`.
    pub unix_sockets: &'a [PathBuf],
    /// `--localhost`.
    pub localhost: &'a [NonZeroU16],
}

impl FlagLists<'_> {
    /// The rules of the flags for the key `key`. A relative path resolves
    /// against `workspace`.
    ///
    /// Each path gives a rule for the path as the user wrote it, and one
    /// more for its canonical form when the two differ, so a request in
    /// either form finds the flag (a link such as `/home` to `/var/home`).
    pub(crate) fn rules(&self, key: RuleKey, workspace: &Path) -> RuleSet {
        let now = SystemTime::now();
        let rule = |target| Rule {
            target,
            decision: Decision::Allow,
            source: Source::Human,
            created: now,
            workspace: None,
        };
        let paths = |p: &Path| -> Vec<RulePath> {
            pent_rules::PathForms::of(pent_settings::expand_and_join(p, workspace))
                .into_paths()
                .into_iter()
                .filter_map(|p| RulePath::new(p).ok())
                .collect()
        };
        let mut rules = Vec::new();
        for dir in self.workspace.map(paths).unwrap_or_default() {
            rules.extend(
                [
                    FileKind::List,
                    FileKind::Read,
                    FileKind::Write,
                    FileKind::Exec,
                ]
                .map(|kind| {
                    rule(Target::File {
                        kind,
                        width: PathWidth::Subtree(dir.clone()),
                    })
                }),
            );
        }
        for (kind, list) in [
            (FileKind::Read, self.read),
            (FileKind::Write, self.write),
            (FileKind::Exec, self.execute),
        ] {
            rules.extend(list.iter().flat_map(|p| paths(p)).map(|p| {
                rule(Target::File {
                    kind,
                    width: PathWidth::Subtree(p),
                })
            }));
        }
        rules.extend(
            self.allow
                .iter()
                .filter_map(|d| d.parse::<DomainWidth>().ok())
                .map(|w| rule(Target::Domain(w))),
        );
        rules.extend(
            self.unix_sockets
                .iter()
                .flat_map(|p| paths(p))
                .map(|p| rule(Target::UnixSocket(p))),
        );
        rules.extend(
            self.localhost
                .iter()
                .map(|port| rule(Target::Localhost(*port))),
        );
        RuleSet { key, rules }
    }
}

// ── The grants of the rules ─────────────────────────────────────────────────

/// What the rules of the key give to the static layers at the start.
#[derive(Debug, Default)]
pub(crate) struct Grants {
    /// The paths for Landlock.
    pub paths: SandboxPaths,
    /// The domains for the list of the proxy, in its form.
    pub domains: Vec<String>,
    /// The Unix sockets for the supervisor.
    pub unix_sockets: Vec<PathBuf>,
    /// The ports on the loopback of the host.
    pub ports: Vec<NonZeroU16>,
    /// The allow rules that the static layers cannot hold, and why.
    pub held_back: Vec<(Target, HeldBack)>,
}

/// Why an allow rule does not go into a static layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldBack {
    /// A deny rule is inside its width.
    Hole,
    /// The rule names one directory, and Landlock gives a whole tree.
    Directory,
    /// The rule names one path that is missing at the start. The FUSE
    /// server would give a missing path its tree (SEC-3), so the chain
    /// answers the rule; Landlock skips a missing path anyway.
    Missing,
    /// The rule names a file of pent.
    PentFiles,
    /// The rule names the port of the advisor.
    PentPort,
    /// A subtree covers a sensitive path or a file of pent: only an exact
    /// rule gives such a path.
    Sensitive,
    /// The sandbox cannot take the path as it is: the path is not UTF-8,
    /// or it ends with `*`, which the sandbox reads as a pattern.
    PathForm,
}

impl HeldBack {
    /// The reason as text, for a warning.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Self::Hole => "a deny rule is inside it",
            Self::Directory => "it names one directory, and the sandbox gives only whole trees",
            Self::Missing => "it names one path that is missing at the start",
            Self::PentFiles => "it names the files of pent",
            Self::PentPort => "it names the port of the advisor",
            Self::PathForm => {
                "the sandbox cannot take this path as it is (a name that is not UTF-8, or a trailing *)"
            }
            Self::Sensitive => {
                "a sensitive path or a file of pent is inside it, and only an exact rule gives such a path"
            }
        }
    }
}

/// The warnings of the flags `flags`: each flag on a subtree that covers a
/// sensitive location or a location of the guard list. Such a flag still
/// applies, because the user gives it for this run, but the user must know.
/// A flag that covers the files of pent gets a note: they stay hidden (the
/// pent class comes first in the chain, and the sandbox masks them).
pub(crate) fn flag_warnings(flags: &RuleSet, classes: &Classes) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for rule in &flags.rules {
        let Target::File { kind, width } = &rule.target else {
            continue;
        };
        let (PathWidth::Exact(base) | PathWidth::Subtree(base)) = width;
        // One line for each path: `-w` gives four kinds on one path.
        let text = base.as_path().to_string_lossy();
        let shown = pent_rules::safe(&text);
        let line = match file_held_back(flags, *kind, width, Some(classes), PathKind::of) {
            Some(HeldBack::Sensitive) => {
                format!("a flag gives {shown} for this run, and a sensitive location is inside it")
            }
            Some(HeldBack::PentFiles) => {
                format!("a flag gives {shown}, but the files of pent there stay hidden")
            }
            _ => continue,
        };
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines
}

/// What a path is now, for the grants of an exact rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathKind {
    /// Nothing is at the path.
    Missing,
    /// A directory, also through a link.
    Directory,
    /// A file that is not a directory.
    File,
}

impl PathKind {
    /// What `path` is now. A link counts as its target; a broken link is
    /// missing.
    pub(crate) fn of(path: &Path) -> Self {
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_dir() => Self::Directory,
            Ok(_) => Self::File,
            Err(_) => Self::Missing,
        }
    }
}

impl Grants {
    /// The grants of `rules`. `classes` holds the classes of the user, or
    /// `None` when the home directory is not known: then no subtree goes
    /// into Landlock. `kind_of` tells what a path is now.
    pub(crate) fn of(
        rules: &RuleSet,
        classes: Option<&Classes>,
        kind_of: impl Fn(&Path) -> PathKind,
    ) -> Self {
        let mut grants = Self::default();
        for rule in rules.rules.iter().filter(|r| r.decision == Decision::Allow) {
            if !rules.is_whole(rule) {
                grants.held_back.push((rule.target.clone(), HeldBack::Hole));
                continue;
            }
            match &rule.target {
                Target::File { kind, width } => {
                    if let Some(why) = file_held_back(rules, *kind, width, classes, &kind_of) {
                        grants.held_back.push((rule.target.clone(), why));
                        continue;
                    }
                    let (PathWidth::Exact(base) | PathWidth::Subtree(base)) = width;
                    let path = base.as_path();
                    let lists = &mut grants.paths;
                    match kind {
                        FileKind::List => push_new(&mut lists.traversal, path),
                        FileKind::Read => push_new(&mut lists.read, path),
                        FileKind::Write => push_new(&mut lists.read_write, path),
                        // The execute list of the sandbox gives no read of
                        // a file, and an exec rule includes the read.
                        FileKind::Exec => {
                            push_new(&mut lists.read, path);
                            push_new(&mut lists.execute, path);
                        }
                    }
                    // The program must reach the path: each parent below
                    // `/` gets the traversal. `/` is in the defaults.
                    for parent in path.ancestors().skip(1) {
                        if parent.parent().is_some() {
                            push_new(&mut lists.traversal, parent);
                        }
                    }
                }
                Target::Domain(width) => grants.domains.push(width.to_string()),
                Target::UnixSocket(path) => {
                    // A socket of pent (for example `pentd.sock`) stays out
                    // of the sandbox, as during the run (`Decider::known`).
                    let pent = classes.is_some_and(|c| {
                        c.decide(&Request::UnixSocket(path.clone())).0 == Class::Pent
                    });
                    if pent {
                        grants
                            .held_back
                            .push((rule.target.clone(), HeldBack::PentFiles));
                    } else {
                        grants.unix_sockets.push(path.as_path().to_path_buf());
                    }
                }
                Target::Localhost(port) => {
                    let pent = classes
                        .is_some_and(|c| c.decide(&Request::Localhost(*port)).0 == Class::Pent);
                    if pent {
                        grants
                            .held_back
                            .push((rule.target.clone(), HeldBack::PentPort));
                    } else {
                        grants.ports.push(*port);
                    }
                }
            }
        }
        grants
    }
}

/// The kinds that the sandbox gives for a file rule of the kind `kind`. A
/// write grant of Landlock also gives the right to run a file, so a write
/// rule must hold as an exec rule too.
const fn static_kinds(kind: FileKind) -> &'static [FileKind] {
    match kind {
        FileKind::List => &[FileKind::List],
        FileKind::Read => &[FileKind::Read],
        FileKind::Write => &[FileKind::Write, FileKind::Exec],
        FileKind::Exec => &[FileKind::Exec],
    }
}

/// Why a whole file rule of the kind `kind` on `width` cannot go into
/// Landlock, or `None` when it can.
///
/// An exact rule goes in only for a file that exists at the start: the
/// FUSE server gives a rule on a directory or on a missing path the tree
/// below it, and only a file is a leaf (SEC-3). The class of a subtree is
/// the class of its base alone; [`Classes::subtree_holds_guard`] checks the
/// locations below it.
fn file_held_back(
    rules: &RuleSet,
    kind: FileKind,
    width: &PathWidth,
    classes: Option<&Classes>,
    kind_of: impl Fn(&Path) -> PathKind,
) -> Option<HeldBack> {
    let (PathWidth::Exact(base) | PathWidth::Subtree(base)) = width;
    let path = base.as_path();
    if path.to_str().is_none_or(|text| text.ends_with('*')) {
        return Some(HeldBack::PathForm);
    }
    let subtree = matches!(width, PathWidth::Subtree(_));
    for &given in static_kinds(kind) {
        let same_width = Rule {
            target: Target::File {
                kind: given,
                width: width.clone(),
            },
            decision: Decision::Allow,
            source: Source::Human,
            created: SystemTime::UNIX_EPOCH,
            workspace: None,
        };
        if !rules.is_whole(&same_width) {
            return Some(HeldBack::Hole);
        }
        let class = classes.map(|c| {
            c.decide_alone(&Request::File {
                kind: given,
                path: base.clone(),
            })
        });
        match class {
            Some(Class::Pent) => return Some(HeldBack::PentFiles),
            Some(Class::Sensitive(_)) if subtree => return Some(HeldBack::Sensitive),
            _ if subtree && classes.is_none_or(|c| c.subtree_holds_guard(path, given)) => {
                return Some(HeldBack::Sensitive)
            }
            _ => {}
        }
    }
    if subtree {
        return None;
    }
    match kind_of(path) {
        PathKind::Directory => Some(HeldBack::Directory),
        PathKind::Missing => Some(HeldBack::Missing),
        PathKind::File => None,
    }
}

/// Add the text of `path` to `list` when it is not there. The caller
/// checked that the path is UTF-8.
fn push_new(list: &mut Vec<String>, path: &Path) {
    let text = path.to_string_lossy().into_owned();
    if !list.contains(&text) {
        list.push(text);
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
