//! The chain of deciders as the decider of the sandbox: the questions of
//! the supervisor and of the FUSE server, the plan of a graft, and the
//! class checks of a path.

use std::path::{Path, PathBuf};
use std::time::Duration;

use pent_rules::{
    Class, DecidedBy, Decision, FileKind, Narrowing, PathWidth, Request, Rule, RulePath, RuleSet,
    Target,
};
use pent_sandbox::{Caller, Waiter};

use super::grants::{file_held_back, static_kinds, HeldBack, PathKind};
use super::{Decider, FLAGS, GLOBAL};

impl Decider {
    /// The plan of a graft of `target` (see
    /// `pent_sandbox::AccessDecider::graft_plan`): `None` for no graft, or
    /// the holes of the graft. A graft needs a subtree of files that is in
    /// the normal class, with no deny rule of a flag, a rule or an answer
    /// inside it and no file of pent inside it. Each existing sensitive
    /// directory inside it becomes a hole; another sensitive location
    /// keeps the width with FUSE (`Classes::graft_holes`). Without the
    /// classes of the user no graft is safe.
    pub(super) fn graft_plan(&self, target: &Target) -> Option<Vec<PathBuf>> {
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
        let sets = [
            self.user_set(FLAGS),
            self.user_set(GLOBAL),
            Some(&answers.rules),
        ];
        for set in sets.into_iter().flatten() {
            let whole = |r: &Rule| set.is_whole(r);
            match file_held_back(&whole, *kind, width, Some(classes), PathKind::of) {
                None | Some(HeldBack::Sensitive) => {}
                Some(_) => return None,
            }
        }
        drop(answers);
        // A project layer that narrows the width keeps it in FUSE.
        if self.policy().narrowed(target, Narrowing::DenyOrAsk) {
            return None;
        }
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
    pub(super) fn target_of(&self, request: &Request, decided: DecidedBy) -> Option<Target> {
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
            DecidedBy::Flag(Decision::Allow) => self.user_set(FLAGS).and_then(find),
            DecidedBy::Rule(Decision::Allow) => self.user_set(GLOBAL).and_then(find),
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
    pub(super) fn normal_write(&self, path: &Path) -> bool {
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
    pub(super) fn moves_guard(&self, from: &Path, to: &Path) -> bool {
        self.classes
            .as_ref()
            .is_some_and(|c| c.moves_name(from, to))
    }
}

/// The chain of deciders as the decider of the sandbox (files, Unix
/// sockets and ports). The FUSE server and the supervisor call it in a
/// worker thread, which waits on the runtime of `pent run` for the
/// decision.
pub(crate) struct SandboxDecider {
    /// The chain of the run.
    pub decider: std::sync::Arc<Decider>,
    /// The runtime of `pent run`, where the worker thread waits.
    pub runtime: tokio::runtime::Handle,
    /// The limit of the wait of a question: `None` in use, and a short
    /// time in a test (see [`question_limit`]).
    pub limit: Option<Duration>,
}

/// The variable that gives each question of a run a limit, in
/// milliseconds. Only the tests set it: a refused access asks, and a test
/// that only probes a refusal must not wait for an answer that nobody
/// gives.
const QUESTION_LIMIT_VAR: &str = "PENT_QUESTION_LIMIT_MS";

/// How often a waiting question checks its caller.
const CALLER_CHECK: Duration = Duration::from_millis(100);

/// The limit of the wait of a question: `None`, or the time of
/// [`QUESTION_LIMIT_VAR`], at most [`pent_rules::MAX_DEADLINE`].
pub(crate) fn question_limit() -> Option<Duration> {
    std::env::var(QUESTION_LIMIT_VAR)
        .ok()
        .and_then(|v| v.parse().ok())
        .map(|ms| Duration::from_millis(ms).min(pent_rules::MAX_DEADLINE))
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
    fn decide(&self, caller: &Caller, request: Request, waiter: &Waiter<'_>) -> Option<Decision> {
        self.decide_target(caller, request, waiter).map(|(d, _)| d)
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

    /// The question waits with no deadline. Every [`CALLER_CHECK`] it asks
    /// `waiter` whether the caller still waits, and it stops when not. A
    /// decision that the chain knows comes first, also for a caller that
    /// is gone.
    fn decide_target(
        &self,
        caller: &Caller,
        request: Request,
        waiter: &Waiter<'_>,
    ) -> Option<(Decision, Option<Target>)> {
        let decided = self.runtime.block_on(async {
            let decide = self.decider.decide(caller, request.clone(), self.limit);
            tokio::pin!(decide);
            let mut check = tokio::time::interval(CALLER_CHECK);
            loop {
                tokio::select! {
                    biased;
                    decided = &mut decide => return Some(decided),
                    _ = check.tick() => {
                        if waiter.gone() {
                            return None;
                        }
                    }
                }
            }
        })?;
        Some((
            decided.decision(),
            self.decider.target_of(&request, decided),
        ))
    }
}
