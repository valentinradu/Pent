//! The chain of deciders as the decider of the sandbox: the questions of
//! the supervisor and of the FUSE server, the plan of a graft, and the
//! class checks of a path.

use std::path::{Path, PathBuf};
use std::time::Duration;

use pent_rules::{
    Class, DecidedBy, Decision, FileKind, PathWidth, Request, RulePath, RuleSet, Target,
};
use pent_sandbox::Caller;

use super::grants::{file_held_back, static_kinds, HeldBack, PathKind};
use super::Decider;

impl Decider {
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
