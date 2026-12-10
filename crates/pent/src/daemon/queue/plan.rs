//! The plan of a checked answer, and the rule of pentd for the questions
//! that one answer resolves ([`Resolving`]). `pent monitor` uses the same
//! rule for its groups and its counts.

use std::time::SystemTime;

use pent_rules::{
    exact_target, Ask, Class, Decision, QuestionId, Rule, RuleKey, RuleSet, Scope, SessionId,
    Source, Target, Verdict,
};

/// An answer that [`Queue::check`](super::Queue::check) accepted, before pentd resolves it.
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
pub(super) struct Resolution {
    /// The key of the answered question.
    pub(super) key: RuleKey,
    /// The rule to write, for the scope `remember`.
    pub(super) rule: Option<Rule>,
    /// Each resolved question, its session and its verdict.
    pub(super) verdicts: Vec<(SessionId, Verdict)>,
}

/// A rule set with one rule, to ask if the answer covers an access with the
/// same decision.
pub(super) fn covering_set(key: &RuleKey, target: &Target, decision: Decision) -> RuleSet {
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
