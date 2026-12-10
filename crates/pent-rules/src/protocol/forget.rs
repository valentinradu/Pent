//! The removal of rules: the request of `pent rules forget` and its result.

use serde::{Deserialize, Serialize};

use crate::rule::{RuleKey, RulePath, Target};

/// A request to remove rules of one key. pentd is the only writer of the
/// rules, so `pent rules forget` sends this message to pentd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forget {
    /// The key of the rules.
    pub key: RuleKey,
    /// The target of the rules to remove: each rule with this target and
    /// the workspace `workspace` goes. `None` removes each rule of the key.
    pub target: Option<Target>,
    /// The workspace of the rules to remove, with `target`: a rule of the
    /// same target in another workspace stays. `None` names the rules with
    /// no workspace. pentd ignores it when `target` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<RulePath>,
}

/// The result of a [`Forget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forgotten {
    /// The key of the rules.
    pub key: RuleKey,
    /// The number of rules that pentd removed.
    pub count: u32,
}
