//! The shared helpers of the tests of the rules: a rule, a file rule, an
//! access and a rule set.

use super::*;

mod decide;
mod domain;
mod values;
mod whole;

type TestResult = Result<(), RuleError>;

fn path(p: &str) -> Result<RulePath, RuleError> {
    RulePath::new(p)
}

fn rule(target: Target, decision: Decision) -> Rule {
    Rule {
        target,
        decision,
        workspace: None,
    }
}

fn file(kind: FileKind, width: PathWidth, decision: Decision) -> Rule {
    rule(Target::File { kind, width }, decision)
}

fn read(path: &RulePath) -> Access<'_> {
    Access::File {
        kind: FileKind::Read,
        path,
    }
}

fn list(path: &RulePath) -> Access<'_> {
    Access::File {
        kind: FileKind::List,
        path,
    }
}

fn set(rules: Vec<Rule>) -> Result<RuleSet, RuleError> {
    Ok(RuleSet {
        key: "claude".parse()?,
        rules,
        defaults: Defaults::default(),
        only: crate::OnlyLists::new(),
    })
}
