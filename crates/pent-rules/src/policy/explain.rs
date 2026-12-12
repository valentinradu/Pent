//! A policy in plain words, and the changes between two versions of a
//! project policy. A change that removes a restriction is marked, so a
//! human sees it before a signature.

use crate::rule::{Area, Decision, FileKind, OnlyLists, PathWidth, PolicyVerdict, Rule, Target};
use crate::rule_file::PolicyBody;

/// The words of an area.
const fn area_words(area: Area) -> &'static str {
    match area {
        Area::Files => "file",
        Area::Network => "network",
        Area::Localhost => "localhost",
        Area::Sockets => "socket",
    }
}

/// The words of a target, as `reads of ~/x/**` or `the domain a.com`.
fn target_words(target: &Target, decision: Decision) -> String {
    match target {
        Target::File { kind, width } => {
            let what = match (decision, kind) {
                (Decision::Deny, FileKind::List) => "each access to",
                (_, FileKind::List) => "the listing of",
                (_, FileKind::Read) => "reads of",
                (_, FileKind::Write) => "writes of",
                (_, FileKind::Exec) => "runs of",
            };
            let path = match width {
                PathWidth::Exact(p) => p.as_path().display().to_string(),
                PathWidth::Subtree(base) => format!("{}/**", base.as_path().display()),
            };
            format!("{what} {path}")
        }
        Target::Domain(width) => format!("the domain {width}"),
        Target::UnixSocket(path) => format!("the socket {}", path.as_path().display()),
        Target::Localhost(port) => format!("the port {port} on localhost"),
    }
}

/// The words of a value of an `only` list.
fn only_words(target: &Target) -> String {
    match target {
        Target::Domain(width) => width.to_string(),
        Target::UnixSocket(path) => path.as_path().display().to_string(),
        Target::Localhost(port) => port.to_string(),
        Target::File { .. } => target.to_string(),
    }
}

/// The words of one rule.
fn rule_words(rule: &Rule) -> String {
    let verb = match rule.decision {
        Decision::Allow => "allow",
        Decision::Deny => "refuse",
    };
    format!("{verb} {}", target_words(&rule.target, rule.decision))
}

/// The words of a default.
fn default_words(area: Area, verdict: PolicyVerdict) -> String {
    let verb = match verdict {
        PolicyVerdict::Allow => "allow",
        PolicyVerdict::Ask => "ask for",
        PolicyVerdict::Deny => "refuse",
    };
    format!("{verb} each {} access that no line names", area_words(area))
}

/// The words of an `only` list.
fn only_list_words(area: Area, list: &[Target]) -> String {
    if list.is_empty() {
        return format!("refuse each {} access", area_words(area));
    }
    let names: Vec<String> = list.iter().map(only_words).collect();
    format!(
        "refuse each {} access outside: {}",
        area_words(area),
        names.join(", ")
    )
}

/// The policy `body` in plain words, one line for each rule, default and
/// `only` list.
#[must_use]
pub fn describe(body: &PolicyBody) -> Vec<String> {
    let mut lines: Vec<String> = body.rules.iter().map(rule_words).collect();
    for area in OnlyLists::AREAS {
        if let Some(list) = body.only.get(area) {
            lines.push(only_list_words(area, list));
        }
    }
    for area in Area::ALL {
        if let Some(verdict) = body.defaults.get(area) {
            lines.push(default_words(area, verdict));
        }
    }
    lines
}

/// One change between two versions of a project policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// True when the change removes a restriction: the new version gives
    /// more than the old one.
    pub removes: bool,
    /// The change in plain words.
    pub text: String,
}

/// The rank of a default for a project: no default gives the most.
const fn strictness(verdict: Option<PolicyVerdict>) -> u8 {
    match verdict {
        None | Some(PolicyVerdict::Allow) => 0,
        Some(PolicyVerdict::Ask) => 1,
        Some(PolicyVerdict::Deny) => 2,
    }
}

/// The changes from the project policy `old` to `new`. Each change that
/// gives more than before has `removes`.
#[must_use]
pub fn changes(old: &PolicyBody, new: &PolicyBody) -> Vec<Change> {
    let mut out = Vec::new();
    let mut push = |removes, text: String| out.push(Change { removes, text });
    for rule in old.rules.iter().filter(|r| !new.rules.contains(r)) {
        push(true, format!("no longer {}", rule_words(rule)));
    }
    for rule in new.rules.iter().filter(|r| !old.rules.contains(r)) {
        push(false, rule_words(rule));
    }
    for area in OnlyLists::AREAS {
        match (old.only.get(area), new.only.get(area)) {
            (Some(list), None) => push(true, format!("no longer {}", only_list_words(area, list))),
            (None, Some(list)) => push(false, only_list_words(area, list)),
            (Some(before), Some(after)) => {
                for t in after.iter().filter(|t| !before.contains(t)) {
                    push(
                        true,
                        format!("let in the {} {}", area_words(area), only_words(t)),
                    );
                }
                for t in before.iter().filter(|t| !after.contains(t)) {
                    push(
                        false,
                        format!(
                            "no longer let in the {} {}",
                            area_words(area),
                            only_words(t)
                        ),
                    );
                }
            }
            (None, None) => {}
        }
    }
    for area in Area::ALL {
        let (before, after) = (old.defaults.get(area), new.defaults.get(area));
        if before == after {
            continue;
        }
        let text = match after {
            Some(verdict) => default_words(area, verdict),
            None => format!("no default for {} accesses", area_words(area)),
        };
        push(strictness(after) < strictness(before), text);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
