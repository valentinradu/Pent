use std::num::NonZeroU16;
use std::path::Path;
use std::time::{Duration, SystemTime};

use super::*;
use crate::rule::{Area, Decision, FileKind, PathWidth, PolicyVerdict, Rule, RulePath, Target};

const HOME: &str = "/home/u";

/// 2026-12-12T00:00:00Z.
fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_033_600)
}

fn home() -> Option<&'static Path> {
    Some(Path::new(HOME))
}

fn key() -> RuleKey {
    match "cargo".parse() {
        Ok(key) => key,
        Err(e) => panic!("the key: {e}"),
    }
}

fn parse(text: &str) -> Result<RuleSet, RuleFileError> {
    RuleSet::from_toml(key(), text, home())
}

fn update(set: &RuleSet, old: &str) -> Result<String, RuleFileError> {
    set.update_toml(old, home(), now())
}

fn path(p: &str) -> RulePath {
    match RulePath::new(p) {
        Ok(path) => path,
        Err(e) => panic!("the path {p}: {e}"),
    }
}

fn file(kind: FileKind, width: PathWidth, decision: Decision) -> Rule {
    Rule {
        target: Target::File { kind, width },
        decision,
        workspace: None,
    }
}

fn domain(name: &str, decision: Decision) -> Rule {
    match name.parse() {
        Ok(width) => Rule {
            target: Target::Domain(width),
            decision,
            workspace: None,
        },
        Err(e) => panic!("the domain {name}: {e}"),
    }
}

fn port(n: u16) -> Rule {
    match NonZeroU16::new(n) {
        Some(port) => Rule {
            target: Target::Localhost(port),
            decision: Decision::Allow,
            workspace: None,
        },
        None => panic!("the port 0"),
    }
}

/// Return true if `a` and `b` hold the same rules, with the same count of
/// each rule, in any order.
fn same_rules(a: &[Rule], b: &[Rule]) -> bool {
    a.len() == b.len()
        && a.iter()
            .all(|r| a.iter().filter(|x| *x == r).count() == b.iter().filter(|x| *x == r).count())
}

/// The place of the error of `text`, or `None` when it parses.
fn error_place(text: &str) -> Option<(String, Problem)> {
    match parse(text) {
        Err(RuleFileError::Entry { place, problem }) => Some((place, problem)),
        _ => None,
    }
}

/// A set with each kind of line, both decisions, a workspace and defaults.
fn each_kind() -> RuleSet {
    let mut set = RuleSet::new(key());
    set.rules = vec![
        file(
            FileKind::List,
            PathWidth::Exact(path("/home/u")),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/.cargo")),
            Decision::Allow,
        ),
        file(
            FileKind::Write,
            PathWidth::Subtree(path("/srv/a b \"c\"")),
            Decision::Allow,
        ),
        file(
            FileKind::Exec,
            PathWidth::Subtree(path("/")),
            Decision::Allow,
        ),
        file(
            FileKind::List,
            PathWidth::Subtree(path("/home/u/.aws")),
            Decision::Deny,
        ),
        file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/x")),
            Decision::Deny,
        ),
        file(
            FileKind::Write,
            PathWidth::Exact(path("/home/u/Cargo.lock")),
            Decision::Deny,
        ),
        domain("**.crates.io", Decision::Allow),
        domain("ads.example", Decision::Deny),
        port(5432),
        Rule {
            target: Target::UnixSocket(path("/run/user/1000/bus")),
            decision: Decision::Deny,
            workspace: None,
        },
        Rule {
            target: Target::Domain(match "static.rust-lang.org".parse() {
                Ok(w) => w,
                Err(e) => panic!("{e}"),
            }),
            decision: Decision::Allow,
            workspace: Some(path("/home/u/p")),
        },
    ];
    set.defaults.files = Some(PolicyVerdict::Ask);
    set.defaults.network = Some(PolicyVerdict::Deny);
    set
}

mod global;
mod project;
mod read;
mod update;
