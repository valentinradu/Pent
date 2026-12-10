//! The tests of the FUSE areas and the graft helper, with the shared
//! helpers: the check of the host, the waits, and a fake decider.

use super::*;

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use super::grafter::{valid_relative, GraftError, MAX_GRAFT_PATH};
use super::plan::{writable_holes, MAX_CHILD_GRAFTS, MAX_CHILD_PLANS};

mod areas;
mod by_hand;
mod plans;
mod units;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Return true if this host can run a sandbox with a FUSE area.
fn ready() -> bool {
    let reason = if crate::check_availability().is_err() {
        "no Landlock or no user namespaces"
    } else if !crate::linux_fuse::tests::fuse_available() {
        "no unprivileged FUSE mount in a user namespace"
    } else if crate::find_in_path("python3", &std::env::var("PATH").unwrap_or_default()).is_none() {
        "no python3 in PATH"
    } else {
        return true;
    };
    // The pipelines set the variable: there a skip is a defect.
    assert!(
        std::env::var_os("PENT_REQUIRE_ALL_TESTS").is_none(),
        "the test does not run, and PENT_REQUIRE_ALL_TESTS is set: {reason}"
    );
    eprintln!("skip: {reason}");
    false
}

/// Wait until `path` exists.
fn wait_for(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !path.exists() {
        if std::time::Instant::now() > deadline {
            return Err(format!("{} did not appear", path.display()).into());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Ok(())
}

/// The process IDs (on the host) of each `sh -c` whose script contains
/// `marker`, with the parent of each one.
fn find_processes(marker: &str) -> Vec<(u32, u32)> {
    let mut found = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return found;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        // The program is `sh -c SCRIPT`; another process can hold the
        // marker in a longer command line.
        let text = String::from_utf8_lossy(&cmdline);
        if !text.starts_with("sh\0-c\0") || !text.contains(marker) {
            continue;
        }
        let ppid = std::fs::read_to_string(entry.path().join("stat"))
            .ok()
            .and_then(|stat| {
                let after = stat.rsplit_once(')')?.1.to_string();
                after.split_whitespace().nth(1)?.parse::<u32>().ok()
            });
        if let Some(ppid) = ppid {
            found.push((pid, ppid));
        }
    }
    found
}

fn user_ns(pid: u32) -> std::io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/ns/user"))
}

/// A request of the kind `kind` for the file `p`.
fn file_request(
    kind: pent_rules::FileKind,
    p: &Path,
) -> Result<pent_rules::Request, Box<dyn std::error::Error>> {
    Ok(pent_rules::Request::File {
        kind,
        path: pent_rules::RulePath::new(p.to_path_buf())?,
    })
}

/// The chain of the processes of a caller and its working directory.
type FactsOf = (Vec<pent_rules::ProcessFacts>, Option<String>);

/// A decider for the tests: it allows the listed requests, refuses the
/// rest, hides the paths below `pent`, and records each question.
#[derive(Debug)]
struct FakeDecider {
    allow: Vec<pent_rules::Request>,
    pent: PathBuf,
    asked: std::sync::Mutex<Vec<(String, pent_rules::Request)>>,
    /// The facts of the caller of each question: the chain of its
    /// processes and its working directory.
    facts: std::sync::Mutex<Vec<(pent_rules::Request, FactsOf)>>,
    /// The widths that a graft may give.
    graftable: Vec<PathBuf>,
    /// The target of an allowed request, for the graft of an answer.
    targets: Vec<(pent_rules::Request, pent_rules::Target)>,
    /// How long `graft_plan` waits: a slow decider shows that the
    /// program waits for the grafts at the start.
    graft_delay: std::time::Duration,
    /// The holes of each graft: the paths below a graftable width.
    holes: Vec<PathBuf>,
    /// The requests that a rule allows: the decider knows them with no
    /// question, as the chain of `pent run` knows a rule.
    rules: Vec<pent_rules::Request>,
}

impl FakeDecider {
    fn new(allow: Vec<pent_rules::Request>, pent: PathBuf) -> Self {
        Self {
            allow,
            pent,
            asked: std::sync::Mutex::new(Vec::new()),
            facts: std::sync::Mutex::new(Vec::new()),
            graftable: Vec::new(),
            targets: Vec::new(),
            graft_delay: std::time::Duration::ZERO,
            holes: Vec::new(),
            rules: Vec::new(),
        }
    }
}

impl crate::AccessDecider for FakeDecider {
    fn known(&self, request: &pent_rules::Request) -> Option<pent_rules::Decision> {
        self.rules
            .contains(request)
            .then_some(pent_rules::Decision::Allow)
    }

    fn decide(
        &self,
        caller: &crate::Caller,
        request: pent_rules::Request,
        _deadline: std::time::Duration,
    ) -> pent_rules::Decision {
        let decision = if self.allow.contains(&request) {
            pent_rules::Decision::Allow
        } else {
            pent_rules::Decision::Deny
        };
        self.facts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((request.clone(), caller.facts()));
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((caller.name().to_string(), request));
        decision
    }

    fn hidden(&self, path: &Path) -> bool {
        path.starts_with(&self.pent)
    }

    fn normal_write(&self, path: &Path) -> bool {
        !path.starts_with(&self.pent)
    }

    fn moves_guard(&self, _from: &Path, _to: &Path) -> bool {
        false
    }

    fn graft_plan(&self, target: &pent_rules::Target) -> Option<Vec<PathBuf>> {
        std::thread::sleep(self.graft_delay);
        let pent_rules::Target::File {
            width: pent_rules::PathWidth::Subtree(base),
            ..
        } = target
        else {
            return None;
        };
        let base = base.as_path();
        self.graftable.iter().any(|g| g == base).then(|| {
            self.holes
                .iter()
                .filter(|h| h.starts_with(base))
                .cloned()
                .collect()
        })
    }

    fn decide_target(
        &self,
        caller: &crate::Caller,
        request: pent_rules::Request,
        deadline: std::time::Duration,
    ) -> (pent_rules::Decision, Option<pent_rules::Target>) {
        let target = self
            .targets
            .iter()
            .find(|(r, _)| *r == request)
            .map(|(_, t)| t.clone());
        (self.decide(caller, request, deadline), target)
    }
}
