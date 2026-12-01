//! The facts of the process of an access, for the context of a question
//! (`PLAN.md`, step 8.1).
//!
//! pent reads them from `/proc` only when a question is necessary: the chain
//! of the processes from the program up to the root of the sandbox, and the
//! working directory of the program. The walk stops at the first process
//! that is not the command or one of its children: a parent outside the PID
//! namespace (`PPid` 0), the init of the PID namespace (the fork of pent,
//! PID 1 in it), or `pent run` itself. Each fact is text that the program
//! chose, so it is untrusted.
//!
//! No access that asks a question comes from a page fault (the FUSE server
//! asks only for an open, a create, a change of a name or of the
//! attributes), so the read of `cmdline` does not wait for a lock that the
//! request holds.

use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;

use pent_profile::{ProcessFacts, MAX_CHAIN};

/// The most bytes that pent reads of one command line. A word after it is
/// lost; the context cuts the words to a smaller size anyway.
const MAX_CMDLINE_READ: u64 = 16 * 1024;

/// The most bytes that pent reads of the `status` file of a process.
const MAX_STATUS_READ: u64 = 16 * 1024;

/// The `/proc` where the PID of a process is valid.
#[derive(Debug, Clone)]
pub(crate) enum ProcRoot {
    /// The `/proc` of pent: the supervisor gets the PID of the host.
    Host,
    /// An `O_PATH` descriptor of the `/proc` of the child: the FUSE server
    /// gets the PID in the PID namespace of the child.
    Child(Arc<OwnedFd>),
}

impl ProcRoot {
    /// The path of the directory of `pid`.
    fn dir(&self, pid: u32) -> PathBuf {
        match self {
            Self::Host => PathBuf::from(format!("/proc/{pid}")),
            Self::Child(fd) => PathBuf::from(format!("/proc/self/fd/{}/{pid}", fd.as_raw_fd())),
        }
    }
}

/// The process of an access, as the decider of a question gets it.
#[derive(Debug, Clone)]
pub struct Caller {
    name: String,
    source: Option<(ProcRoot, u32)>,
}

impl Caller {
    /// A caller with the name `name` and no process to read: a test, or an
    /// access with no process.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            source: None,
        }
    }

    /// The process `pid` of `root`, with the name `name`.
    pub(crate) fn in_proc(name: String, root: ProcRoot, pid: u32) -> Self {
        Self {
            name,
            source: Some((root, pid)),
        }
    }

    /// The name of the process (`comm`), or the name that the caller got.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The chain of the processes (the program first, then each parent up
    /// to the root of the sandbox) and the working directory of the
    /// program. A fact that pent cannot read is not there: a process can
    /// end at any time. Each fact is untrusted.
    #[must_use]
    pub fn facts(&self) -> (Vec<ProcessFacts>, Option<String>) {
        let Some((root, pid)) = &self.source else {
            return (Vec::new(), None);
        };
        let cwd = std::fs::read_link(root.dir(*pid).join("cwd"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        (chain(root, *pid, std::process::id()), cwd)
    }
}

/// The chain from `pid` up, without the processes of pent (`pent_pid` and
/// the init of a PID namespace).
fn chain(root: &ProcRoot, mut pid: u32, pent_pid: u32) -> Vec<ProcessFacts> {
    let mut out = Vec::new();
    while out.len() < MAX_CHAIN {
        let dir = root.dir(pid);
        let Some(status) = read_limited(&dir.join("status"), MAX_STATUS_READ) else {
            break;
        };
        let status = String::from_utf8_lossy(&status);
        let parsed = parse_status(&status);
        if parsed.init || pid == pent_pid {
            break;
        }
        out.push(process_facts(&dir, parsed.name));
        match parsed.ppid {
            Some(ppid) if ppid != 0 && ppid != pent_pid => pid = ppid,
            _ => break,
        }
    }
    out
}

/// The name, the program file and the command line of the process in
/// `dir`.
fn process_facts(dir: &std::path::Path, name: String) -> ProcessFacts {
    let exe = std::fs::read_link(dir.join("exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let command = read_limited(&dir.join("cmdline"), MAX_CMDLINE_READ)
        .map(|bytes| {
            bytes
                .split(|b| *b == 0)
                .filter(|w| !w.is_empty())
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect()
        })
        .unwrap_or_default();
    ProcessFacts { name, exe, command }
}

/// At most `limit` bytes of the file `path`.
fn read_limited(path: &std::path::Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

/// The fields of a `status` file that the walk needs.
#[derive(Debug, Default, PartialEq, Eq)]
struct Status {
    name: String,
    ppid: Option<u32>,
    /// The process is the init of its PID namespace: the last PID of
    /// `NSpid` is 1.
    init: bool,
}

/// Parse the `status` file of a process.
fn parse_status(text: &str) -> Status {
    let mut status = Status::default();
    for line in text.lines() {
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match field {
            "Name" => status.name = value.to_string(),
            "PPid" => status.ppid = value.parse().ok(),
            "NSpid" => status.init = value.split_whitespace().last() == Some("1"),
            _ => {}
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_status_gives_the_name_the_parent_and_the_init() {
        let status = parse_status("Name:\tcargo\nState:\tS\nPPid:\t41\nNSpid:\t4242\t7\n");
        assert_eq!(
            status,
            Status {
                name: "cargo".into(),
                ppid: Some(41),
                init: false
            }
        );
        assert!(parse_status("Name:\tpent\nPPid:\t0\nNSpid:\t900\t1\n").init);
        // A kernel with no `NSpid` gives no init.
        assert!(!parse_status("Name:\tx\nPPid:\t1\n").init);
        // A name with a colon keeps it.
        assert_eq!(parse_status("Name:\ta:b\n").name, "a:b");
    }

    #[test]
    fn a_caller_with_no_process_has_no_facts() {
        let caller = Caller::named("node");
        assert_eq!(caller.name(), "node");
        assert_eq!(caller.facts(), (Vec::new(), None));
    }

    /// A child of the test: its chain stops at the test (the process of
    /// pent), and its directory is the one of its start.
    #[test]
    fn the_chain_of_a_child_stops_at_pent() {
        let Ok(mut child) = std::process::Command::new("sleep")
            .arg("30")
            .current_dir("/")
            .spawn()
        else {
            eprintln!("skip: no sleep binary");
            return;
        };
        let caller = Caller::in_proc("sleep".into(), ProcRoot::Host, child.id());
        let (chain, cwd) = caller.facts();
        // The kill fails only if the child ended; the wait reaps it.
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(chain.len(), 1, "{chain:?}");
        let first = chain.first();
        assert_eq!(first.map(|p| p.name.as_str()), Some("sleep"));
        assert_eq!(
            first.map(|p| p.command.clone()),
            Some(vec!["sleep".to_string(), "30".to_string()])
        );
        // The program file is absolute; on NixOS it is the file of coreutils.
        assert!(
            first.is_some_and(|p| p.exe.as_deref().is_some_and(|e| e.starts_with('/'))),
            "{chain:?}"
        );
        assert_eq!(cwd.as_deref(), Some("/"));
        // The test itself is the process of pent: its chain is empty.
        let me = Caller::in_proc("me".into(), ProcRoot::Host, std::process::id());
        assert!(me.facts().0.is_empty());
    }
}
