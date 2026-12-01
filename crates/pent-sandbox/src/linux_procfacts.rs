//! The facts of the process of an access, for the context of a question
//! (`PLAN.md`, step 8.1), and the reads of `/proc` that they need.
//!
//! pent reads them from `/proc` only when a question is necessary: the chain
//! of the processes from the program up to the root of the sandbox, and the
//! working directory of the program. The walk keeps only the processes in
//! the user namespace of the program. It stops at the first parent in
//! another user namespace (`pent run`, a process of the host, the graft
//! helper above the nested namespace of a run with FUSE areas), at the init
//! of a PID namespace (the fork of pent, PID 1 in it), at a parent outside
//! the PID namespace (`PPid` 0), and after [`MAX_CHAIN`] processes. The walk
//! compares no PID with a PID of pent, so the PID namespace of the view does
//! not matter. Each fact is text that the program chose, so it is untrusted.
//!
//! Each read is relative to one descriptor of a `/proc` directory, with
//! `openat(2)` and `readlinkat(2)`. No access that asks a question comes
//! from a page fault (the FUSE server asks only for an open, a create, a
//! change of a name or of the attributes), so the read of `cmdline` does not
//! wait for a lock that the request holds.

use std::ffi::{CString, OsString};
use std::io::Read;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::Arc;

use pent_profile::{ProcessFacts, MAX_CHAIN};

/// The most bytes that pent reads of one command line. A word after it is
/// lost; the context cuts the words to a smaller size anyway.
const MAX_CMDLINE_READ: u64 = 16 * 1024;

/// The most bytes that pent reads of the `status` file of a process.
const MAX_STATUS_READ: u64 = 16 * 1024;

/// The most bytes that pent reads of `comm`: the kernel gives at most 16.
const MAX_COMM_READ: u64 = 64;

/// The size of the buffer of `readlinkat(2)`. A longer target counts as
/// unreadable.
const LINK_BUFFER: usize = 4096;

/// The `/proc` where the PID of a process is valid.
#[derive(Debug, Clone)]
pub(crate) enum ProcRoot {
    /// The `/proc` of pent: the supervisor gets the PID of the host.
    Host,
    /// An `O_PATH` descriptor of the `/proc` of the child: the FUSE server
    /// gets the PID in the PID namespace of the child.
    Child(Arc<OwnedFd>),
}

/// An open `/proc` directory.
enum ProcDir {
    Owned(OwnedFd),
    Shared(Arc<OwnedFd>),
}

impl ProcDir {
    fn fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Owned(fd) => fd.as_fd(),
            Self::Shared(fd) => fd.as_fd(),
        }
    }
}

impl ProcRoot {
    /// Open the directory of this root.
    fn open(&self) -> Option<ProcDir> {
        match self {
            Self::Host => open_host_proc().map(ProcDir::Owned),
            Self::Child(fd) => Some(ProcDir::Shared(Arc::clone(fd))),
        }
    }
}

/// An `O_PATH` descriptor of the `/proc` of pent.
fn open_host_proc() -> Option<OwnedFd> {
    // SAFETY: a static NUL-terminated path and integer flags.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::open(
            c"/proc".as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    // SAFETY: `open` returned a new descriptor that nothing else owns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// At most `limit` bytes of the file `rel` below the directory `dir`. The
/// open does not follow a link at the last part.
pub(crate) fn read_at(dir: BorrowedFd<'_>, rel: &str, limit: u64) -> Option<Vec<u8>> {
    let name = CString::new(rel).ok()?;
    // SAFETY: `name` is NUL-terminated; `dir` is an open descriptor.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `openat` returned a new descriptor that nothing else owns.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// The target of the link `rel` below the directory `dir`, or `None` when
/// pent cannot read it or when it is longer than [`LINK_BUFFER`].
pub(crate) fn read_link_at(dir: BorrowedFd<'_>, rel: &str) -> Option<PathBuf> {
    let name = CString::new(rel).ok()?;
    let mut buf = vec![0_u8; LINK_BUFFER];
    // SAFETY: `name` is NUL-terminated, `dir` is an open descriptor, and
    // `buf` has `buf.len()` writable bytes.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let len = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    // A negative length is an error; a full buffer can be a cut target.
    let len = usize::try_from(len).ok().filter(|l| *l < buf.len())?;
    buf.truncate(len);
    Some(PathBuf::from(OsString::from_vec(buf)))
}

/// The `comm` of the process `pid` below the `/proc` directory `dir`.
pub(crate) fn read_comm(dir: BorrowedFd<'_>, pid: u32) -> Option<String> {
    let bytes = read_at(dir, &format!("{pid}/comm"), MAX_COMM_READ)?;
    Some(String::from_utf8_lossy(&bytes).trim_end().to_string())
}

/// The working directory of the task `tid` of the host.
pub(crate) fn host_task_cwd(tid: u32) -> Option<PathBuf> {
    let dir = open_host_proc()?;
    read_link_at(dir.as_fd(), &format!("{tid}/cwd"))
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
        let Some(dir) = root.open() else {
            return (Vec::new(), None);
        };
        let dir = dir.fd();
        let cwd =
            read_link_at(dir, &format!("{pid}/cwd")).map(|p| p.to_string_lossy().into_owned());
        (chain(dir, *pid), cwd)
    }
}

/// The chain from `pid` up, in the user namespace of `pid`, without the
/// init of a PID namespace.
fn chain(dir: BorrowedFd<'_>, mut pid: u32) -> Vec<ProcessFacts> {
    let mut out = Vec::new();
    let Some(userns) = read_link_at(dir, &format!("{pid}/ns/user")) else {
        return out;
    };
    while out.len() < MAX_CHAIN {
        let Some(status) = read_at(dir, &format!("{pid}/status"), MAX_STATUS_READ) else {
            break;
        };
        let parsed = parse_status(&String::from_utf8_lossy(&status));
        // A process in another user namespace is no part of the program:
        // pent, the graft helper or a process of the host.
        let same_ns = read_link_at(dir, &format!("{pid}/ns/user")).is_some_and(|n| n == userns);
        if parsed.init || !same_ns {
            break;
        }
        out.push(process_facts(dir, pid, parsed.name));
        match parsed.ppid {
            Some(ppid) if ppid != 0 => pid = ppid,
            _ => break,
        }
    }
    out
}

/// The name, the program file and the command line of the process `pid`.
fn process_facts(dir: BorrowedFd<'_>, pid: u32, name: String) -> ProcessFacts {
    let exe = read_link_at(dir, &format!("{pid}/exe")).map(|p| p.to_string_lossy().into_owned());
    let command = read_at(dir, &format!("{pid}/cmdline"), MAX_CMDLINE_READ)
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

    /// A process and its parent in the same user namespace: the walk goes
    /// up from a child of the test through the test, and it stops at the
    /// limit or at the first parent in another namespace. A child in a new
    /// user namespace is alone in its chain: the walk stops at the test, as
    /// it stops at `pent run` or at the graft helper.
    #[test]
    fn the_chain_stops_at_a_change_of_the_user_namespace() {
        let Ok(mut plain) = std::process::Command::new("sleep")
            .arg("30")
            .current_dir("/")
            .spawn()
        else {
            eprintln!("skip: no sleep binary");
            return;
        };
        let caller = Caller::in_proc("sleep".into(), ProcRoot::Host, plain.id());
        let (chain, cwd) = caller.facts();
        // The kill fails only if the child ended; the wait reaps it.
        let _ = plain.kill();
        let _ = plain.wait();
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
        // The test shares the namespace of its child, so it is the parent.
        assert!(chain.len() >= 2, "{chain:?}");
        assert_eq!(
            chain.get(1).map(|p| p.command.first().cloned()),
            Some(std::env::args().next()),
            "{chain:?}"
        );

        let userns = std::process::Command::new("unshare")
            .args(["--user", "true"])
            .status();
        if !userns.is_ok_and(|s| s.success()) {
            eprintln!("skip: no unshare binary or no unprivileged user namespace");
            return;
        }
        let Ok(mut nested) = std::process::Command::new("unshare")
            .args(["--user", "sleep", "30"])
            .spawn()
        else {
            eprintln!("skip: no unshare binary");
            return;
        };
        // `unshare` runs `sleep` with `execve` after its namespace is ready.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let (chain, _) = loop {
            let facts = Caller::in_proc("sleep".into(), ProcRoot::Host, nested.id()).facts();
            let ready = facts.0.first().is_some_and(|p| p.name == "sleep");
            if ready || std::time::Instant::now() > deadline {
                break facts;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        // The kill fails only if the child ended; the wait reaps it.
        let _ = nested.kill();
        let _ = nested.wait();
        let names: Vec<&str> = chain.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["sleep"], "{chain:?}");
    }
}
