//! The wait of a question: a caller that ends does not wait for the
//! answer. The tests call the operations of the tree directly.

use super::*;

/// A decider that knows no rule and holds each question until the test
/// lets it go, or for at most 30 s.
#[derive(Debug, Default)]
struct Held {
    done: std::sync::atomic::AtomicBool,
}

impl crate::AccessDecider for Held {
    fn known(&self, _request: &pent_rules::Request) -> Option<pent_rules::Decision> {
        None
    }

    fn decide(
        &self,
        _caller: &crate::Caller,
        _request: pent_rules::Request,
        _deadline: Duration,
    ) -> pent_rules::Decision {
        let start = std::time::Instant::now();
        while !self.done.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(10));
        }
        pent_rules::Decision::Allow
    }

    fn normal_write(&self, _path: &Path) -> bool {
        true
    }
}

/// A tree of a new area whose questions go to `decider`, with the `/proc`
/// of this process as the `/proc` of the child.
fn tree_with(
    decider: Arc<dyn crate::AccessDecider>,
) -> Result<(tempfile::TempDir, PathBuf, Arc<Tree>), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let area = std::fs::canonicalize(tmp.path())?;
    let policy = AreaPolicy {
        area: area.clone(),
        grants: Arc::new(crate::linux::AccessPolicy::for_fuse()),
        private_above: Vec::new(),
        shared: Arc::new(FileContext {
            decider: Some(decider),
            events: None,
            proc_dir: Some(Arc::new(OwnedFd::from(File::open("/proc")?))),
            grafter: Arc::new(crate::linux_graft::Grafter::for_test()?),
            grafted: Mutex::new(std::collections::HashSet::new()),
        }),
    };
    let tree = Arc::new(Tree::new(OwnedFd::from(File::open(&area)?), Some(policy))?);
    Ok((tmp, area, tree))
}

/// Start a create of `name` by the caller `pid` in a thread. The result
/// comes on the channel.
fn create_in_thread(
    tree: &Arc<Tree>,
    pid: u32,
    name: &'static str,
) -> std::sync::mpsc::Receiver<Result<(), Errno>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let theirs = Arc::clone(tree);
    std::thread::spawn(move || {
        let flags = libc::O_CREAT | libc::O_WRONLY;
        let made = theirs.create(
            Caller(pid),
            INodeNo::ROOT,
            OsStr::new(name),
            0o644,
            0,
            flags,
        );
        // The receiver is gone only when the test failed already.
        let _ = tx.send(made.map(|_| ()));
    });
    rx
}

/// Ends the caller process and lets the decider go, also when an
/// assertion of the test fails.
struct CleanUp {
    caller: Option<std::process::Child>,
    decider: Arc<Held>,
}

impl Drop for CleanUp {
    fn drop(&mut self) {
        if let Some(mut caller) = self.caller.take() {
            // The test may have ended the caller already.
            let _ = caller.kill();
            let _ = caller.wait();
        }
        self.decider.done.store(true, Ordering::Release);
    }
}

/// A process that waits in a FUSE request stays there after a signal
/// killed it, until the server replies, and `fuser` answers no interrupt.
/// The worker of the request thus checks its caller: when the caller is
/// gone, the request ends with `EINTR` at once, and the question does
/// not hold the program until its deadline (`FILE_DEADLINE`, 120 s).
#[test]
fn a_question_stops_to_wait_when_its_caller_is_gone() -> TestResult {
    let Some(sleep) = crate::find_in_path("sleep", &std::env::var("PATH").unwrap_or_default())
    else {
        crate::test_support::skip("no sleep in PATH");
        return Ok(());
    };
    let decider = Arc::new(Held::default());
    let (_tmp, area, tree) = tree_with(Arc::clone(&decider) as Arc<dyn crate::AccessDecider>)?;
    let mut clean = CleanUp {
        caller: Some(Command::new(sleep).arg("60").spawn()?),
        decider: Arc::clone(&decider),
    };
    let pid = clean.caller.as_ref().map_or(0, std::process::Child::id);
    let rx = create_in_thread(&tree, pid, "f");
    // The control: while the caller lives, the request waits.
    let early = rx.recv_timeout(Duration::from_millis(400));
    assert!(early.is_err(), "the request did not wait: {early:?}");

    // The caller ends, and its directory in /proc goes after the wait.
    if let Some(mut caller) = clean.caller.take() {
        caller.kill()?;
        caller.wait()?;
    }
    let start = std::time::Instant::now();
    let result = rx.recv_timeout(Duration::from_secs(5));
    let waited = start.elapsed();
    drop(clean);
    assert!(
        matches!(result, Ok(Err(e)) if e == Errno::EINTR),
        "the request of a gone caller gave {result:?}"
    );
    assert!(waited < Duration::from_secs(2), "it waited {waited:?}");
    assert!(!area.join("f").exists(), "the file was made");
    Ok(())
}

/// The kernel gives the PID 0 to a process outside the PID namespace of
/// the child. Pent cannot check such a caller, so its question waits for
/// the decision, as before the check of the caller.
#[test]
fn a_caller_with_no_pid_waits_for_its_decision() -> TestResult {
    let decider = Arc::new(Held::default());
    let (_tmp, area, tree) = tree_with(Arc::clone(&decider) as Arc<dyn crate::AccessDecider>)?;
    let clean = CleanUp {
        caller: None,
        decider: Arc::clone(&decider),
    };
    let rx = create_in_thread(&tree, 0, "f");
    let early = rx.recv_timeout(Duration::from_millis(400));
    assert!(early.is_err(), "the request did not wait: {early:?}");
    drop(clean);
    let result = rx.recv_timeout(Duration::from_secs(5));
    assert!(matches!(result, Ok(Ok(()))), "the request gave {result:?}");
    assert!(area.join("f").exists(), "the allow did not make the file");
    Ok(())
}

/// A decider whose rules allow each access. Its `decide` is slow, so a
/// worker that waits for it in a thread checks the caller first.
#[derive(Debug)]
struct AllowAll;

impl crate::AccessDecider for AllowAll {
    fn known(&self, _request: &pent_rules::Request) -> Option<pent_rules::Decision> {
        Some(pent_rules::Decision::Allow)
    }

    fn decide(
        &self,
        _caller: &crate::Caller,
        _request: pent_rules::Request,
        _deadline: Duration,
    ) -> pent_rules::Decision {
        std::thread::sleep(Duration::from_millis(300));
        pent_rules::Decision::Allow
    }

    fn normal_write(&self, _path: &Path) -> bool {
        true
    }
}

/// A decision that a rule knows needs no question, no thread and no
/// check of the caller: the request of a caller that pent cannot see is
/// still allowed at once.
#[test]
fn a_known_decision_needs_no_live_caller() -> TestResult {
    let (_tmp, area, tree) = tree_with(Arc::new(AllowAll))?;
    // A PID above the limit of the kernel names no task.
    let pid_max: u32 = std::fs::read_to_string("/proc/sys/kernel/pid_max")?
        .trim()
        .parse()?;
    let rx = create_in_thread(&tree, pid_max, "f");
    let result = rx.recv_timeout(Duration::from_secs(5));
    assert!(matches!(result, Ok(Ok(()))), "the request gave {result:?}");
    assert!(area.join("f").exists(), "the rule did not make the file");
    Ok(())
}
