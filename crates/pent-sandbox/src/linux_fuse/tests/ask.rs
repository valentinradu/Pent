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

/// A process that waits in a FUSE request stays there after a signal
/// killed it, until the server replies, and `fuser` answers no interrupt.
/// The worker of the request thus checks its caller: when the caller is
/// gone, the request ends with `EINTR` at once, and the question does
/// not hold the program until its deadline (`FILE_DEADLINE`, 120 s).
#[test]
fn a_question_stops_to_wait_when_its_caller_is_gone() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let area = std::fs::canonicalize(tmp.path())?;
    let decider = Arc::new(Held::default());
    let proc_dir = OwnedFd::from(File::open("/proc")?);
    let policy = AreaPolicy {
        area: area.clone(),
        grants: Arc::new(crate::linux::AccessPolicy::for_fuse()),
        private_above: Vec::new(),
        shared: Arc::new(FileContext {
            decider: Some(Arc::clone(&decider) as Arc<dyn crate::AccessDecider>),
            events: None,
            proc_dir: Some(Arc::new(proc_dir)),
            grafter: Arc::new(crate::linux_graft::Grafter::for_test()?),
            grafted: Mutex::new(std::collections::HashSet::new()),
        }),
    };
    let tree = Arc::new(Tree::new(OwnedFd::from(File::open(&area)?), Some(policy))?);
    let Some(sleep) = crate::find_in_path("sleep", &std::env::var("PATH").unwrap_or_default())
    else {
        crate::test_support::skip("no sleep in PATH");
        return Ok(());
    };
    let mut caller = Command::new(sleep).arg("60").spawn()?;
    let pid = caller.id();

    let (tx, rx) = std::sync::mpsc::channel();
    let theirs = Arc::clone(&tree);
    std::thread::spawn(move || {
        let flags = libc::O_CREAT | libc::O_WRONLY;
        let made = theirs.create(Caller(pid), INodeNo::ROOT, OsStr::new("f"), 0o644, 0, flags);
        // The receiver is gone only when the test failed already.
        let _ = tx.send(made.map(|_| ()));
    });
    // The control: while the caller lives, the request waits.
    let early = rx.recv_timeout(Duration::from_millis(400));
    assert!(early.is_err(), "the request did not wait: {early:?}");

    // The caller ends, and its directory in /proc goes after the wait.
    caller.kill()?;
    caller.wait()?;
    let start = std::time::Instant::now();
    let result = rx.recv_timeout(Duration::from_secs(5));
    let waited = start.elapsed();
    decider.done.store(true, Ordering::Release);
    assert!(
        matches!(result, Ok(Err(e)) if e == Errno::EINTR),
        "the request of a gone caller gave {result:?}"
    );
    assert!(waited < Duration::from_secs(2), "it waited {waited:?}");
    assert!(!area.join("f").exists(), "the file was made");
    Ok(())
}
