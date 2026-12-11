//! The wait of a question of the sandbox: no deadline, and a caller that
//! stops to wait ends it.

use super::*;
use pent_sandbox::{AccessDecider as _, Waiter};
use std::time::{Duration, Instant};

/// A runtime, and a decider of the sandbox whose pentd takes each
/// question and never answers. The rules allow `/run/known.sock`.
fn silent_sandbox() -> (tokio::runtime::Runtime, SandboxDecider, UnixStream) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (session, theirs) = runtime.block_on(async {
        let (ours, theirs) = UnixStream::pair().unwrap();
        (Session::over_stream(ours), theirs)
    });
    let known = rule(Target::UnixSocket(path("/run/known.sock")), Decision::Allow);
    let sandbox = SandboxDecider {
        decider: std::sync::Arc::new(Decider::new(
            set(vec![known]),
            set(vec![]),
            classes(),
            Some(session),
        )),
        runtime: runtime.handle().clone(),
        limit: None,
    };
    (runtime, sandbox, theirs)
}

/// A question has no deadline: it waits while the caller waits, and it
/// ends with no decision when the caller stops to wait.
#[test]
fn a_question_waits_until_its_caller_stops_to_wait() {
    let (_runtime, sandbox, _pentd) = silent_sandbox();
    let start = Instant::now();
    let gone = || start.elapsed() > Duration::from_millis(500);
    let decided = sandbox.decide(
        &Caller::named("cargo"),
        Request::UnixSocket(path("/run/x.sock")),
        &Waiter::new(&gone),
    );
    let waited = start.elapsed();
    assert_eq!(decided, None);
    assert!(
        waited >= Duration::from_millis(500) && waited < Duration::from_secs(3),
        "{waited:?}"
    );
}

/// A decision that a rule knows comes first, also for a caller that is
/// gone already.
#[test]
fn a_known_decision_needs_no_waiting_caller() {
    let (_runtime, sandbox, _pentd) = silent_sandbox();
    let gone = || true;
    let decided = sandbox.decide(
        &Caller::named("cargo"),
        Request::UnixSocket(path("/run/known.sock")),
        &Waiter::new(&gone),
    );
    assert_eq!(decided, Some(Decision::Allow));
}
