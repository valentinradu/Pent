//! Helpers that the tests of this crate share.
//!
//! A test that cannot run in the current environment must say so, and the
//! continuous integration must not stay green when a test stops to run.
//! [`skip`] prints the test and the reason, and it fails the test when
//! `PENT_REQUIRE_ALL_TESTS` is set. The pipelines set that variable,
//! because each machine of the pipeline has everything that the tests need
//! (see `docs/testing/ghost-tests.md`, rules 2 and 3).

/// The variable that turns a skip into a failure.
const REQUIRE_ALL: &str = "PENT_REQUIRE_ALL_TESTS";

/// The name of the current test. libtest runs each test in a thread with
/// the name of the test.
fn test_name() -> String {
    std::thread::current()
        .name()
        .unwrap_or("an unnamed test")
        .to_string()
}

/// Report that the test does not run, and give the reason.
///
/// # Panics
/// Panics when `PENT_REQUIRE_ALL_TESTS` is set: in that environment a skip
/// is a defect.
#[track_caller]
pub(crate) fn skip(reason: &str) {
    let test = test_name();
    assert!(
        std::env::var_os(REQUIRE_ALL).is_none(),
        "{test} does not run, and {REQUIRE_ALL} is set: {reason}"
    );
    eprintln!("SKIP {test}: {reason}");
}

/// Report that a part of the test does not run, for a limit that a
/// machine of the pipeline can also have (a container, a race on a port).
/// `PENT_REQUIRE_ALL_TESTS` does not make this a failure.
pub(crate) fn limit(reason: &str) {
    eprintln!("SKIP (limit) {}: {reason}", test_name());
}
