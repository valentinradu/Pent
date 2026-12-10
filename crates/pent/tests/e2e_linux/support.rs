//! The shared helpers of the end-to-end tests: the time limit of a
//! command, the check of the host, and the check of the rules of a run.

use std::time::Duration;

use crate::common::e2e::{have_tools, sandbox_ready};

/// The time limit for one pent command.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(60);

/// Return true if the test can run: the sandbox works and the tools are
/// in `PATH`.
pub(crate) fn ready(test: &str, tools: &[&str]) -> bool {
    have_tools(test, tools) && sandbox_ready(test)
}

/// Assert that the run applied each rule of its key.
#[track_caller]
pub(crate) fn assert_all_rules_apply(what: &str, err: &str) {
    assert!(
        !err.contains("this run does not apply the rule"),
        "{what}: a rule does not apply:\n{err}"
    );
}
