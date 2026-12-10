//! The count of the refusals of a run, and its message at the end.

use std::collections::HashSet;

use pent_rules::{Outcome, WatchEvent};

/// Counts the distinct refusals of this run.
#[derive(Default)]
pub(super) struct DeniedCount {
    seen: HashSet<WatchEvent>,
}

impl DeniedCount {
    /// Count `event` if the sandbox or the proxy refused it.
    pub(super) fn record(&mut self, event: &WatchEvent) {
        if event.outcome() == Outcome::Allowed {
            return;
        }
        self.seen.insert(event.clone());
    }

    /// The number of distinct refusals.
    pub(super) fn count(&self) -> usize {
        self.seen.len()
    }
}

/// The message for `count` refusals.
pub(super) fn denied_message(count: usize) -> Option<String> {
    match count {
        0 => None,
        1 => Some("1 access denied; see it: pent denials".to_string()),
        n => Some(format!("{n} accesses denied; see them: pent denials")),
    }
}
