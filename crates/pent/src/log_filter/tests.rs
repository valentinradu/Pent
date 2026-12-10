//! The tests of the filter of the log.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tracing_subscriber::layer::SubscriberExt;

/// Counts the events that reach it.
struct Count(Arc<AtomicUsize>);

impl<S: Subscriber> Layer<S> for Count {
    fn on_event(&self, _event: &Event<'_>, _ctx: Context<'_, S>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// The number of the events of `emit` that pass the filter.
fn passed(emit: impl FnOnce()) -> usize {
    let seen = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry()
        .with(DroppedReplies)
        .with(Count(Arc::clone(&seen)));
    tracing::subscriber::with_default(subscriber, emit);
    seen.load(Ordering::Relaxed)
}

/// Only the refused reply of a request that the kernel dropped goes. A
/// reply that the kernel refused for another cause, and the same text
/// from another target, stay.
#[test]
fn only_a_dropped_reply_goes_from_the_log() {
    let dropped = "Failed to send FUSE reply: No such file or directory (os error 2)";
    let invalid = "Failed to send FUSE reply: Invalid argument (os error 22)";
    assert_eq!(
        passed(|| tracing::error!(target: "fuser::reply", "{dropped}")),
        0
    );
    assert_eq!(
        passed(|| tracing::error!(target: "fuser::reply", "{invalid}")),
        1
    );
    assert_eq!(
        passed(|| tracing::error!(target: "fuser::session", "{dropped}")),
        1
    );
    assert_eq!(passed(|| tracing::info!("pent runs")), 1);
}

/// An event from the `log` crate keeps its target in the field
/// `log.target`, as the bridge `tracing-log` writes it.
#[test]
fn a_dropped_reply_from_the_log_crate_goes_too() {
    let dropped = "Failed to send FUSE reply: No such file or directory (os error 2)";
    let invalid = "Failed to send FUSE reply: Invalid argument (os error 22)";
    let bridged = |message: &'static str| {
        passed(move || tracing::error!(target: "log", { log.target = "fuser::reply" }, "{message}"))
    };
    assert_eq!(bridged(dropped), 0);
    assert_eq!(bridged(invalid), 1);
}
