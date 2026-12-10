//! A filter of the log: it hides the one error of `fuser` that is
//! expected, and keeps each other line.

use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// The target of the reply errors of `fuser`.
const REPLY_TARGET: &str = "fuser::reply";

/// Hides an error of `fuser` for a reply that the kernel no longer waits
/// for. `fuser` answers each interrupt of the kernel, on a descriptor
/// where the kernel does not know the request, and the kernel refuses the
/// reply with `ENOENT`. That error means nothing to the user. Another
/// failed reply (`EINVAL`, a wrong size) is a fault of the server, and it
/// stays in the log.
pub(crate) struct DroppedReplies;

impl<S: Subscriber> Layer<S> for DroppedReplies {
    fn event_enabled(&self, event: &Event<'_>, _ctx: Context<'_, S>) -> bool {
        let mut fields = Fields::default();
        event.record(&mut fields);
        // `fuser` logs with the `log` crate. The bridge to `tracing` keeps
        // the target in the field `log.target`.
        let target = fields
            .log_target
            .as_deref()
            .unwrap_or_else(|| event.metadata().target());
        target != REPLY_TARGET || !is_dropped_reply(&fields.message)
    }
}

/// The fields of an event that the filter reads.
#[derive(Default)]
struct Fields {
    /// The text of the event.
    message: String,
    /// The target of an event from the `log` crate.
    log_target: Option<String>,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message = value.to_string(),
            "log.target" => self.log_target = Some(value.to_string()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            "log.target" => self.log_target = Some(format!("{value:?}")),
            _ => {}
        }
    }
}

/// Return true for the text of a reply that the kernel refused with
/// `ENOENT`: it no longer waits for that request.
fn is_dropped_reply(message: &str) -> bool {
    message.contains("(os error 2)")
}

#[cfg(test)]
mod tests;
