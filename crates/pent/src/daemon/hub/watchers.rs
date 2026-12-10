//! The watchers and the events in pentd: the lists for a client, the first
//! batch of a new watcher, and the flush of the new events to each watcher.

use pent_rules::{Event, EventsDropped, Message, RejectReason, SessionId};

use super::outbox::{reject, Batch, Outbox, Watcher};
use super::{Hub, State};

/// The free places that an outbox keeps for the questions and the verdicts.
/// pentd sends a batch of events only to an outbox with more free places,
/// so the events never close a connection.
pub(super) const EVENT_RESERVE: usize = 64;

/// The most events that wait for the next flush. Above it, pentd counts the
/// events as dropped for each watcher.
pub(super) const MAX_PENDING: usize = 4096;

impl Hub {
    /// Keep the event of the session `id`, for its log and for the next
    /// flush to the watchers.
    pub(super) fn event(&self, id: SessionId, event: Event) {
        let mut state = self.lock();
        if let Some(line) = state.denials.record(id, event) {
            if state.watchers.is_empty() {
                // Nobody watches: the log of the session keeps it.
            } else if state.pending.len() < MAX_PENDING {
                state.pending.push(line);
            } else {
                state.pending_lost = state.pending_lost.saturating_add(1);
            }
        }
    }

    /// Send the open questions, the skips and the advices to `outbox`, as
    /// one batch with an end.
    pub(super) fn send_questions(&self, outbox: &Outbox) {
        let mut batch = Batch::default();
        let state = self.lock();
        for question in state.queue.open() {
            batch.push(&Message::Question(question.clone()));
        }
        for skip in state.queue.skips() {
            batch.push(&Message::Skip(skip));
        }
        for advice in state.queue.advices() {
            batch.push(&Message::Advice(advice.clone()));
        }
        drop(state);
        batch.push(&Message::End);
        outbox.send(batch);
    }

    /// Send the refusals of `session` to `outbox`, as one batch with an
    /// end.
    pub(super) fn send_denials(&self, outbox: &Outbox, session: Option<SessionId>) {
        let Some(denials) = self.lock().denials.list(session) else {
            reject(outbox, None, RejectReason::UnknownSession);
            return;
        };
        let mut batch = Batch::default();
        for denial in denials {
            batch.push(&Message::Denial(denial));
        }
        batch.push(&Message::End);
        outbox.send(batch);
    }

    /// Make `outbox` a watcher. It gets the sessions, the open questions
    /// and the recent events first, in one batch.
    pub(super) fn watch(&self, outbox: &Outbox) {
        let mut state = self.lock();
        // A second `Watch` changes nothing: one connection is one
        // watcher, so it gets each message one time.
        if state.watches(outbox) {
            return;
        }
        // The other watchers get the waiting events first, so the new
        // watcher gets them only in the recent events below.
        flush(&mut state);
        let mut batch = Batch::default();
        for info in state.denials.sessions() {
            batch.push(&Message::Session(info));
        }
        for question in state.queue.open() {
            batch.push(&Message::Question(question.clone()));
        }
        for skip in state.queue.skips() {
            batch.push(&Message::Skip(skip));
        }
        for advice in state.queue.advices() {
            batch.push(&Message::Advice(advice.clone()));
        }
        for event in state.denials.recent() {
            batch.push(&Message::Event(event));
        }
        if outbox.send(batch) {
            state.watchers.push(Watcher {
                outbox: outbox.clone(),
                dropped: 0,
            });
        }
    }

    /// Send the new events to the watchers. The server calls this every
    /// [`FLUSH_EVERY`](super::FLUSH_EVERY).
    pub(crate) fn flush_events(&self) {
        flush(&mut self.lock());
    }
}

/// Send the waiting events to each watcher in one batch. A watcher whose
/// outbox has no room above [`EVENT_RESERVE`] does not get the batch:
/// pentd counts its events as dropped and sends the count with the next
/// batch that fits, so a loss is never silent.
pub(super) fn flush(state: &mut State) {
    let events = std::mem::take(&mut state.pending);
    let lost = std::mem::take(&mut state.pending_lost);
    // The lines are encoded already (`Denials::record`).
    let lines = Batch(events.concat());
    let count = u64::try_from(events.len()).unwrap_or(u64::MAX);
    for watcher in &mut state.watchers {
        let missed = watcher.dropped.saturating_add(lost);
        let mut batch = Batch::default();
        if missed > 0 {
            batch.push(&Message::EventsDropped(EventsDropped { count: missed }));
        }
        batch.0.push_str(&lines.0);
        if batch.is_empty() {
            continue;
        }
        if watcher.outbox.send_spare(batch, EVENT_RESERVE) {
            watcher.dropped = 0;
        } else {
            watcher.dropped = missed.saturating_add(count);
        }
    }
}
