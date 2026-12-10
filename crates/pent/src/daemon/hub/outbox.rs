//! The outbox of a connection: the batches of encoded lines that wait for
//! its writer, and the watchers. A full outbox closes its connection.

use std::sync::Arc;

use pent_rules::{Message, QuestionId, RejectReason, Rejected};
use tokio::sync::{mpsc, Notify};

use super::OUTBOX_LEN;

/// One or more encoded lines, each with its `\n`, for one write.
#[derive(Debug, Clone, Default)]
pub(crate) struct Batch(pub(super) String);

impl Batch {
    /// Encode `message` and add its line. A message that cannot be one line
    /// is not added: the hub checks the length of each question before it
    /// queues it, so this does not break the order of the numbers.
    pub(super) fn push(&mut self, message: &Message) {
        match message.encode_line() {
            Ok(line) => self.0.push_str(&line),
            Err(e) => tracing::warn!("pentd cannot encode a message: {e}"),
        }
    }

    /// A batch of one message.
    pub(super) fn of(message: &Message) -> Self {
        let mut batch = Self::default();
        batch.push(message);
        batch
    }

    /// Return true if the batch has no line.
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The text of the lines.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

/// The messages to one connection. When the client does not read and the
/// outbox is full, the outbox asks the connection to close.
#[derive(Debug, Clone)]
pub(crate) struct Outbox {
    pub(super) tx: mpsc::Sender<Batch>,
    close: Arc<Notify>,
}

impl Outbox {
    /// A new outbox, the receiver for the writer of the connection, and the
    /// signal to close the connection.
    pub(crate) fn new() -> (Self, mpsc::Receiver<Batch>, Arc<Notify>) {
        let (tx, rx) = mpsc::channel(OUTBOX_LEN);
        let close = Arc::new(Notify::new());
        (
            Self {
                tx,
                close: Arc::clone(&close),
            },
            rx,
            close,
        )
    }

    /// Send `batch`. Returns false when the connection is gone or full;
    /// a full connection gets the signal to close. An empty batch is not
    /// sent.
    pub(super) fn send(&self, batch: Batch) -> bool {
        if batch.is_empty() {
            return true;
        }
        match self.tx.try_send(batch) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.close.notify_one();
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Send `batch` only when the outbox keeps more than `reserve` free
    /// places. Returns false when pentd did not send it. A full outbox does
    /// not close the connection here: the caller counts what it dropped.
    pub(super) fn send_spare(&self, batch: Batch, reserve: usize) -> bool {
        if self.tx.capacity() <= reserve {
            return false;
        }
        self.tx.try_send(batch).is_ok()
    }

    /// Return true if `self` and `other` reach the same connection.
    pub(super) fn same(&self, other: &Self) -> bool {
        self.tx.same_channel(&other.tx)
    }
}

/// A connection that watches, and the events that it did not get.
#[derive(Debug)]
pub(super) struct Watcher {
    pub(super) outbox: Outbox,
    /// The events that pentd dropped for this watcher since its last batch
    /// of events.
    pub(super) dropped: u64,
}

impl Watcher {
    /// Send `batch`, as [`Outbox::send`].
    pub(super) fn send(&self, batch: Batch) -> bool {
        self.outbox.send(batch)
    }

    /// Return true if this watcher is the connection of `outbox`.
    pub(super) fn same(&self, outbox: &Outbox) -> bool {
        self.outbox.same(outbox)
    }
}

/// Send `message` to one connection. A closed or a full connection is not
/// an error here: its task ends soon.
pub(super) fn send(outbox: &Outbox, message: &Message) {
    // A false result means that the connection ends; nothing else to do.
    let _ = outbox.send(Batch::of(message));
}

/// Send `batch` to each watcher, and forget each watcher that is gone or
/// full.
pub(super) fn broadcast(watchers: &mut Vec<Watcher>, batch: &Batch) {
    if batch.is_empty() {
        return;
    }
    watchers.retain(|w| w.send(batch.clone()));
}

/// The refusal of the answer to `id`.
pub(super) fn rejected(id: QuestionId, reason: RejectReason) -> Message {
    Message::Rejected(Rejected {
        id: Some(id),
        reason,
    })
}

/// Refuse a message of a client.
pub(super) fn reject(outbox: &Outbox, id: Option<QuestionId>, reason: RejectReason) {
    send(outbox, &Message::Rejected(Rejected { id, reason }));
}
