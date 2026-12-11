//! The worker threads of the supervisor. A worker answers a notification
//! later, so that a question or a slow connection does not stop the other
//! processes of the sandbox.

use std::os::fd::OwnedFd;

use pent_rules::WatchEvent;

use super::notif::{send_resp, Answer};
use super::supervisor::Supervisor;

/// The most worker threads that wait for a connection to the host at one
/// time. A program with more blocking connections in flight makes the
/// supervisor wait for the next one itself.
pub(super) const MAX_CONNECT_WORKERS: usize = 64;

/// The most worker threads that wait for a question at one time. A
/// question above the limit gets the refusal at once, with no question.
pub(super) const MAX_QUESTION_WORKERS: usize = 64;

/// A pool of worker threads of the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pool {
    /// Connections to the host, which end within `CONNECT_LIMIT`.
    Connect,
    /// Questions, which wait for a human until the answer or until the
    /// call ends.
    Question,
}

impl Pool {
    /// The most workers of the pool at one time.
    const fn limit(self) -> usize {
        match self {
            Self::Connect => MAX_CONNECT_WORKERS,
            Self::Question => MAX_QUESTION_WORKERS,
        }
    }

    /// The name of a worker thread of the pool.
    const fn thread_name(self) -> &'static str {
        match self {
            Self::Connect => "pent-connect",
            Self::Question => "pent-ask",
        }
    }
}

/// The number of busy workers of each pool. The counts are separate, so
/// the questions, which wait long, never take the slots of the short
/// connections to the host: else the supervisor waits for each
/// connection itself, and each process of the sandbox waits with it.
#[derive(Debug, Default)]
pub(super) struct WorkerSlots {
    connect: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    question: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl WorkerSlots {
    /// Take a slot of `pool`, or `None` when the pool is full.
    pub(super) fn take(&self, pool: Pool) -> Option<Slot> {
        use std::sync::atomic::Ordering;
        let count = match pool {
            Pool::Connect => &self.connect,
            Pool::Question => &self.question,
        };
        if count.fetch_add(1, Ordering::SeqCst) >= pool.limit() {
            count.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(std::sync::Arc::clone(count)))
    }
}

/// A busy slot of a worker pool. The drop gives the slot back.
#[derive(Debug)]
pub(super) struct Slot(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Supervisor {
    /// Let a worker thread of `pool` run `job` and send the answer that it
    /// gives to its notification, so that a question or a slow connection
    /// does not stop the other processes of the sandbox. The worker sends
    /// the event of the job.
    ///
    /// Return false, and do nothing, when the pool is full (see
    /// [`Pool::limit`]) or a copy of the listener fails.
    pub(super) fn defer_job<F>(&mut self, pool: Pool, job: F) -> bool
    where
        F: FnOnce(&OwnedFd) -> (libc::seccomp_notif_resp, Option<WatchEvent>) + Send + 'static,
    {
        let Some(events) = self.events.clone() else {
            return false;
        };
        let Some(slot) = self.workers.take(pool) else {
            return false;
        };
        let Ok(listener) = self.listener.try_clone() else {
            return false;
        };
        let mut buf = vec![0u64; self.resp.len()];
        let work = move || {
            let _slot = slot;
            let (resp, event) = job(&listener);
            if let Err(err) = send_resp(&listener, &mut buf, resp) {
                tracing::warn!("seccomp recorder: NOTIF_SEND of a worker: {err}");
            }
            if let Some(event) = event {
                // The caller can drop the receiver; the answer above
                // matters, not the event.
                let _ = events.send(event);
            }
        };
        match std::thread::Builder::new()
            .name(pool.thread_name().to_string())
            .spawn(work)
        {
            Ok(_) => {
                self.answer = Answer::Deferred;
                true
            }
            // The closure, its copies and the slot are gone with the error.
            Err(_) => false,
        }
    }
}
