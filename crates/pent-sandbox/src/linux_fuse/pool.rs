//! The pool of worker threads that run the requests that can ask a
//! question or wait.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use super::sys::lock;
use super::Tree;

/// One request for a worker of the pool.
type Job = Box<dyn FnOnce(&Tree) + Send>;

/// The most workers of one tree. A request waits in the queue when all of
/// them are busy.
const MAX_WORKERS: usize = 1024;

/// The workers that stay when they have no job.
const MIN_WORKERS: usize = 4;

/// How long a worker with no job waits before it ends.
const IDLE_LIFE: Duration = Duration::from_secs(5);

/// The worker threads of one tree. A request goes to an idle worker. When
/// no worker is idle, the pool starts one more, up to [`MAX_WORKERS`], so a
/// request that waits for a question blocks no other request. A worker
/// with no job for [`IDLE_LIFE`] ends, but [`MIN_WORKERS`] stay.
#[derive(Default)]
pub(super) struct Pool {
    state: Mutex<PoolState>,
    wake: std::sync::Condvar,
}

#[derive(Default)]
struct PoolState {
    jobs: std::collections::VecDeque<Job>,
    workers: usize,
    idle: usize,
    closed: bool,
}

impl Pool {
    /// Give `job` to a worker. If no worker can start and none runs, run
    /// the job here, so that the request still gets its answer.
    pub(super) fn submit(self: &Arc<Self>, tree: &Arc<Tree>, job: Job) {
        let mut state = lock(&self.state);
        state.jobs.push_back(job);
        if state.idle >= state.jobs.len() || state.workers >= MAX_WORKERS {
            self.wake.notify_one();
            return;
        }
        state.workers = state.workers.saturating_add(1);
        drop(state);
        let (pool, theirs) = (Arc::clone(self), Arc::clone(tree));
        let started = std::thread::Builder::new()
            .name("pent-fuse-req".to_string())
            .spawn(move || pool.work(&theirs));
        if started.is_err() {
            let mut state = lock(&self.state);
            state.workers = state.workers.saturating_sub(1);
            if state.workers == 0 {
                let job = state.jobs.pop_front();
                drop(state);
                if let Some(job) = job {
                    job(tree);
                }
            }
        }
    }

    /// The loop of one worker.
    fn work(&self, tree: &Tree) {
        let mut state = lock(&self.state);
        loop {
            if let Some(job) = state.jobs.pop_front() {
                drop(state);
                job(tree);
                state = lock(&self.state);
                continue;
            }
            if state.closed {
                break;
            }
            state.idle = state.idle.saturating_add(1);
            let (next, wait) = self
                .wake
                .wait_timeout(state, IDLE_LIFE)
                .unwrap_or_else(PoisonError::into_inner);
            state = next;
            state.idle = state.idle.saturating_sub(1);
            if wait.timed_out() && state.jobs.is_empty() && state.workers > MIN_WORKERS {
                break;
            }
        }
        state.workers = state.workers.saturating_sub(1);
    }

    /// Let each worker end when the queue is empty.
    pub(super) fn close(&self) {
        lock(&self.state).closed = true;
        self.wake.notify_all();
    }
}
