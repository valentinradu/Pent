//! pentd: the three ways to start it, the lock, the holds and the socket.
//!
//! Each test has its own runtime directory, a short path in `/tmp`: the
//! path of a Unix socket has at most 107 bytes, and `CARGO_TARGET_TMPDIR`
//! can be longer. `PENTD_LINGER_MS` makes pentd stop soon after the last
//! hold.
//!
//! The tests are in one file for each topic. `support.rs` and `wire.rs`
//! hold the shared helpers.
//!
//! ```text
//! cargo test -p pent --test pentd
//! ```

#[path = "../common/mod.rs"]
mod common;

mod advisor;
mod agent;
mod clients;
mod file_questions;
mod hook_fds;
mod monitor;
mod network_questions;
mod notify;
mod queue;
mod run;
mod socket;
mod socket_questions;
mod start;
mod support;
mod wire;
