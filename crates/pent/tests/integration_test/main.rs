//! CLI integration tests for `pent`.
//!
//! These tests invoke the compiled `pent` binary as a subprocess and verify
//! its behavior end-to-end. Each test operates in an isolated temp directory.
//!
//! # Running
//!
//! ```bash
//! cargo test --test integration_test
//! ```
//!
//! The tests of the Linux sandbox (filesystem containment, network
//! isolation) are in `e2e_linux/`.
//!
//! The tests are in one file for each topic. `support.rs` holds the
//! shared helpers.

#[path = "../common/mod.rs"]
mod common;

mod check;
mod config;
mod execute;
#[cfg(target_os = "linux")]
mod no_hang;
mod support;
