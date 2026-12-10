//! Security tests for the Linux filesystem and process sandbox of
//! `pent run`.
//!
//! Each test runs the real `pent` binary with no rule file in an
//! isolated `HOME`, `XDG_CONFIG_HOME` and `XDG_STATE_HOME` under
//! `CARGO_TARGET_TMPDIR` (not `/tmp`, because the child gets its own empty
//! `/tmp`; a test of `/tmp` makes its victim there on purpose). A test
//! creates its own victim resources, so it needs no X11, D-Bus or SSH agent
//! on the host.
//!
//! A test that asserts the secure behaviour has two uses:
//! - It passes: the defense works, and the test is a regression guard.
//! - It fails: the sandbox is open. The test then has an
//!   `#[ignore = "OPEN VULN LS-<n>: ..."]` attribute, so the suite stays
//!   green, and the assertion stays as the proof of the finding. Run the
//!   suite with `--include-ignored` to see the failure.
//!
//! A test skips with a message when Landlock or a user namespace is not
//! available, or when `python3` is missing.
//!
//! The tests are in one file for each topic. `support.rs` holds the
//! harness and the guards.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; failures are the point

#[path = "../common/mod.rs"]
mod common;

mod base;
mod files;
mod ipc;
mod private_dirs;
mod processes;
mod support;
