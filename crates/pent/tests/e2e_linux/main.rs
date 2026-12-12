//! End-to-end tests on Linux: the real `pent` binary, the real sandbox.
//!
//! Each test has its own directories below `CARGO_TARGET_TMPDIR` (see
//! `common::e2e::TestEnv`): its own `HOME`, `XDG_CONFIG_HOME`,
//! `XDG_STATE_HOME` and workspace. The tests share no state and run in
//! parallel.
//!
//! # Requirements
//!
//! Landlock (ABI v3 or later) and unprivileged user namespaces. Pent needs
//! no root and no capability. The tests find `sh`, `curl`, `getent`, `sleep`
//! and `sudo` in `PATH`. A test skips (it prints `SKIP` and passes) when the
//! sandbox is not available or a tool is missing. The network tests need
//! the internet; they skip when `curl https://example.com` fails without
//! pent.
//!
//! No test has an `#[ignore]` mark: a test that the continuous integration
//! must run never carries one. Set `PENT_REQUIRE_ALL_TESTS=1` to make each
//! skip a failure.
//!
//! ```text
//! cargo test -p pent --test e2e_linux -- --nocapture
//! ```
//!
//! The tests are in one file for each topic. `support.rs` holds the
//! shared helpers.

#![cfg(target_os = "linux")]

#[path = "../common/mod.rs"]
mod common;

mod agents;
mod network;
mod policy;
mod run_rules;
mod signals;
mod support;
