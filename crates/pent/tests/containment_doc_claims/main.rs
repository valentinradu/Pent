//! Containment tests: the limits that `README.md` and `docs/security/`
//! claim and that no other file of this suite holds.
//!
//! Each test names the sentence that it states. A sentence that the
//! sandbox does not keep gets a test with `#[ignore = "OPEN CT-..."]`
//! and an entry in `docs/security/containment.md`.
//!
//! The tests need unprivileged user namespaces, Landlock and `python3`.
//! They print `SKIP <test>: <reason>` and pass when the host cannot run
//! them. Set `PENT_REQUIRE_ALL_TESTS=1` to make each skip a failure.
//!
//! The tests are in one file for each topic. `support.rs` holds the
//! shared helpers.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a setup failure must abort loudly

#[path = "../common/mod.rs"]
mod common;

mod private_dirs;
mod process_tree;
mod sockets;
mod support;
mod terminal;
mod workspace;
