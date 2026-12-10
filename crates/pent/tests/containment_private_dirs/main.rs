//! Containment tests: the private `/tmp`, `/var/tmp` and `/run` of the
//! Linux sandbox.
//!
//! The documents claim four properties for these directories
//! (`README.md`, "Private `/tmp`, `/var/tmp` and `/run`", and
//! `docs/security/linux-sandbox.md`, LS-2):
//!
//! 1. Only the paths that the session needs come back.
//! 2. The child reaches neither the store of pent nor the socket of a
//!    daemon of the host.
//! 3. A symbolic link in a bound path does not lead outside.
//! 4. The child cannot undo a mount.
//!
//! Each test below states one property. A test that asserts that something
//! is not reachable also proves, in the same run, that the child ran and
//! that a permitted access worked. Without that positive control a child
//! that never started would pass the test.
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

mod host_resources;
mod links;
mod mounts;
mod named_paths;
mod support;
mod tmpfs;
