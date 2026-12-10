#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // integration test: a setup failure should abort the test loudly
//! End-to-end network security tests for the real `pent` binary on Linux.
//!
//! Each test writes a rule file in its own `HOME` and XDG directories,
//! starts a victim server on the host, and runs a hostile command under
//! `pent run`. The command tries to reach a service that no rule allows. A test that passes proves containment; a test
//! with `#[ignore = "OPEN VULN NET-<n>"]` keeps a failing assertion that
//! proves a bypass.
//!
//! # Each test makes what it needs
//!
//! A test of a denial must also prove that the child ran. Each test below
//! has a **positive control**: in the same run, the child reaches a service
//! that it may reach. Without it, a child that never started gives the same
//! output as a child that the sandbox contained.
//!
//! A test never needs a daemon of the host. It binds its own socket in a
//! directory that pent makes private, so the test runs on a machine with no
//! Tailscale, no message bus and no session. When the host has the real
//! socket, the test checks that one too.
//!
//! The tests need unprivileged user namespaces, Landlock and `python3`.
//! They print `SKIP <test>: <reason>` and pass when the environment cannot
//! run them. Set `PENT_REQUIRE_ALL_TESTS=1` to make each skip a failure.
//!
//! The tests are in one file for each topic. `support.rs` holds the
//! victim sockets and the probes.

#![cfg(target_os = "linux")]

#[path = "../common/mod.rs"]
mod common;

mod daemon_sockets;
mod loopback;
mod namespace;
mod support;
mod unix_family;
