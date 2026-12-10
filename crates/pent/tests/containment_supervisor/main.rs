//! Containment tests: the seccomp supervisor that controls `connect(2)`
//! to a Unix socket.
//!
//! `docs/security/linux-sandbox.md` (LS-1) claims:
//!
//! 1. A connection to a socket that a rule allows works, and the
//!    descriptor of the child keeps its number, its kind and its flags.
//! 2. Every other address gets `EACCES`.
//! 3. The supervisor never answers `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
//!    after it read an `AF_UNIX` address, so a second thread that changes
//!    the address cannot change the result.
//! 4. The child makes a socket of the `AF_UNIX` family for its own use,
//!    with an empty allowlist too, and `socketpair(2)` still works.
//!
//! The supervisor takes the family from the socket, not from the
//! `sockaddr`: a second thread can change the memory of the child after
//! the check, the domain of a socket never (CT-1). It controls each call
//! that carries an address, `sendto(2)` and `sendmsg(2)` with it (CT-2
//! and NET-4 in `docs/security/network.md`).
//!
//! Each test that asserts a refusal also proves in the same run that the
//! child ran and that the permitted socket worked.
//!
//! The tests need unprivileged user namespaces, Landlock and `python3`.
//! They print `SKIP <test>: <reason>` and pass when the host cannot run
//! them. Set `PENT_REQUIRE_ALL_TESTS=1` to make each skip a failure.
//!
//! The tests are in one file for each topic. `support.rs` holds the
//! servers of the test and the run of a probe.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a setup failure must abort loudly

#[path = "../common/mod.rs"]
mod common;

mod answers;
mod empty_allowlist;
mod named;
mod race;
mod refused;
mod sendto;
mod support;
