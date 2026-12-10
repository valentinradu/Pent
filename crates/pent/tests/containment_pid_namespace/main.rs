//! Containment tests: the PID namespace of the Linux sandbox.
//!
//! `README.md` ("Processes") and `docs/security/linux-sandbox.md` (LS-3)
//! claim five properties:
//!
//! 1. The child sees only the processes of the sandbox.
//! 2. The exit code and the signal of the command reach the caller
//!    unchanged.
//! 3. No background process of the sandbox outlives `pent run`.
//! 4. A process of the sandbox cannot signal a process of the host.
//! 5. Pent sends `SIGTERM`, `SIGHUP`, `SIGUSR1` and `SIGUSR2` to the
//!    command.
//!
//! Each test states one property, and each test that asserts an absence
//! also proves in the same run that the child ran and that a permitted
//! action worked.
//!
//! The tests need unprivileged user namespaces, Landlock and `python3`.
//! They print `SKIP <test>: <reason>` and pass when the host cannot run
//! them. Set `PENT_REQUIRE_ALL_TESTS=1` to make each skip a failure.
//!
//! A container gives no private `/proc`, thus no PID namespace: the kernel
//! refuses the mount (see `private_proc_ready`). Property 1, and the
//! promptness of the exit code, need the namespace, so those two tests
//! print `SKIP (container)` there. The other properties hold without it.
//!
//! The tests are in one file for each topic. `support.rs` holds the
//! shared helpers and the victim process of the host.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a setup failure must abort loudly

#[path = "../common/mod.rs"]
mod common;

mod cleanup;
mod descriptors;
mod forwarding;
mod host_signals;
mod status;
mod support;
mod visibility;
