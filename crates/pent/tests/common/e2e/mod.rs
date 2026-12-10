//! Helpers for the end-to-end tests that run the real `pent` binary.
//!
//! Each test makes its own [`TestEnv`]: a new directory below the
//! temporary directory of Cargo (`CARGO_TARGET_TMPDIR`), with a home
//! directory, the XDG directories in it, and a workspace. Pent always gives
//! access to `/tmp`, so the tests do not put their files there: a test of a
//! denial must use a path that the sandbox does not allow. The tests share
//! no global state, thus they can run in parallel.
//!
//! The tests find the tools (`sh`, `curl`, `getent`, ...) in `PATH`. When a
//! tool is missing, the test prints `SKIP` with the reason and passes.
//!
//! # `PENT_REQUIRE_ALL_TESTS`
//!
//! A test that skips proves nothing. Set `PENT_REQUIRE_ALL_TESTS=1` to make
//! each skip a failure. The continuous integration sets the variable, so a
//! test that stops working makes the build red. See [`skip`].

mod env;
mod guards;
mod output;
mod process;
mod pty;

// Each test binary uses a different subset of the helpers, so a re-export
// that one binary does not use is no error.
#[allow(unused_imports)]
pub use env::TestEnv;
#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use guards::private_proc_ready;
#[allow(unused_imports)]
pub use guards::{
    have_tools, internet, require_all_tests, sandbox_ready, skip, skip_optional, which,
    REQUIRE_ALL_TESTS,
};
#[allow(unused_imports)]
pub use output::{rules, stderr, stdout, strip_ansi};
#[allow(unused_imports)]
pub use process::wait_timeout;
#[allow(unused_imports)]
pub use pty::Pty;

/// The error type of the helpers.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The result of a test.
pub type TestResult = Result<(), BoxError>;
