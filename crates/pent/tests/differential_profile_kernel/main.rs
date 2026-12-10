//! A. The rules against the kernel.
//!
//! The rule file of a key is one description of the policy; the kernel is
//! another. This file runs the real `pent` binary for each row of
//! [`differential::FS_CASES`] and asserts that the result of the run is
//! the result that the rules state.
//!
//! The table holds a profile for each row. The test translates the
//! profile into the rule file of the key, with the map of `Grants::of`
//! (`crates/pent/src/commands/decide/grants.rs`):
//!
//! - `read`, `read_write` and `execute` become the rule kinds `read`,
//!   `write` and `exec`;
//! - an entry that names the target of a row of the same profile is a
//!   file and gets the exact width; each other entry is a directory and
//!   gets the subtree width (`/**`);
//! - `~` is the home directory, and a relative entry is below the
//!   workspace, because a rule path is always absolute;
//! - `unix_sockets` becomes `unix-socket`, and `domains` becomes `domain`.
//!
//! The test writes nothing by hand: the table holds the profile, the path,
//! the access and the verdict. To add a case, add one line to the table.
//! [`HELD_BACK_ROWS`] holds the rows where the rule form gives another
//! verdict than the profile, each with its reason.
//!
//! Each row that asserts a denial has a row that asserts the access in the
//! same table, so a run that fails for another reason cannot pass the
//! table. Each probe also prints `PENT_CHILD_RAN` first: a child that never
//! started proves nothing.
//!
//! A test skips (it prints `SKIP` and passes) when the sandbox or a tool is
//! absent. Set `PENT_REQUIRE_ALL_TESTS=1` to make each skip a failure.
//!
//! ```text
//! cargo test -p pent --test differential_profile_kernel -- --include-ignored --nocapture
//! ```
//!
//! The tests are in one file for each topic. `rules.rs` translates a
//! profile into a rule file, and `run.rs` runs a row.

#![cfg(target_os = "linux")]

#[path = "../common/mod.rs"]
mod common;

#[path = "../common/differential/mod.rs"]
mod differential;

mod diffs;
mod limits;
mod rules;
mod run;
mod table;
