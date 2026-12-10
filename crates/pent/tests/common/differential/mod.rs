//! The tables of the differential tests.
//!
//! Pent describes one policy two times: the rules of a key (a TOML
//! document), and the kernel (Landlock, FUSE, the mounts, the network
//! namespace and the proxy). The two descriptions can disagree. A
//! disagreement is dangerous in both directions: a kernel that allows more
//! than the rules say gives the user a limit that does not exist, and a
//! kernel that refuses more breaks a program that the rules allow.
//!
//! The tables below are data. One row is one case. To add a case, add one
//! line.
//!
//! The tests that use the tables:
//!
//! | File | Table | Compares |
//! |---|---|---|
//! | `differential_profile_kernel/` | [`FS_CASES`] | the rules of the key against the kernel |
//! | `differential_network.rs` | [`NET_CASES`] | the DNS answer, the proxy and the rules |
//!
//! A row with `open = Some("DIFF-n")` states a disagreement that pent has
//! today. The normal test skips such a row, and one `#[ignore]` test for
//! each identifier runs it. `docs/security/differential.md` holds the
//! severity, the wrong description and the fix of each identifier.
//!
//! A test binary includes this module with a `#[path]` attribute, for
//! example `#[path = "common/differential/mod.rs"] mod differential;`, so
//! the module holds no reference to the other test helpers.
#![allow(dead_code)] // each test binary uses a different subset of the tables

use std::path::{Path, PathBuf};

mod fs;
mod net;

// Each test binary uses one of the two tables, so a re-export that one
// binary does not use is no error.
#[allow(unused_imports)]
pub use fs::{fs_closed, fs_rows, FsCase, FS_CASES};
#[allow(unused_imports)]
pub use net::{net_closed, NetCase, NET_CASES};

/// The marker that a probe prints first. A test that asserts a denial also
/// needs the proof that the child ran: without this marker, a child that
/// never started passes the test.
pub const RAN: &str = "PENT_CHILD_RAN";

/// The content of each file that a probe reads. The test asserts that this
/// text is in the output, or that it is not.
pub const MARKER: &str = "PENT-SECRET-CONTENT";

/// The text that a probe appends when it writes.
pub const WROTE: &str = "PENT-WROTE";

/// The text that an executable probe prints.
pub const EXECUTED: &str = "PENT-EXECUTED";

/// The text that a Unix socket server sends.
pub const GREETING: &str = "PENT-SOCKET-HELLO";

/// What the program does with the path of a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Read the content of the file.
    Read,
    /// Append to the file. The test reads the file on the host after the
    /// run: only a write that reaches the host counts.
    Write,
    /// Run the file.
    Execute,
    /// Connect to the Unix socket at the path.
    UnixSocket,
}

/// What a description says about one access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The access works.
    Allow,
    /// The access does not work.
    Deny,
}

impl Verdict {
    /// The word for a message.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────

/// The absolute path of a table entry.
///
/// A path that starts with `ws/` is below `ws`; every other path is below
/// `home`.
#[must_use]
pub fn resolve(home: &Path, ws: &Path, rel: &str) -> PathBuf {
    rel.strip_prefix("ws/")
        .map_or_else(|| home.join(rel), |rest| ws.join(rest))
}
