//! The shared helpers of the tests of the private directories: the
//! marker of a probe, the checks of the output, and a test socket.

use std::io::Write as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Output;

use crate::common::e2e::{have_tools, sandbox_ready, stderr, stdout};

/// The marker that each probe prints first. It is the positive control for
/// "the child ran at all".
pub(crate) const RAN: &str = "PENT_CHILD_RAN";

/// Return true when this machine can run the tests of this file.
pub(crate) fn ready(test: &str) -> bool {
    have_tools(test, &["sh", "python3"]) && sandbox_ready(test)
}

/// The output of pent and of the child, as one text.
pub(crate) fn text(out: &Output) -> String {
    format!("{}{}", stdout(out), stderr(out))
}

/// Fail when the child did not run.
#[track_caller]
pub(crate) fn assert_ran(out: &Output) -> String {
    let all = text(out);
    assert!(
        all.contains(RAN),
        "the child did not run, so the test proves nothing:\n{all}"
    );
    all
}

/// Fail when the output does not hold `needle`. Use it for the positive
/// control of a test.
#[track_caller]
pub(crate) fn assert_allowed(all: &str, needle: &str, what: &str) {
    assert!(
        all.contains(needle),
        "the permitted access did not work ({what}), so the test proves nothing:\n{all}"
    );
}

/// Fail when the output holds `needle`.
#[track_caller]
pub(crate) fn assert_absent(all: &str, needle: &str, what: &str) {
    assert!(!all.contains(needle), "{what}:\n{all}");
}

/// A unique directory of this test process under the host `/tmp`.
///
/// The sandbox covers `/tmp` with an empty tmpfs, so a victim file there
/// stands for the temporary file of another program of the user.
pub(crate) fn host_tmp(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("pent-ct-{}-{tag}", std::process::id()))
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Bind a Unix socket at `path` and send `banner` to each client.
pub(crate) fn serve(path: &Path, banner: &'static [u8]) -> std::io::Result<()> {
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            // A fake peer: the other side can be gone, and the test checks
            // what arrives, not this result.
            let _ = stream.write_all(banner);
        }
    });
    Ok(())
}
