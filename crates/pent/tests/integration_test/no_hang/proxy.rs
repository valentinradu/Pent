//! A local binary with a domain rule exits before the deadline.

use tempfile::TempDir;

use crate::common::TEST_PROFILE;

use super::{detect_binary, pent_timeout, rules_home};

// ── with rules: a domain rule → ProxyOnly ─────────────────────────────────
//
// The rule file lives only in the isolated `home`.

#[allow(clippy::unwrap_used)] // infrastructure helper: to_str()/TempDir failures are hard errors
fn assert_proxy_mode_exits_quickly(name: &str) {
    let Some(bin) = detect_binary(name) else {
        crate::common::e2e::skip_optional(name, "not in PATH or ~/.local/bin");
        return;
    };
    let bin_s = bin.to_str().unwrap();

    let dir = TempDir::new().unwrap();
    let home = rules_home(TEST_PROFILE, &["domain api.anthropic.com"]);

    let (ok, stderr) = pent_timeout(
        dir.path(),
        home.path(),
        &["run", "-w", "--key", TEST_PROFILE, "--", bin_s, "--version"],
        5, // the proxy setup takes much less than 1s; allow 5s total
    );
    assert!(
        ok,
        "pent run (proxy mode) -- {name} --version timed out (5s)\n\
             hint: pent may be hanging in the proxy setup or the child is \
             not routing through the proxy\nstderr:\n{stderr}",
    );
}

#[test]
fn claude_proxy_mode_exits_quickly() {
    assert_proxy_mode_exits_quickly("claude");
}
