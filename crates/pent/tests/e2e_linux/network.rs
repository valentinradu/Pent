//! A domain rule allows its domain, and the run denies other domains.

use crate::common::e2e::{have_tools, internet, stderr, stdout, TestEnv, TestResult};
use crate::support::ready;

// ── network ──────────────────────────────────────────────────────────────

/// The curl command that fetches `url`, with no output.
fn curl_args(extra: &[&str]) -> Vec<String> {
    ["curl", "-sS", "-o", "/dev/null", "--max-time", "20"]
        .iter()
        .chain(extra)
        .map(|s| (*s).to_string())
        .collect()
}

/// A domain rule allows its domain and the run denies other domains,
/// also at the DNS level. A direct connection past the proxy fails.
#[test]
fn network_rules_allow_the_domain_and_deny_others() -> TestResult {
    if !ready("network_rules", &["curl", "sh"]) || !internet("network_rules") {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A name with no rule asks a question; the deny rule
    // refuses example.org at once.
    env.install_rules("net", &["domain example.com", "deny domain example.org"])?;
    let run = |args: &[String]| {
        let mut all = vec!["run", "-w", "--key", "net", "--"];
        all.extend(args.iter().map(String::as_str));
        env.pent(&all)
    };

    let out = run(&curl_args(&["https://example.com"]))?;
    assert!(out.status.success(), "allowed: {}", stderr(&out));

    let out = run(&curl_args(&["https://example.org"]))?;
    assert!(!out.status.success(), "example.org must be denied");
    // A refused file in an area is a denial too: curl
    // can read `~/.ssh/known_hosts` of the user of the host. So the
    // count depends on the host, and the test looks for the domain.
    assert!(stderr(&out).contains("pent denials"), "{}", stderr(&out));
    let denials = stdout(&env.pent(&["denials"])?);
    assert!(denials.contains("domain example.org"), "{denials}");

    let out = run(&curl_args(&["--noproxy", "*", "https://example.com"]))?;
    assert!(
        !out.status.success(),
        "a direct connection must fail: {}",
        stderr(&out)
    );

    if have_tools("network_rules (getent)", &["getent"]) {
        let out = run(&[
            "sh".to_string(),
            "-c".to_string(),
            "getent hosts example.com >/dev/null && echo ALLOWED_RESOLVES; \
                 getent hosts example.org >/dev/null || echo DENIED_FAILS"
                .to_string(),
        ])?;
        assert_eq!(
            stdout(&out),
            "ALLOWED_RESOLVES\nDENIED_FAILS\n",
            "{}",
            stderr(&out)
        );
    }
    Ok(())
}
