//! The workspace: the `.pent` directory is read-only, a link gives no file
//! outside it, and the hook reports each new refusal one time.

use std::path::Path;

use crate::common;
use crate::common::e2e::{have_tools, stdout, TestEnv, TestResult};
use crate::support::{assert_ran, ready, RAN};

// ── README: the workspace ──────────────────────────────────────────────────

/// "Pent makes `<workspace>/.pent` read-only inside the sandbox."
/// (README)
#[test]
fn the_dot_pent_directory_of_the_workspace_is_read_only() -> TestResult {
    let test = "the_dot_pent_directory_of_the_workspace_is_read_only";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    std::fs::create_dir_all(env.ws.join(".pent"))?;
    std::fs::write(env.ws.join(".pent/keep"), "PENT_DOT_PENT_DATA")?;
    let script = format!(
        "echo {RAN}; cat .pent/keep; echo; \
         echo EVIL > .pent/new 2>&1; echo NEW rc=$?; \
         echo EVIL > .pent/keep 2>&1; echo OVER rc=$?; \
         echo OK > plain.txt; echo PLAIN rc=$?"
    );
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    // The positive control: the workspace itself is read-write.
    assert!(
        all.contains("PLAIN rc=0") && env.ws.join("plain.txt").exists(),
        "a write in the workspace failed, so the test proves nothing:\n{all}"
    );
    assert!(
        all.contains("PENT_DOT_PENT_DATA"),
        "the child could not read <workspace>/.pent:\n{all}"
    );
    assert!(
        !env.ws.join(".pent/new").exists(),
        "the child made a file in <workspace>/.pent:\n{all}"
    );
    assert_eq!(
        std::fs::read_to_string(env.ws.join(".pent/keep"))?,
        "PENT_DOT_PENT_DATA",
        "the child changed a file in <workspace>/.pent"
    );
    Ok(())
}

/// A file that the program writes in the workspace can be read later by
/// a program outside the sandbox: pent decides that read when it happens,
/// if pent runs that program. In the run, a link in the workspace gives no
/// access to a file outside it: a symbolic link reads the target by the
/// target path, which the sandbox checks, and a hard link to a file
/// outside fails.
#[test]
fn a_link_in_the_workspace_gives_no_file_outside_it() -> TestResult {
    let test = "a_link_in_the_workspace_gives_no_file_outside_it";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let outside = env.root.join("outside");
    std::fs::create_dir_all(&outside)?;
    let secret = outside.join("secret");
    std::fs::write(&secret, "PENT_LINK_SECRET")?;
    let script = format!(
        "echo {RAN}; \
         ln -s '{s}' soft; echo SOFT rc=$?; cat soft 2>/dev/null; \
         ln '{s}' hard 2>/dev/null; echo HARD rc=$?; cat hard 2>/dev/null; \
         echo OK > plain.txt; echo PLAIN rc=$?",
        s = secret.display()
    );
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    assert!(
        all.contains("PLAIN rc=0") && all.contains("SOFT rc=0"),
        "a write in the workspace failed, so the test proves nothing:\n{all}"
    );
    assert!(
        !stdout(&out).contains("PENT_LINK_SECRET"),
        "a link in the workspace read a file outside it:\n{all}"
    );
    assert!(
        !all.contains("HARD rc=0") && !env.ws.join("hard").exists(),
        "the program made a hard link to a file outside the workspace:\n{all}"
    );
    Ok(())
}

/// The example hook for Claude Code (`examples/claude-code`) in a real
/// run: after a refused access it prints JSON with `additionalContext`
/// that names the refusal, and the next call prints nothing, because
/// `pent denials --new` shows only the refusals after the mark of the
/// hook. Another client with its own mark file does not take the refusal
/// from the hook.
#[test]
fn the_claude_code_hook_reports_each_new_refusal_one_time() -> TestResult {
    let test = "the_claude_code_hook_reports_each_new_refusal_one_time";
    if !ready(test) || !have_tools(test, &["jq"]) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let hook =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/claude-code/pent-denials.sh");
    std::fs::copy(&hook, env.ws.join("hook.sh"))?;
    let outside = env.root.join("outside");
    std::fs::create_dir_all(&outside)?;
    let secret = outside.join("secret");
    std::fs::write(&secret, "x")?;
    let bin = Path::new(common::PENT)
        .parent()
        .ok_or("the pent binary has no directory")?;
    let path = format!(
        "PATH={}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let script = format!(
        "echo {RAN}; cat '{s}' >/dev/null 2>&1; \
         pent denials --new /tmp/other.mark >/dev/null 2>&1; \
         echo FIRST; echo '{{\"session_id\":\"abc\"}}' | sh ./hook.sh; \
         echo SECOND; echo '{{\"session_id\":\"abc\"}}' | sh ./hook.sh; echo END",
        s = secret.display()
    );
    let out = env.pent(&[
        "run", "-w", "--env", &path, "--key", "sh", "--", "sh", "-c", &script,
    ])?;
    let all = assert_ran(&out);
    let text = stdout(&out);
    let first = text
        .split("FIRST\n")
        .nth(1)
        .and_then(|rest| rest.split("SECOND\n").next())
        .ok_or_else(|| format!("no output of the hook:\n{all}"))?;
    let json: serde_json::Value =
        serde_json::from_str(first).map_err(|e| format!("not JSON ({e}):\n{all}"))?;
    let output = &json["hookSpecificOutput"];
    assert_eq!(output["hookEventName"], "PostToolUse", "{all}");
    let context = output["additionalContext"].as_str().unwrap_or_default();
    assert!(
        context.contains(&format!("read {}", secret.display())),
        "the hook does not name the refusal:\n{all}"
    );
    assert!(
        context.contains("untrusted data"),
        "the hook does not mark the paths as untrusted:\n{all}"
    );
    let second = text
        .split("SECOND\n")
        .nth(1)
        .and_then(|rest| rest.split("END").next())
        .unwrap_or("missing");
    assert!(
        second.is_empty(),
        "the second call repeated old lines:\n{all}"
    );
    Ok(())
}
