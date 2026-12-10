//! Only the named path under a private directory comes back: a rule, a
//! workspace, and the settings give nothing more.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_absent, assert_allowed, assert_ran, host_tmp, ready, RAN};

// ── Property 1: only the named path comes back ──────────────────────────────

/// A path that a rule names under `/tmp` comes back, and nothing
/// beside it does.
#[test]
fn only_the_named_path_under_tmp_comes_back() -> TestResult {
    let test = "only_the_named_path_under_tmp_comes_back";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let named = host_tmp("named");
    let sibling = host_tmp("sibling");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&named);
    let _ = std::fs::remove_dir_all(&sibling);
    std::fs::create_dir_all(&named)?;
    std::fs::create_dir_all(&sibling)?;
    std::fs::write(named.join("ok"), "PENT_NAMED_DATA")?;
    std::fs::write(sibling.join("secret"), "PENT_SIBLING_SECRET")?;
    env.install_rules("sh", &[&format!("read {}/**", named.display())])?;
    // The test environment puts `XDG_RUNTIME_DIR` in `/tmp`, and the
    // sandbox gives the child an empty directory at that path. The child
    // lists it too, so the test proves that it is empty.
    let runtime_name = env
        .runtime
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let script = format!(
        "echo {RAN}; cat '{n}/ok'; echo; cat '{s}/secret' 2>&1; echo; \
         echo TMPLS $(ls -a /tmp | tr '\\n' ' '); \
         echo RTLS $(ls -A '{r}' | tr '\\n' ' ')",
        n = named.display(),
        s = sibling.display(),
        r = env.runtime.display()
    );
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&named);
    let _ = std::fs::remove_dir_all(&sibling);
    assert_allowed(&all, "PENT_NAMED_DATA", "the named directory under /tmp");
    assert_absent(
        &all,
        "PENT_SIBLING_SECRET",
        "the child read a sibling of the named directory under /tmp",
    );
    let line = all
        .lines()
        .find(|l| l.starts_with("TMPLS "))
        .ok_or("the child could not list /tmp")?;
    let entries: Vec<&str> = line
        .trim_start_matches("TMPLS ")
        .split_whitespace()
        .filter(|e| *e != "." && *e != ".." && *e != runtime_name)
        .collect();
    let runtime_line = all
        .lines()
        .find(|l| l.starts_with("RTLS"))
        .ok_or("the child could not list its runtime directory")?;
    assert_eq!(
        runtime_line.trim(),
        "RTLS",
        "the runtime directory of the child is not empty:\n{all}"
    );
    let want = named.file_name().and_then(|n| n.to_str()).unwrap_or("");
    assert_eq!(
        entries,
        vec![want],
        "the private /tmp holds more than the named directory:\n{all}"
    );
    Ok(())
}

/// A workspace under `/tmp` keeps working, and the rest of the host
/// `/tmp` stays hidden. The README claims both.
#[test]
fn a_workspace_under_tmp_works_and_hides_the_rest() -> TestResult {
    let test = "a_workspace_under_tmp_works_and_hides_the_rest";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let ws = host_tmp("ws");
    let victim = host_tmp("victim");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws)?;
    std::fs::write(ws.join("input"), "PENT_WORKSPACE_DATA")?;
    std::fs::write(&victim, "PENT_HOST_TMP_SECRET")?;
    let script = format!(
        "echo {RAN}; cat input; echo OUT > output; cat '{v}' 2>&1",
        v = victim.display()
    );
    let mut cmd = env.command(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script]);
    cmd.current_dir(&ws);
    let out = cmd.output()?;
    let all = assert_ran(&out);
    let written = std::fs::read_to_string(ws.join("output")).unwrap_or_default();
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_file(&victim);
    assert_allowed(&all, "PENT_WORKSPACE_DATA", "the workspace under /tmp");
    assert_eq!(written, "OUT\n", "the write did not reach the workspace");
    assert_absent(
        &all,
        "PENT_HOST_TMP_SECRET",
        "the child read a host file under /tmp",
    );
    Ok(())
}

/// A mount in the global settings cannot share `/tmp` with the host. The
/// README says: "There is no setting to share `/tmp` or `/run` with the
/// host."
#[test]
fn no_setting_shares_tmp_with_the_host() -> TestResult {
    let test = "no_setting_shares_tmp_with_the_host";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let victim = host_tmp("settings-victim");
    std::fs::write(&victim, "PENT_HOST_TMP_SECRET")?;
    let settings = env.config_dir().join("pent/pent.toml");
    std::fs::create_dir_all(settings.parent().unwrap())?;
    std::fs::write(
        &settings,
        "[[sandbox.mounts]]\npath = \"/tmp\"\nreadonly = false\n",
    )?;
    // A rule `write /tmp/**` covers the runtime directory of pent in the
    // test environment, so pent holds it back. The flag goes to the
    // static layers.
    let script = format!(
        "echo {RAN}; echo MINE > /tmp/mine; cat /tmp/mine; cat '{v}' 2>&1",
        v = victim.display()
    );
    let out = env.pent(&[
        "run", "-w", "--key", "sh", "--write", "/tmp", "--", "sh", "-c", &script,
    ])?;
    let all = assert_ran(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&victim);
    assert_allowed(&all, "MINE", "a write in the private /tmp of the child");
    assert_absent(
        &all,
        "PENT_HOST_TMP_SECRET",
        "a mount setting shared the host /tmp with the child",
    );
    Ok(())
}
