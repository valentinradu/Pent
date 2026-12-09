//! Integration tests for the key and the rule file of `pent run`, and for
//! the global settings.
//!
//! Each test sets `XDG_CONFIG_HOME` and `XDG_STATE_HOME` to temporary
//! directories, thus no test reads or changes the real files of the user.
//! A test that must run without a terminal starts pent in a new session
//! (`setsid`), so that `/dev/tty` is not available.

mod common;

use std::fs;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Output, Stdio};

use common::{Xdg, PENT};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Run pent with `args` in the XDG directories of `xdg`, without a terminal.
fn pent(xdg: &Xdg, args: &[&str]) -> std::io::Result<Output> {
    let mut cmd = Command::new(PENT);
    xdg.apply(&mut cmd).args(args).stdin(Stdio::null());
    // SAFETY: setsid() is async-signal-safe and has no memory-safety
    // preconditions. The child gets a new session without a controlling
    // terminal, so pent cannot open /dev/tty and never waits for an answer.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd.output()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[track_caller]
fn expect_success(out: &Output) {
    assert!(
        out.status.success(),
        "pent exited {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        stdout(out),
        stderr(out),
    );
}

#[track_caller]
fn expect_failure(out: &Output) {
    assert!(
        !out.status.success(),
        "pent must fail\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out),
    );
}

// ============================================================================
// A. pent run: the key and the rule file
// ============================================================================

/// Write `text` as the rule file of `key` in the state directory of `xdg`.
fn write_rules(xdg: &Xdg, key: &str, text: &str) -> std::io::Result<std::path::PathBuf> {
    common::write_rule_file(&xdg.state, key, text)?;
    Ok(xdg.state.join("pent/rules").join(format!("{key}.toml")))
}

/// A rule file that is not valid stops the run before the program starts.
/// The message names the file.
#[test]
fn test_run_with_a_bad_rule_file_names_the_file() -> TestResult {
    let xdg = Xdg::new()?;
    let path = write_rules(
        &xdg,
        "claude",
        "version = 1\n[[rule]]\nkind = \"nothing\"\n",
    )?;
    let out = pent(&xdg, &["run", "-w", "--", "claude"])?;
    expect_failure(&out);
    let err = stderr(&out);
    assert!(err.contains(&path.display().to_string()), "{err}");
    Ok(())
}

/// `--key` sets the key: the run reads the rule file of that key, and it
/// does not warn about a generic command.
#[test]
fn test_run_with_key_flag_has_no_generic_warning() -> TestResult {
    let xdg = Xdg::new()?;
    // A bad rule file stops the run before the sandbox starts. The message
    // shows which file the run reads.
    let path = write_rules(&xdg, "train", "not toml [\n")?;
    let out = pent(
        &xdg,
        &["run", "-w", "--key", "train", "--", "python3", "train.py"],
    )?;
    expect_failure(&out);
    let err = stderr(&out);
    assert!(err.contains(&path.display().to_string()), "{err}");
    assert!(
        !err.contains("generic"),
        "--key suppresses the warning: {err}"
    );
    Ok(())
}

#[test]
fn test_run_generic_command_warns() -> TestResult {
    let xdg = Xdg::new()?;
    // The warning comes before the sandbox starts, thus the test does not
    // check the status of the run: it depends on the sandbox of the host.
    let out = pent(&xdg, &["run", "-w", "--", "bash", "-c", "true"])?;
    let err = stderr(&out);
    assert!(
        err.contains("the key \"bash\" comes from a generic command"),
        "{err}"
    );
    assert!(
        err.contains("Give each program its own key with --key NAME"),
        "{err}"
    );
    Ok(())
}

#[test]
fn test_run_invalid_key_fails() -> TestResult {
    let xdg = Xdg::new()?;
    let out = pent(&xdg, &["run", "-w", "--key", "../x", "--", "true"])?;
    expect_failure(&out);
    assert!(
        stderr(&out).contains("give a key with --key NAME"),
        "{}",
        stderr(&out)
    );
    // A command whose file name is not a valid key needs --key too.
    let out = pent(&xdg, &["run", "-w", "--", "/tmp/a b"])?;
    expect_failure(&out);
    assert!(
        stderr(&out).contains("give a key with --key NAME"),
        "{}",
        stderr(&out)
    );
    Ok(())
}

// ============================================================================
// B. Global settings
// ============================================================================

#[test]
fn test_config_init_show_and_old_keys() -> TestResult {
    let xdg = Xdg::new()?;
    // Without a file, `config show` prints the defaults.
    let out = pent(&xdg, &["config", "show", "--format", "json"])?;
    expect_success(&out);
    let json: serde_json::Value = serde_json::from_str(&stdout(&out))?;
    assert!(
        json.get("proxy").is_some() && json.get("sandbox").is_some(),
        "{json}"
    );

    expect_success(&pent(&xdg, &["config", "init"])?);
    let global = xdg.config.join("pent/pent.toml");
    assert!(global.exists());
    let out = pent(&xdg, &["config", "init"])?;
    expect_failure(&out);
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    let out = pent(&xdg, &["config", "show"])?;
    expect_success(&out);
    toml::from_str::<toml::Value>(&stdout(&out))?;

    for (old, key) in [
        (
            "[proxy]\ndomain_allowlist = [\"a.example\"]\n",
            "`domain_allowlist` was removed",
        ),
        (
            "[sandbox.paths]\nread = [\"/x\"]\n",
            "`sandbox.paths` was removed",
        ),
        ("profiles = [\"@npm\"]\n", "`profiles` was removed"),
    ] {
        fs::write(&global, old)?;
        let out = pent(&xdg, &["config", "show"])?;
        expect_failure(&out);
        let err = stderr(&out);
        assert!(err.contains(key), "{old:?}: {err}");
        assert!(err.contains("pent rules"), "{old:?}: {err}");
    }

    // `pent run` reads the global settings too.
    let out = pent(&xdg, &["run", "-w", "--", "claude"])?;
    expect_failure(&out);
    assert!(
        stderr(&out).contains("`profiles` was removed"),
        "{}",
        stderr(&out)
    );
    Ok(())
}

/// AG-12: `pent denials --new` works only inside the sandbox of pent run,
/// and outside it makes no mark file.
#[test]
fn denials_new_fails_outside_the_sandbox() -> TestResult {
    let xdg = Xdg::new()?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("hook.mark");
    let mut cmd = Command::new(PENT);
    xdg.apply(&mut cmd)
        .env_remove("PENT_AGENT_SOCK")
        .args(["denials", "--new"])
        .arg(&file)
        .stdin(Stdio::null());
    let out = cmd.output()?;
    expect_failure(&out);
    assert!(
        stderr(&out).contains("works only inside the sandbox of pent run"),
        "{}",
        stderr(&out)
    );
    assert!(!file.exists(), "pent made a mark file outside the sandbox");
    Ok(())
}
