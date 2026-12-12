//! `pent run` and the global policy (`~/.config/pent/policy.toml`): its
//! sections for each program and for one program, and a deny that wins
//! over an allow.

use std::fs;

use crate::common::e2e::{stderr, stdout, TestEnv, TestResult};
use crate::support::ready;

/// A section of the program allows a file, and a deny of the section for
/// each program wins over it. A policy that is not valid stops the run, and
/// the message names the file.
#[test]
fn the_global_policy_applies_and_a_deny_wins() -> TestResult {
    if !ready("the_global_policy_applies_and_a_deny_wins", &["sh", "cat"]) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    env.write_home(".foorc", "foo\n")?;
    let policy = env.config_dir().join("pent/policy.toml");
    fs::create_dir_all(policy.parent().ok_or("no parent")?)?;
    let script = "cat ~/.foorc 2>/dev/null || echo HIDDEN";
    let run = || env.pent(&["run", "-w", "--key", "m", "--", "sh", "-c", script]);

    fs::write(
        &policy,
        "version = 2\n[program.m.files]\nallow.read = [\"~/.foorc\"]\n",
    )?;
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "foo\n", "{}", stderr(&out));

    fs::write(
        &policy,
        "version = 2\n[program.m.files]\nallow.read = [\"~/.foorc\"]\n\
         [default.files]\ndeny.read = [\"~/.foorc\"]\n",
    )?;
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "HIDDEN\n", "{}", stderr(&out));

    fs::write(&policy, "version = 2\n[nothing]\n")?;
    let out = run()?;
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains(&policy.display().to_string()), "{err}");
    Ok(())
}
