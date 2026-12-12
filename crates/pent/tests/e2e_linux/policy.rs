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

/// A signed project file in the workspace refuses a file of the
/// workspace, also with `-w`, and also a file that a global rule allows.
/// The rest of the workspace stays readable and writable. Without a
/// signature the run ignores the file. A change with no signature, also a
/// file that allows, keeps the signed copy, and the run does not stop.
#[test]
fn a_signed_project_file_narrows_the_workspace() -> TestResult {
    if !ready(
        "a_signed_project_file_narrows_the_workspace",
        &["sh", "cat"],
    ) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    env.write_home(".foorc", "foo\n")?;
    fs::write(env.ws.join("secret.txt"), "secret\n")?;
    fs::write(env.ws.join("open.txt"), "open\n")?;
    env.install_rules("m", &["read ~/.foorc"])?;
    let project = env.ws.join(".pent.toml");
    fs::write(
        &project,
        "version = 2\n[files]\ndeny.read = [\"./secret.txt\", \"~/.foorc\"]\n",
    )?;
    let script = "cat secret.txt 2>/dev/null || echo DENIED; cat open.txt; \
                  echo new > new.txt && cat new.txt; cat ~/.foorc 2>/dev/null || echo HIDDEN";
    let run = || env.pent(&["run", "-w", "--key", "m", "--", "sh", "-c", script]);
    let ws = env.ws.to_str().ok_or("the path is not UTF-8")?;

    // No signature: the run ignores the file.
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "secret\nopen\nnew\nfoo\n", "{}", stderr(&out));
    assert!(stderr(&out).contains("pent ignores"), "{}", stderr(&out));

    assert!(env.pent(&["key", "init"])?.status.success());
    let signed = env.pent(&["policy", "sign", "--yes", ws])?;
    assert!(signed.status.success(), "{}", stderr(&signed));
    let narrowed = "DENIED\nopen\nnew\nHIDDEN\n";
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), narrowed, "{}", stderr(&out));
    assert!(stderr(&out).contains("a project policy narrows the workspace"));

    // A program removes the deny, or writes a file that allows: the run
    // keeps the signed copy.
    for text in [
        "version = 2\n",
        "version = 2\n[files]\nallow.read = [\"~/**\"]\n",
    ] {
        fs::write(&project, text)?;
        let out = run()?;
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), narrowed, "{}", stderr(&out));
        assert!(
            stderr(&out).contains("last signed copy"),
            "{}",
            stderr(&out)
        );
        assert!(!env.pent(&["policy", "verify", ws])?.status.success());
    }
    fs::remove_file(&project)?;
    let out = run()?;
    assert_eq!(stdout(&out), narrowed, "{}", stderr(&out));
    // The user forgets the copy on purpose.
    assert!(env.pent(&["policy", "forget", ws])?.status.success());
    let out = run()?;
    assert_eq!(stdout(&out), "secret\nopen\nnew\nfoo\n", "{}", stderr(&out));
    Ok(())
}
