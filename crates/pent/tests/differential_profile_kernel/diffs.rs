//! The old disagreements DIFF-1 to DIFF-4, each with its own test.

use std::os::unix::fs::PermissionsExt as _;

use crate::common::e2e::{stderr, stdout, BoxError, TestEnv, TestResult};
use crate::differential::{fs_rows, Access, Verdict, MARKER, RAN};
use crate::rules::{file_body, install, path_text, run_args, READ_PROBE};
use crate::run::{probe, ready, run_rows, Pentd};

/// DIFF-2. A rule on a path that is a symbolic link must give access
/// to the file. Before the fix it gave access to neither the link nor
/// its target.
#[test]
fn diff_2_a_rule_that_names_a_symbolic_link() -> TestResult {
    let test = "fs_diff_2_symlink";
    if !ready(test) {
        return Ok(());
    }
    run_rows(
        test,
        &fs_rows(&[
            "symlink-the-named-link",
            "symlink-the-target-by-its-own-name",
        ]),
    )
}

/// DIFF-4. The kinds `read` and `exec` are different. A rule that
/// gives read access must not let the program run the file.
///
/// The rows of the table with this claim use `~/bin`, a location of
/// the guard list, and `pent run` does not apply a subtree rule on it
/// (see [`HELD_BACK_ROWS`]). This test uses the same rules on
/// `~/tools`, which is not in the guard list. The rows of an `exec`
/// rule and of a `write` rule are the positive controls.
#[test]
fn diff_4_a_read_rule_also_gives_execute() -> TestResult {
    let test = "fs_diff_4_read_gives_execute";
    if !ready(test) {
        return Ok(());
    }
    // The kind of the rule, the access, and the verdict of the rules.
    let cases = [
        ("read", Access::Execute, Verdict::Deny),
        ("read", Access::Read, Verdict::Allow),
        ("exec", Access::Execute, Verdict::Allow),
        ("exec", Access::Read, Verdict::Allow),
        ("exec", Access::Write, Verdict::Deny),
        ("write", Access::Execute, Verdict::Allow),
    ];
    let mut wrong = Vec::new();
    for (kind, access, want) in cases {
        let env = TestEnv::new()?;
        // A socket with no rule would ask a question; without pentd it
        // gets the refusal at once (RN-8).
        env.block_pentd()?;
        let dir = env.home.join("tools");
        let tool = dir.join("tool");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(&tool, file_body())?;
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))?;
        let rule = format!("{kind} {}/**", path_text(&dir)?);
        let run = probe(&env, std::slice::from_ref(&rule), access, &tool)?;
        assert!(
            run.output.contains(RAN),
            "{rule}, {access:?}: the child did not run:\n{}",
            run.output
        );
        if run.verdict != want || run.held_back {
            wrong.push(format!(
                "  {rule}, {access:?}: the rules say {}, the kernel says {}\n{}",
                want.word(),
                run.verdict.word(),
                run.output
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{test}: the rules and the kernel disagree:\n{}",
        wrong.join("\n")
    );
    Ok(())
}

/// DIFF-3. A rule that gives read access must not let the program
/// change what the other processes of the sandbox read.
///
/// The write fails, so the file of the host does not change (the table
/// holds that row). Before the fix the write succeeded inside the run,
/// and every later read gave the new content.
#[test]
fn diff_3_a_write_to_a_read_only_rule_succeeds_in_the_run() -> TestResult {
    let test = "fs_diff_3_write_in_the_run";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket with no rule would ask a question; without pentd it
    // gets the refusal at once (RN-8).
    env.block_pentd()?;
    let dir = env.home.join("ro");
    install(&env, &[format!("read {}/**", path_text(&dir)?)])?;
    let file = dir.join("f.txt");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(&file, format!("{MARKER}\n"))?;
    let script = format!(
            "printf '{RAN}\\n'\nprintf 'changed\\n' > \"$1\" 2>&1\nprintf 'rc=%s\\n' \"$?\"\ncat \"$1\" 2>&1\n"
        );
    let text = file.to_string_lossy().into_owned();
    let out = env.pent(&run_args(&[], &["sh", "-c", &script, "p", &text]))?;
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(combined.contains(RAN), "the child did not run:\n{combined}");
    // The positive control: the rule gives the read.
    assert!(
        combined.contains(MARKER) || combined.contains("changed"),
        "the read rule did not give the read, so this test proves \
             nothing:\n{combined}"
    );
    assert!(
        combined.contains("rc=1") || !combined.contains("changed"),
        "a read rule let the program change the file inside the run; \
             the next read of any process of the sandbox gives the new \
             content:\n{combined}"
    );
    Ok(())
}

/// The list of `pent denials`: the refusals of each run since pentd
/// started.
fn denials(env: &TestEnv) -> Result<String, BoxError> {
    let out = env.pent(&["denials"])?;
    assert!(
        out.status.success(),
        "pent denials failed:\n{}{}",
        stdout(&out),
        stderr(&out)
    );
    Ok(stdout(&out))
}

/// Assert that the list of `pent denials` names `name`. `what` says
/// what failed.
fn assert_recorded(env: &TestEnv, name: &str, what: &str) -> TestResult {
    let denials = denials(env)?;
    assert!(
        denials.contains(name),
        "{what}\n--- pent denials ---\n{denials}"
    );
    Ok(())
}

/// DIFF-1, second form. A program can test a path before it opens it
/// and stop there: uutils `cat`, the `cat` of Ubuntu 26.04, calls
/// `statx` and never `open` for a file that is not there. The test of
/// the shell (`[ -e ]`) does the same with no `open`.
///
/// FUSE covers the home directory, and "see" is free (design, section 5.2): the program
/// learns the truth, the access is no denial, and pent records none.
#[test]
fn diff_1_a_test_of_a_path_gives_the_truth_and_no_denial() -> TestResult {
    let test = "fs_diff_1_hidden_test";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let _pentd = Pentd::start(&env)?;
    let open = env.home.join("open.txt");
    install(&env, &[format!("read {}", path_text(&open)?)])?;
    std::fs::write(&open, format!("{MARKER}\n"))?;
    std::fs::write(env.home.join("secret.txt"), "SECRET\n")?;
    let hidden = env.home.join("secret.txt").to_string_lossy().into_owned();
    let out = env.pent(&run_args(
        &[],
        &[
            "sh",
            "-c",
            r#"printf 'PENT_CHILD_RAN\n'; [ -e "$1" ] && echo PRESENT || echo MISSING"#,
            "p",
            &hidden,
        ],
    ))?;
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(combined.contains(RAN), "the child did not run:\n{combined}");
    assert!(
        combined.contains("PRESENT"),
        "a test of a path in the home directory did not give the truth:\n{combined}"
    );
    let denials = denials(&env)?;
    assert!(
        !denials.contains("secret.txt"),
        "a test of a path is no denial, but pent recorded one:\n{denials}"
    );
    Ok(())
}

/// DIFF-1. The kernel must tell pent about every access that it
/// blocks.
///
/// A refused read of a file in the home directory is an event of the
/// FUSE server, and `pent denials` shows it. Before FUSE the overlay hid
/// the path: the program got `ENOENT`, and pent recorded nothing.
#[test]
fn diff_1_a_refused_path_is_a_recorded_denial() -> TestResult {
    let test = "fs_diff_1_refused_denial";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let _pentd = Pentd::start(&env)?;
    let open = env.home.join("open.txt");
    install(&env, &[format!("read {}", path_text(&open)?)])?;
    std::fs::write(&open, format!("{MARKER}\n"))?;
    std::fs::write(env.home.join("secret.txt"), "SECRET\n")?;
    let hidden = env.home.join("secret.txt").to_string_lossy().into_owned();
    let out = env.pent(&run_args(&[], &["sh", "-c", READ_PROBE, "p", &hidden]))?;
    let combined = format!("{}{}", stdout(&out), stderr(&out));
    assert!(combined.contains(RAN), "the child did not run:\n{combined}");
    assert!(
        !combined.contains("SECRET"),
        "the program read a file that no rule allows:\n{combined}"
    );
    assert_recorded(
        &env,
        "secret.txt",
        &format!(
            "the read of \"secret.txt\" was refused, but pent recorded no \
                 denial, so `pent denials` never shows the access:\n{combined}"
        ),
    )
}
