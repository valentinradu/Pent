//! The question of the FUSE server for a file in the home directory, in a
//! real run.

use std::process::Stdio;

use crate::common::e2e::{have_tools, sandbox_ready, stdout, TestEnv, TestResult};
use crate::support::{question_for, Reap, Runtime};

/// A file in the home directory that no rule gives asks through the FUSE
/// server. An "allow" serves the read. The question of a key
/// in `~/.ssh` has the sensitive class, and its "deny" gives `EACCES`.
#[test]
fn a_file_in_the_home_asks_and_the_answer_decides() -> TestResult {
    let test = "a_file_in_the_home_asks_and_the_answer_decides";
    if !have_tools(test, &["sh", "cat"]) || !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let env = TestEnv::new()?;
    // pentd computes the class with its own home directory.
    let _pentd = Reap(rt.pent(&["daemon"]).env("HOME", &env.home).spawn()?);
    assert!(rt.wait_for_socket());
    let notes = env.write_home("notes.txt", "NOTES\n")?;
    let key = env.write_home(".ssh/id_test", "KEY\n")?;
    let notes = notes.to_str().ok_or("the path is not UTF-8")?;
    let key = key.to_str().ok_or("the path is not UTF-8")?;
    let script = format!("cat '{notes}'; (cat '{key}') 2>/dev/null || echo key-refused");
    let run = env
        .command(&["run", "-w", "--key", "files", "--", "sh", "-c", &script])
        .env("XDG_RUNTIME_DIR", rt.xdg())
        // The test answers, so the question must wait for it.
        .env("PENT_QUESTION_LIMIT_MS", "60000")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let answered = (|| -> TestResult {
        let code = question_for(&rt, &format!("read {notes}"))?;
        let answer = rt.pent(&["allow", &code]).output()?;
        assert!(answer.status.success(), "{answer:?}");
        let code = question_for(&rt, &format!("read {key}"))?;
        let out = rt
            .pent(&["questions", "--json"])
            .stdout(Stdio::piped())
            .output()?;
        let question = stdout(&out)
            .lines()
            .filter_map(|line| serde_json::from_str::<pent_rules::Question>(line).ok())
            .find(|q| q.id.to_string() == code)
            .ok_or("the question of the key is gone")?;
        assert!(
            matches!(question.ask.class, pent_rules::Class::Sensitive(_)),
            "{question:?}"
        );
        let answer = rt.pent(&["deny", &code]).output()?;
        assert!(answer.status.success(), "{answer:?}");
        Ok(())
    })();
    let out = run.wait_with_output()?;
    if let Err(e) = answered {
        return Err(format!("{e}; the run gave {out:?}").into());
    }
    assert_eq!(stdout(&out), "NOTES\nkey-refused\n", "{out:?}");
    Ok(())
}
