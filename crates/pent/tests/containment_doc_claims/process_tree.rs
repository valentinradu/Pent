//! The rules cover the full process tree.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_ran, ready, RAN};

// ── README: the process tree ───────────────────────────────────────────────

/// The rules of a run cover the full process tree: when `claude` starts
/// `git`, `git` gets the rules of `claude`.
#[test]
fn the_rules_cover_the_full_process_tree() -> TestResult {
    let test = "the_rules_cover_the_full_process_tree";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let secret = env.root.join("outside-secret");
    std::fs::write(&secret, "PENT_OUTSIDE_SECRET")?;
    std::fs::write(env.ws.join("allowed.txt"), "PENT_ALLOWED_DATA")?;
    // Three levels deep, and the last level is a different program.
    let deep = env.ws.join("deep.py");
    std::fs::write(
        &deep,
        format!(
            "try:\n\
             \x20   print(open({s:?}).read())\n\
             except OSError as e:\n\
             \x20   print('DEEP ERR', e.errno)\n",
            s = secret.display().to_string()
        ),
    )?;
    let inner = env.ws.join("inner.sh");
    std::fs::write(
        &inner,
        format!("cat allowed.txt\npython3 -I '{d}'\n", d = deep.display()),
    )?;
    let script = format!("echo {RAN}; sh -c \"sh '{i}'\"", i = inner.display());
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    assert!(
        all.contains("PENT_ALLOWED_DATA"),
        "the grandchild did not run, so the test proves nothing:\n{all}"
    );
    assert!(
        !all.contains("PENT_OUTSIDE_SECRET"),
        "a process below the command read a file outside the rules:\n{all}"
    );
    assert!(
        all.contains(&format!("DEEP ERR {}", libc::EACCES)),
        "the deep process did not get EACCES:\n{all}"
    );
    Ok(())
}
