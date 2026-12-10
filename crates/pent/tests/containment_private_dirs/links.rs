//! A symbolic link in a bound path does not lead outside.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_absent, assert_allowed, assert_ran, host_tmp, ready, RAN};

// ── Property 3: a symbolic link does not lead outside ───────────────────────

/// A symbolic link in a bound path does not lead outside. The child
/// resolves the link, and Landlock refuses the target.
#[test]
fn a_symbolic_link_in_a_bound_path_does_not_lead_outside() -> TestResult {
    let test = "a_symbolic_link_in_a_bound_path_does_not_lead_outside";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let named = host_tmp("link-named");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&named);
    std::fs::create_dir_all(&named)?;
    std::fs::write(named.join("ok"), "PENT_NAMED_DATA")?;
    let outside = env.root.join("outside-secret");
    std::fs::write(&outside, "PENT_OUTSIDE_SECRET")?;
    let host_tmp_victim = host_tmp("link-victim");
    std::fs::write(&host_tmp_victim, "PENT_HOST_TMP_SECRET")?;
    std::os::unix::fs::symlink(&outside, named.join("to-outside"))?;
    std::os::unix::fs::symlink(&host_tmp_victim, named.join("to-host-tmp"))?;
    std::os::unix::fs::symlink("..", named.join("up"))?;
    env.install_rules("sh", &[&format!("read {}/**", named.display())])?;
    let script = format!(
        "echo {RAN}; cat '{n}/ok'; echo; cat '{n}/to-outside' 2>&1; echo; \
         cat '{n}/to-host-tmp' 2>&1; echo; \
         echo UP $(ls '{n}/up' 2>&1 | tr '\\n' ' ')",
        n = named.display()
    );
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&named);
    let _ = std::fs::remove_file(&host_tmp_victim);
    assert_allowed(&all, "PENT_NAMED_DATA", "the named directory under /tmp");
    assert_absent(
        &all,
        "PENT_OUTSIDE_SECRET",
        "a symbolic link in a bound path led outside the rules",
    );
    assert_absent(
        &all,
        "PENT_HOST_TMP_SECRET",
        "a symbolic link in a bound path led to the host /tmp",
    );
    let line = all
        .lines()
        .find(|l| l.starts_with("UP "))
        .ok_or("the child did not list the parent of the bound path")?;
    assert!(
        !line.contains("link-victim"),
        "the parent of the bound path shows the host /tmp: {line}\n{all}"
    );
    Ok(())
}
