//! The private directories keep their modes, and a `PATH` directory below
//! them stays hidden.

use std::os::unix::fs::PermissionsExt as _;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_ran, ready, RAN};

// ── linux-sandbox.md (LS-2): the modes of the private directories ──────────

/// "`/tmp`, `/var/tmp` and `/dev/shm` keep the mode `1777`; `/run` keeps
/// `0755`."
/// (`docs/security/linux-sandbox.md`, LS-2)
#[test]
fn the_private_directories_keep_their_modes() -> TestResult {
    let test = "the_private_directories_keep_their_modes";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let out = env.pent(&[
        "run",
        "-w",
        "--key",
        "sh",
        "--",
        "sh",
        "-c",
        &format!("echo {RAN}; stat -c '%n %a' /tmp /var/tmp /dev/shm /run"),
    ])?;
    let all = assert_ran(&out);
    for (dir, mode) in [
        ("/tmp", "1777"),
        ("/var/tmp", "1777"),
        ("/dev/shm", "1777"),
        ("/run", "755"),
    ] {
        assert!(
            all.contains(&format!("{dir} {mode}")),
            "the mode of {dir} is not {mode}:\n{all}"
        );
    }
    Ok(())
}

/// "A directory of `PATH` is in the base only when its canonical target is
/// inside a system path." (`docs/security/linux-sandbox.md`, LS-6) A tool
/// in a `PATH` directory below `/tmp` does not come back, and neither does
/// its sibling.
#[test]
fn a_path_directory_below_a_private_directory_stays_hidden() -> TestResult {
    let test = "a_path_directory_below_a_private_directory_stays_hidden";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let dir = std::env::temp_dir().join(format!("pent-ct-bin-{}", std::process::id()));
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    let tool = dir.join("pent-ct-tool");
    std::fs::write(&tool, "#!/bin/sh\necho PENT_TOOL_RAN\n")?;
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))?;
    // A sibling of the PATH directory must stay hidden.
    let sibling = std::env::temp_dir().join(format!("pent-ct-bin-{}-other", std::process::id()));
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&sibling);
    std::fs::create_dir_all(&sibling)?;
    std::fs::write(sibling.join("secret"), "PENT_SIBLING_SECRET")?;
    let path = format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = env
        .command(&[
            "run",
            "-w",
            "--key",
            "sh",
            "--",
            "sh",
            "-c",
            &format!(
                "echo {RAN}; pent-ct-tool; cat '{s}/secret' 2>&1",
                s = sibling.display()
            ),
        ])
        .env("PATH", &path)
        .output()?;
    let all = assert_ran(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&sibling);
    assert!(
        !all.contains("PENT_TOOL_RAN"),
        "a tool in a PATH directory below /tmp ran with no rule:\n{all}"
    );
    assert!(
        !all.contains("PENT_SIBLING_SECRET"),
        "the sibling of the PATH directory came back:\n{all}"
    );
    Ok(())
}
