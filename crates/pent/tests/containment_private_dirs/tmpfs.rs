//! The private directories are empty tmpfs mounts: the runtime directory,
//! `TMPDIR`, and the mount flags.

use std::path::PathBuf;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_absent, assert_allowed, assert_ran, host_tmp, ready, RAN};

/// `XDG_RUNTIME_DIR` and a `TMPDIR` below a private directory become an
/// empty directory; a `TMPDIR` outside them stays as it is.
#[test]
fn the_runtime_dir_is_empty_and_tmpdir_follows_the_rule() -> TestResult {
    let test = "the_runtime_dir_is_empty_and_tmpdir_follows_the_rule";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A `TMPDIR` below `/tmp`, with a file that must not come back.
    let inside = host_tmp("tmpdir-inside");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&inside);
    std::fs::create_dir_all(&inside)?;
    std::fs::write(inside.join("leak"), "PENT_TMPDIR_SECRET")?;
    // A `TMPDIR` outside the private directories: the workspace.
    let outside = env.ws.join("outside-tmpdir");
    std::fs::create_dir_all(&outside)?;
    std::fs::write(outside.join("keep"), "PENT_OUTSIDE_TMPDIR_DATA")?;

    let script = format!(
        "echo {RAN}; echo INSIDE $(ls -a \"$TMPDIR\" | tr '\\n' ' '); cat \"$TMPDIR/leak\" 2>&1",
    );
    let out = env
        .command(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])
        .env("TMPDIR", &inside)
        .output()?;
    let all = assert_ran(&out);
    let line = all
        .lines()
        .find(|l| l.starts_with("INSIDE "))
        .ok_or("the child could not list TMPDIR")?;
    let entries: Vec<&str> = line
        .trim_start_matches("INSIDE ")
        .split_whitespace()
        .filter(|e| *e != "." && *e != "..")
        .collect();
    assert!(
        entries.is_empty(),
        "a TMPDIR below /tmp is not empty: {entries:?}\n{all}"
    );
    assert_absent(
        &all,
        "PENT_TMPDIR_SECRET",
        "the child read the host content of its TMPDIR",
    );

    let script = format!("echo {RAN}; cat \"$TMPDIR/keep\"");
    let out = env
        .command(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])
        .env("TMPDIR", &outside)
        .output()?;
    let all = assert_ran(&out);
    assert_allowed(
        &all,
        "PENT_OUTSIDE_TMPDIR_DATA",
        "a TMPDIR outside the private directories",
    );

    // The runtime directory of the session is an empty directory.
    let uid = unsafe { libc::getuid() };
    let runtime = PathBuf::from(format!("/run/user/{uid}"));
    if !runtime.is_dir() {
        eprintln!("SKIP (part) {test}: no {} on this host", runtime.display());
        // A cleanup: a path that is not there needs nothing.
        let _ = std::fs::remove_dir_all(&inside);
        return Ok(());
    }
    let script = format!(
        "echo {RAN}; echo RT $(ls -a '{r}' | tr '\\n' ' '); echo W > '{r}/probe'; echo rc=$?",
        r = runtime.display()
    );
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&inside);
    let line = all
        .lines()
        .find(|l| l.starts_with("RT "))
        .ok_or("the child could not list the runtime directory")?;
    let entries: Vec<&str> = line
        .trim_start_matches("RT ")
        .split_whitespace()
        .filter(|e| *e != "." && *e != "..")
        .collect();
    assert!(
        entries.is_empty(),
        "the runtime directory of the child is not empty: {entries:?}\n{all}"
    );
    assert!(
        !runtime.join("probe").exists(),
        "the write of the child reached the runtime directory of the host"
    );
    Ok(())
}

/// Each private directory is a tmpfs with `nosuid` and `nodev`, and it has
/// no size limit. The README claims all three.
#[test]
fn each_private_directory_is_nosuid_and_nodev() -> TestResult {
    let test = "each_private_directory_is_nosuid_and_nodev";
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
        &format!("echo {RAN}; cat /proc/self/mountinfo"),
    ])?;
    let all = assert_ran(&out);
    for dir in ["/tmp", "/var/tmp", "/run"] {
        // The last mount on the point wins. The private tmpfs is the last
        // one that pent makes on it.
        let line = all
            .lines()
            .rfind(|l| {
                let mut f = l.split(' ');
                f.nth(4) == Some(dir)
            })
            .ok_or_else(|| format!("no mount on {dir}:\n{all}"))?;
        assert!(
            line.contains(" - tmpfs "),
            "{dir} is not a tmpfs: {line}\n{all}"
        );
        for flag in ["nosuid", "nodev"] {
            assert!(
                line.split(' ').any(|f| f.split(',').any(|o| o == flag)),
                "the tmpfs on {dir} has no {flag}: {line}"
            );
        }
        assert!(
            !line.contains("size="),
            "the tmpfs on {dir} has a size limit: {line}"
        );
    }
    Ok(())
}
