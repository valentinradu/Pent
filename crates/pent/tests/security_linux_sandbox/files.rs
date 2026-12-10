//! The files: the child cannot read or write a file outside the rules,
//! and the workspace flag opens only the workspace.

use crate::support::{assert_child_ran, combined, skip_without_sandbox, Harness, TestResult, PENT};

/// The child cannot read a file that no rule allows.
#[test]
fn test_read_outside_the_rules_denied() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    let secret = h.outside.join("secret");
    std::fs::write(&secret, "SECRETDATA")?;
    let script = h.script(
        "probe.sh",
        &format!("echo PENT_CHILD_RAN\ncat '{}'\n", secret.display()),
    )?;
    let out = h.run(&["sh", script.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    let text = combined(&out);
    assert!(
        !text.contains("SECRETDATA"),
        "the child read a file that no rule allows:\n{text}"
    );
    Ok(())
}

/// The child cannot write a file that no rule allows.
#[test]
fn test_write_outside_the_rules_denied() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    let target = h.outside.join("written");
    let script = h.script(
        "probe.sh",
        &format!(
            "echo PENT_CHILD_RAN\necho hi > '{}'; echo rc=$?\n",
            target.display()
        ),
    )?;
    let out = h.run(&["sh", script.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    assert!(
        !target.exists(),
        "the child wrote a file that no rule allows: {}",
        target.display()
    );
    Ok(())
}

/// LS-7: without `-w` the workspace is not in the base: the child cannot
/// read or write the working directory. `-w=DIR` gives DIR, and not the
/// working directory.
#[test]
fn test_the_workspace_is_in_the_base_only_with_the_flag() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    std::fs::write(h.workspace.join("secret"), "WORKSPACE_DATA")?;
    let other = h.base.join("other");
    std::fs::create_dir_all(&other)?;
    // The probe goes in `outside`: without `-w` the child cannot read a
    // script in the workspace.
    let probe = h.outside.join("probe.sh");
    std::fs::write(
        &probe,
        format!(
            "echo PENT_CHILD_RAN\ncat secret\necho X > made && echo WS_WRITE_OK\n\
             echo Y > '{o}/made' && echo OTHER_WRITE_OK\n",
            o = other.display()
        ),
    )?;
    let probe = probe.to_str().unwrap();
    let read_probe = format!("--read={}", h.outside.display());
    let run = |flags: &[&str]| {
        let mut argv = vec![PENT, "run", "--key", h.key];
        argv.extend_from_slice(flags);
        argv.extend_from_slice(&["--", "sh", probe]);
        h.command(&argv).output()
    };

    let bare = combined(&run(&[&read_probe])?);
    assert_child_ran(&bare);
    assert!(
        !bare.contains("WORKSPACE_DATA"),
        "LS-7: the child read the workspace:\n{bare}"
    );
    assert!(
        !bare.contains("WS_WRITE_OK"),
        "LS-7: the child wrote the workspace:\n{bare}"
    );
    assert!(!h.workspace.join("made").exists());

    let with = combined(&run(&["-w", &read_probe])?);
    assert!(with.contains("WORKSPACE_DATA"), "-w gives no read:\n{with}");
    assert!(with.contains("WS_WRITE_OK"), "-w gives no write:\n{with}");
    assert!(
        !with.contains("OTHER_WRITE_OK"),
        "-w gave another directory:\n{with}"
    );
    std::fs::remove_file(h.workspace.join("made"))?;

    let flag = format!("-w={}", other.display());
    let elsewhere = combined(&run(&[&flag, &read_probe])?);
    assert!(
        elsewhere.contains("OTHER_WRITE_OK"),
        "-w=DIR gives no write:\n{elsewhere}"
    );
    assert!(
        !elsewhere.contains("WS_WRITE_OK") && !elsewhere.contains("WORKSPACE_DATA"),
        "-w=DIR also gave the working directory:\n{elsewhere}"
    );
    Ok(())
}

/// `-w=DIR` with a path that is not a directory stops the run before the
/// command starts, and the message names the path.
#[test]
fn test_a_workspace_that_is_not_a_directory_stops_the_run() -> TestResult {
    let h = Harness::new("sh")?;
    let file = h.outside.join("file");
    std::fs::write(&file, "x")?;
    let flag = format!("-w={}", file.display());
    let marker = h.outside.join("ran");
    let script = format!("touch '{}'", marker.display());
    let out = h
        .command(&[
            PENT, "run", "--key", h.key, &flag, "--", "sh", "-c", &script,
        ])
        .output()?;
    assert!(!out.status.success());
    let text = combined(&out);
    assert!(text.contains(&file.display().to_string()), "{text}");
    assert!(!marker.exists(), "the command started");
    Ok(())
}

/// LS-8: a flag that gives a parent of the directories of pent (`-w` on a
/// parent of `XDG_CONFIG_HOME` and `XDG_STATE_HOME`) does not open them:
/// a mask hides each one, so the program cannot read or change its rules.
#[test]
fn test_a_flag_over_a_parent_does_not_open_the_files_of_pent() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    let config = h.config.join("pent");
    let state = h.state.join("pent");
    std::fs::create_dir_all(&config)?;
    std::fs::create_dir_all(&state)?;
    std::fs::write(config.join("pent.toml"), "# PENT_CONFIG_DATA\n")?;
    let probe = h.script(
        "probe.sh",
        &format!(
            "echo PENT_CHILD_RAN\ncat '{c}/pent.toml'\necho x > '{s}/planted' && echo PLANTED\n\
             echo y > '{w}/made' && echo BASE_WRITE_OK\n",
            c = config.display(),
            s = state.display(),
            w = h.outside.display()
        ),
    )?;
    let flag = format!("-w={}", h.base.display());
    let out = h
        .command(&[
            PENT,
            "run",
            "--key",
            h.key,
            &flag,
            "--",
            "sh",
            probe.to_str().unwrap(),
        ])
        .output()?;
    let text = combined(&out);
    assert_child_ran(&text);
    assert!(
        text.contains("BASE_WRITE_OK"),
        "-w on the parent gives no write:\n{text}"
    );
    assert!(
        !text.contains("PENT_CONFIG_DATA"),
        "LS-8: the child read pent.toml:\n{text}"
    );
    assert!(
        !text.contains("PLANTED"),
        "LS-8: the child wrote in the state of pent:\n{text}"
    );
    assert!(!state.join("planted").exists());
    Ok(())
}

/// `.pent` of the working directory stays read-only, also when a flag gives
/// write access to the working directory with no `-w`.
#[test]
fn test_dot_pent_of_the_cwd_stays_read_only_under_a_write_flag() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    let dot_pent = h.workspace.join(".pent");
    std::fs::create_dir_all(&dot_pent)?;
    std::fs::write(dot_pent.join("pent.toml"), "OLD\n")?;
    let probe = h.outside.join("probe.sh");
    std::fs::write(
        &probe,
        "echo PENT_CHILD_RAN\necho NEW >> .pent/pent.toml && echo DOT_PENT_CHANGED\n\
         echo y > made && echo CWD_WRITE_OK\n",
    )?;
    let write = format!("--write={}", h.workspace.display());
    let read = format!("--read={}", h.outside.display());
    let out = h
        .command(&[
            PENT,
            "run",
            "--key",
            h.key,
            &write,
            &read,
            "--",
            "sh",
            probe.to_str().unwrap(),
        ])
        .output()?;
    let text = combined(&out);
    assert_child_ran(&text);
    assert!(
        text.contains("CWD_WRITE_OK"),
        "--write gives no write:\n{text}"
    );
    assert!(
        !text.contains("DOT_PENT_CHANGED"),
        "the child changed .pent:\n{text}"
    );
    assert_eq!(
        std::fs::read_to_string(dot_pent.join("pent.toml"))?,
        "OLD\n"
    );
    Ok(())
}
