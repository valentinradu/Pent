//! `pent run` and pentd: the run starts and holds pentd, the program cannot
//! see the socket of pentd, and `pent denials` shows the refusals of the
//! run.

use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::{Duration, Instant};

use crate::common::e2e::{have_tools, sandbox_ready, stderr, stdout, TestEnv, TestResult};
use crate::support::{wait_exit, Reap, Runtime, LINGER_MS, WAIT};

#[test]
fn pent_run_starts_pentd_and_holds_it_for_the_run() -> TestResult {
    let test = "pent_run_starts_pentd_and_holds_it_for_the_run";
    if !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let env = TestEnv::new()?;
    let mut run = env.command(&["run", "-w", "--", "sh", "-c", "sleep 2"]);
    run.env("XDG_RUNTIME_DIR", rt.xdg())
        .env("PENTD_LINGER_MS", LINGER_MS)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut run = Reap(run.spawn()?);
    assert!(rt.wait_for_socket(), "pent run did not start pentd");
    // The run holds the same pentd longer than the linger. The client
    // starts a new pentd when it loses one, so the check uses the PID in
    // the lock file, not only the socket.
    let lock = rt.pent_dir().join("pentd.lock");
    let first = std::fs::read_to_string(&lock)?;
    std::thread::sleep(Duration::from_millis(800));
    assert!(
        UnixStream::connect(rt.socket()).is_ok(),
        "pentd stopped during the run"
    );
    assert_eq!(
        std::fs::read_to_string(&lock)?,
        first,
        "the first pentd stopped during the run"
    );
    let status = wait_exit(&mut run.0, WAIT)?;
    assert!(status.is_some_and(|s| s.success()), "{status:?}");

    // After the run, pentd stops and removes its socket.
    let deadline = Instant::now() + WAIT;
    while rt.socket().exists() {
        assert!(
            Instant::now() < deadline,
            "pentd did not stop after the run"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

#[test]
fn the_program_cannot_see_the_socket_of_pentd() -> TestResult {
    let test = "the_program_cannot_see_the_socket_of_pentd";
    if !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let _pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    let env = TestEnv::new()?;
    let script = format!(
        "if [ -e '{sock}' ] || [ -e '{dir}' ]; then echo SEEN; else echo HIDDEN; fi",
        sock = rt.socket().display(),
        dir = rt.pent_dir().display()
    );
    let out = env
        .command(&["run", "-w", "--", "sh", "-c", &script])
        .env("XDG_RUNTIME_DIR", rt.xdg())
        .env("PENTD_LINGER_MS", LINGER_MS)
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // The positive control: the script ran in the sandbox.
    assert!(text.contains("HIDDEN"), "{text}");
    // The socket is there for the host, so the check means something.
    assert!(rt.socket().exists());
    Ok(())
}

#[test]
fn pent_run_does_not_wait_for_a_pentd_that_cannot_start() -> TestResult {
    let test = "pent_run_does_not_wait_for_a_pentd_that_cannot_start";
    if !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    std::fs::create_dir(rt.pent_dir())?;
    std::fs::set_permissions(rt.pent_dir(), std::fs::Permissions::from_mode(0o700))?;
    std::fs::write(rt.socket(), "not a socket")?;
    let env = TestEnv::new()?;
    let begin = Instant::now();
    let out = env
        .command(&["run", "-w", "--", "sh", "-c", "exit 0"])
        .env("XDG_RUNTIME_DIR", rt.xdg())
        .output()?;
    let took = begin.elapsed();
    assert!(out.status.success(), "{out:?}");
    // The client gives up when the pentd that it started stops. The limit
    // of the wait is 3 s, so a run below 2 s did not wait for it.
    assert!(took < Duration::from_secs(2), "the run took {took:?}");
    Ok(())
}

#[test]
fn a_flag_that_names_a_parent_does_not_bring_back_the_socket_of_pentd() -> TestResult {
    let test = "a_flag_that_names_a_parent_does_not_bring_back_the_socket_of_pentd";
    if !sandbox_ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // The flag names the runtime directory of the test itself, the parent
    // of `pent/`, as a flag can name `/run/user/<uid>`.
    let runtime = env.runtime.display().to_string();
    std::fs::write(env.runtime.join("visible"), "PENT_VISIBLE")?;
    let script = format!(
        "cat '{runtime}/visible'; echo; echo PENTLS $(ls -A '{runtime}/pent' 2>&1 | tr '\\n' ' ')"
    );
    // A rule over a parent of a directory of pent does not go into the
    // sandbox (`HeldBack::PentFiles`), so the test names the directory with
    // the flag.
    let out = env
        .command(&["run", "-w", "--read", &runtime, "--", "sh", "-c", &script])
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // The positive control: the flag brought the directory back.
    assert!(text.contains("PENT_VISIBLE"), "{text}");
    // `pent run` started pentd there, so the host has the socket.
    assert!(
        env.runtime.join("pent/pentd.sock").exists()
            || env.runtime.join("pent/pentd.lock").exists()
    );
    let line = text
        .lines()
        .find(|l| l.starts_with("PENTLS"))
        .ok_or("no listing")?;
    assert_eq!(
        line.trim(),
        "PENTLS",
        "the child sees the files of pent: {line}"
    );
    Ok(())
}

/// A real `pent run` sends an event for each decision, and `pent denials`
/// shows each refusal with its cause: a rule, or the base when no rule
/// covers the access.
#[test]
fn pent_denials_shows_the_refusals_of_a_real_run() -> TestResult {
    let test = "pent_denials_shows_the_refusals_of_a_real_run";
    if !have_tools(test, &["sh", "cat", "getent"]) || !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    // A pentd in the foreground keeps the refusals after the run ends.
    let _pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    let env = TestEnv::new()?;
    env.install_rules("sh", &["deny domain bad.example"])?;
    // `--allow` starts the proxy. The rule refuses the name, so no query
    // goes upstream, and the test needs no network. A name with no rule
    // asks a question, so `good.example` is the flag.
    let script = "getent hosts bad.example; true".to_string();
    let out = env
        .command(&[
            "run",
            "-w",
            "--allow",
            "good.example",
            "--",
            "sh",
            "-c",
            &script,
        ])
        .env("XDG_RUNTIME_DIR", rt.xdg())
        .output()?;
    assert!(out.status.success(), "{out:?}");
    assert!(
        stderr(&out).contains("see them: pent denials"),
        "{}",
        stderr(&out)
    );
    let out = rt.pent(&["denials"]).stdout(Stdio::piped()).output()?;
    let text = stdout(&out);
    assert!(out.status.success(), "{out:?}");
    let line = |needle: &str| {
        text.lines()
            .find(|l| l.contains(needle))
            .map(str::to_string)
    };
    let bad =
        line("domain bad.example").ok_or_else(|| format!("no refusal of bad.example: {text}"))?;
    // The refusal names the layer and the line of the rule (MN-1).
    assert!(
        bad.contains("by sh") && bad.ends_with("(the global policy: deny domain bad.example)"),
        "{bad}"
    );
    assert!(line("domain good.example").is_none(), "{text}");
    Ok(())
}
