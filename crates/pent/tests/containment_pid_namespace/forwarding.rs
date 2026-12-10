//! Pent forwards its signals to the command.

use std::process::Stdio;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_ran, ready, wait_for, RAN};

// ── Property 5: pent forwards its signals to the command ───────────────────

/// Pent sends `SIGTERM`, `SIGHUP`, `SIGUSR1` and `SIGUSR2` to the
/// command. Each supervisor of the PID namespace passes them on.
#[test]
fn pent_forwards_its_signals_to_the_command() -> TestResult {
    let test = "pent_forwards_its_signals_to_the_command";
    if !ready(test) {
        return Ok(());
    }
    for (name, sig) in [
        ("TERM", libc::SIGTERM),
        ("HUP", libc::SIGHUP),
        ("USR1", libc::SIGUSR1),
        ("USR2", libc::SIGUSR2),
    ] {
        let env = TestEnv::new()?;
        let ready_file = env.ws.join("ready");
        let got = env.ws.join("got");
        let script = format!(
            "trap 'echo {name} > \"{g}\"; exit 9' {name}; echo {RAN}; echo y > \"{r}\"; \
             i=0; while [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done",
            g = got.display(),
            r = ready_file.display()
        );
        let child = env
            .command(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        assert!(
            wait_for(&ready_file),
            "the command of the {name} run did not start"
        );
        let pid = i32::try_from(child.id()).unwrap_or(-1);
        // SAFETY: kill(2) with a PID of a child of this process.
        unsafe { libc::kill(pid, sig) };
        let out = child.wait_with_output()?;
        let all = assert_ran(&out);
        assert_eq!(
            std::fs::read_to_string(&got).unwrap_or_default().trim(),
            name,
            "pent did not forward SIG{name} to the command:\n{all}"
        );
        assert_eq!(
            out.status.code(),
            Some(9),
            "pent did not report the exit code after SIG{name}:\n{all}"
        );
    }
    Ok(())
}
