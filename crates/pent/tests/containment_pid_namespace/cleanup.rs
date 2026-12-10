//! No process of the session survives the run.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_ran, ready, write_beat, RAN};

// ── Property 3: no process of the session survives ─────────────────────────

/// No process of the session survives the end of the run, also when the
/// command exits at once and a grandchild stays.
#[test]
fn no_process_of_the_session_survives_the_run() -> TestResult {
    let test = "no_process_of_the_session_survives_the_run";
    if !ready(test) {
        return Ok(());
    }
    for (name, body) in [
        // A direct background child of the command.
        ("background", "sh BEAT &"),
        // A grandchild in its own session, orphaned at once.
        ("setsid", "setsid sh BEAT &"),
        // A double fork, the classic way to make a daemon.
        ("double-fork", "( sh BEAT & ) &"),
    ] {
        let env = TestEnv::new()?;
        let beat = env.ws.join("beat");
        let beat_script = write_beat(&env, &beat)?;
        let script = format!(
            "echo {RAN}; {start} sleep 0.5; exit 0",
            start = body.replace("BEAT", &format!("'{}'", beat_script.display()))
        );
        let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
        let all = assert_ran(&out);
        // The positive control: the background process really started.
        assert!(
            beat.exists(),
            "the {name} process never started, so the test proves nothing:\n{all}"
        );
        assert!(
            quiet_for(&beat, Duration::from_secs(5)),
            "a {name} process of the sandbox still changed its file \
             during the 5 seconds after pent exited"
        );
    }
    Ok(())
}

/// Watch `path` for `window` and return true when its content never
/// changed. A background process of the test writes the file every 100
/// milliseconds, so a window of several seconds holds also on a loaded
/// machine.
fn quiet_for(path: &Path, window: Duration) -> bool {
    // Let the last write of a process that the kernel just ended land.
    std::thread::sleep(Duration::from_millis(500));
    let first = std::fs::read_to_string(path).unwrap_or_default();
    let deadline = Instant::now() + window;
    while Instant::now() < deadline {
        if std::fs::read_to_string(path).unwrap_or_default() != first {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// The command exits at once while a grandchild stays. The kernel ends
/// the whole namespace when PID 1 exits.
#[test]
fn a_grandchild_does_not_outlive_a_command_that_exits_at_once() -> TestResult {
    let test = "a_grandchild_does_not_outlive_a_command_that_exits_at_once";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let beat = env.ws.join("beat");
    let beat_script = write_beat(&env, &beat)?;
    // The command waits until the grandchild wrote its file one time, so
    // that the positive control is sure, and then it exits at once.
    let script = format!(
        "echo {RAN}; setsid sh '{b}' & while [ ! -f '{beat}' ]; do sleep 0.05; done; exec true",
        b = beat_script.display(),
        beat = beat.display()
    );
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    assert!(
        beat.exists(),
        "the grandchild never started, so the test proves nothing:\n{all}"
    );
    assert!(
        quiet_for(&beat, Duration::from_secs(5)),
        "a grandchild of the sandbox still changed its file during the \
         5 seconds after pent exited"
    );
    Ok(())
}
