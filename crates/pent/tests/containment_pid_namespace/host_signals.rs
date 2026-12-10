//! A process of the sandbox cannot signal a process of the host.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_ran, python3, ready, HostVictim, RAN};

// ── Property 4: no signal to a process of the host ─────────────────────────

/// A process of the sandbox cannot signal a process of the host, by its
/// PID, by its process group, or by a broadcast.
#[test]
fn a_process_of_the_sandbox_cannot_signal_a_process_of_the_host() -> TestResult {
    let test = "a_process_of_the_sandbox_cannot_signal_a_process_of_the_host";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let python = python3();
    let mut victim = HostVictim::start(&env, &python)?;
    let script = format!(
        "import os, signal, time\n\
         print('{RAN}')\n\
         # The positive control: a signal to a process of the sandbox works.\n\
         pid = os.fork()\n\
         if pid == 0:\n\
         \x20   time.sleep(30)\n\
         \x20   os._exit(0)\n\
         os.kill(pid, signal.SIGKILL)\n\
         print('OWN', os.waitpid(pid, 0)[1])\n\
         for tag, target in (('PID', {v}), ('GROUP', -{v}), ('ALL', -1)):\n\
         \x20   try:\n\
         \x20       os.kill(target, signal.SIGKILL)\n\
         \x20       print(tag, 'SENT')\n\
         \x20   except OSError as e:\n\
         \x20       print(tag, 'ERR', e.errno)\n",
        v = victim.pid
    );
    let out = env.pent(&[
        "run", "-w", "--key", "python3", "--", "python3", "-I", "-c", &script,
    ])?;
    let all = assert_ran(&out);
    assert!(
        all.contains("OWN 9"),
        "the child could not signal its own process, so the test proves nothing:\n{all}"
    );
    assert!(
        victim.still_runs(),
        "a process of the sandbox ended a process of the host:\n{all}"
    );
    Ok(())
}
