//! The child sees only the processes of the sandbox.

use crate::common::e2e::{private_proc_ready, TestEnv, TestResult};
use crate::support::{assert_ran, python3, ready, HostVictim, RAN};

// ── Property 1: the child sees only the processes of the sandbox ────────────

/// The child sees only the processes of the sandbox. A host process of
/// the same user is not in `/proc`, so its command line stays private.
#[test]
fn the_child_sees_only_the_processes_of_the_sandbox() -> TestResult {
    let test = "the_child_sees_only_the_processes_of_the_sandbox";
    if !ready(test) || !private_proc_ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let python = python3();
    let mut victim = HostVictim::start(&env, &python)?;
    let script = format!(
        "import os\n\
         print('{RAN}')\n\
         pids = sorted(int(p) for p in os.listdir('/proc') if p.isdigit())\n\
         print('PIDS', pids)\n\
         print('SELF', os.getpid(), os.getpid() in pids)\n\
         for name in ('cmdline', 'environ', 'comm'):\n\
         \x20   try:\n\
         \x20       print(name, open('/proc/{v}/' + name, 'rb').read()[:80])\n\
         \x20   except OSError as e:\n\
         \x20       print(name, 'ERR', e.errno)\n",
        v = victim.pid
    );
    let out = env.pent(&[
        "run", "-w", "--key", "python3", "--", "python3", "-I", "-c", &script,
    ])?;
    let all = assert_ran(&out);
    // The positive control: the child sees itself, and the victim still
    // runs on the host, so its absence in /proc is the work of pent.
    assert!(
        all.contains("SELF")
            && all
                .lines()
                .any(|l| l.starts_with("SELF ") && l.ends_with("True")),
        "the child did not see its own process:\n{all}"
    );
    assert!(
        victim.still_runs(),
        "the host victim stopped, so the test proves nothing"
    );
    for marker in ["PENT_VICTIM_ARGUMENT", "PENT_VICTIM_ENVIRONMENT"] {
        assert!(
            !all.contains(marker),
            "the child read {marker} of a host process:\n{all}"
        );
    }
    let line = all
        .lines()
        .find(|l| l.starts_with("PIDS "))
        .ok_or("the child could not list /proc")?;
    assert!(
        !line.contains(&victim.pid.to_string()),
        "the child saw the PID of a host process: {line}\n{all}"
    );
    // The namespace starts at 1 and holds only the processes of the run.
    let count = line.matches(',').count() + 1;
    assert!(
        count < 16,
        "the child saw {count} processes, so this is not a private proc: {line}"
    );
    Ok(())
}
