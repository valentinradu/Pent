//! The exit code and the signal of the command reach the caller.

use std::os::unix::process::ExitStatusExt as _;
use std::process::Output;
use std::time::{Duration, Instant};

use crate::common::e2e::{private_proc_ready, TestEnv, TestResult};
use crate::support::{assert_ran, ready, RAN};

// ── Property 2: the status of the command reaches the caller ───────────────

/// The exit code of the command reaches the caller unchanged, through the
/// stub and through PID 1 of the namespace.
#[test]
fn the_exit_code_of_the_command_reaches_the_caller() -> TestResult {
    let test = "the_exit_code_of_the_command_reaches_the_caller";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    for code in [0, 1, 7, 42, 127, 255] {
        let out = env.pent(&[
            "run",
            "-w",
            "--key",
            "sh",
            "--",
            "sh",
            "-c",
            &format!("echo {RAN}; exit {code}"),
        ])?;
        let all = assert_ran(&out);
        assert_eq!(
            out.status.code(),
            Some(code),
            "pent did not report the exit code {code}:\n{all}"
        );
    }
    Ok(())
}

/// A signal that ends the command ends pent with the same signal. PID 1
/// of a namespace cannot end itself with a signal, so the status travels
/// through a pipe to the stub.
#[test]
fn each_signal_of_the_command_reaches_the_caller() -> TestResult {
    let test = "each_signal_of_the_command_reaches_the_caller";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let signals = [
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGPIPE,
        libc::SIGALRM,
        libc::SIGABRT,
        libc::SIGSEGV,
    ];
    for sig in signals {
        let out = kill_self_under_pent(&env, sig)?;
        let all = assert_ran(&out);
        assert_eq!(
            out.status.signal(),
            Some(sig),
            "pent did not re-raise the signal {sig}: {:?}\n{all}",
            out.status
        );
    }
    Ok(())
}

/// `SIGKILL` of the command must reach the caller like each other signal.
///
/// Pent reports the exit code 137 instead. `exit_like_child` in
/// `crates/pent/src/commands/session.rs` calls `signal(sig, SIG_DFL)`
/// first and raises the signal only when that call works. `SIGKILL` and
/// `SIGSTOP` always keep the default action, so the call gives `SIG_ERR`
/// and pent never raises the signal. The chain of the PID namespace is
/// correct: the stub does die from `SIGKILL`.
#[test]
fn sigkill_of_the_command_reaches_the_caller() -> TestResult {
    let test = "sigkill_of_the_command_reaches_the_caller";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let out = kill_self_under_pent(&env, libc::SIGKILL)?;
    let all = assert_ran(&out);
    assert_eq!(
        out.status.signal(),
        Some(libc::SIGKILL),
        "pent did not re-raise SIGKILL: {:?}\n{all}",
        out.status
    );
    Ok(())
}

/// Run a command under pent that ends itself with `sig`.
fn kill_self_under_pent(env: &TestEnv, sig: libc::c_int) -> std::io::Result<Output> {
    let script = format!(
        "import os, signal, time\n\
         print('{RAN}', flush=True)\n\
         if {sig} not in (signal.SIGKILL, signal.SIGSTOP):\n\
         \x20   signal.signal({sig}, signal.SIG_DFL)\n\
         os.kill(os.getpid(), {sig})\n\
         time.sleep(5)\n"
    );
    env.pent(&[
        "run", "-w", "--key", "python3", "--", "python3", "-I", "-c", &script,
    ])
}

/// The command exits while a grandchild still runs. The exit code of the
/// command still reaches the caller, and pent does not wait for the
/// grandchild.
#[test]
fn the_exit_code_passes_while_a_grandchild_still_runs() -> TestResult {
    let test = "the_exit_code_passes_while_a_grandchild_still_runs";
    // Without the PID namespace, pent is the subreaper of the orphans of
    // the command, and the teardown waits for them. The exit code then
    // comes after the grandchild, not before it.
    if !ready(test) || !private_proc_ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let script = format!("echo {RAN}; ( sleep 60 ) & setsid sh -c 'sleep 60' & exit 7");
    let start = Instant::now();
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let took = start.elapsed();
    let all = assert_ran(&out);
    assert_eq!(
        out.status.code(),
        Some(7),
        "pent did not report the exit code of the command:\n{all}"
    );
    assert!(
        took < Duration::from_secs(45),
        "pent waited {took:?} for a grandchild of the command; \
         the budget of this test is 45 seconds and the grandchild sleeps 60"
    );
    Ok(())
}

/// A signal that ends the command reaches the caller while a grandchild
/// still runs.
#[test]
fn the_signal_passes_while_a_grandchild_still_runs() -> TestResult {
    let test = "the_signal_passes_while_a_grandchild_still_runs";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let script = format!("echo {RAN}; setsid sh -c 'sleep 60' & kill -TERM $$; sleep 10");
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    assert_eq!(
        out.status.signal(),
        Some(libc::SIGTERM),
        "pent did not re-raise the signal of the command: {:?}\n{all}",
        out.status
    );
    Ok(())
}
