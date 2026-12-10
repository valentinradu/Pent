//! The terminal: the filter blocks the ioctls that inject input, and pent
//! lets the command see `SIGINT`.

use std::process::Stdio;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_ran, ready, wait_for, RAN};

// ── README: the terminal ───────────────────────────────────────────────────

/// "A seccomp filter blocks `ioctl(TIOCSTI)` and `ioctl(TIOCLINUX)`, so
/// the process cannot push keystrokes into your shell." (README)
#[test]
fn the_filter_blocks_tiocsti_and_tioclinux() -> TestResult {
    let test = "the_filter_blocks_tiocsti_and_tioclinux";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // The descriptor -1 is the control: without the filter the kernel
    // gives EBADF (9); the filter gives EPERM (1) before that check.
    let script = format!(
        "import ctypes\n\
         print('{RAN}')\n\
         libc = ctypes.CDLL('libc.so.6', use_errno=True)\n\
         b = ctypes.create_string_buffer(8)\n\
         for tag, req in (('TIOCSTI', 0x5412), ('TIOCLINUX', 0x541C), ('TIOCGWINSZ', 0x5413)):\n\
         \x20   ctypes.set_errno(0)\n\
         \x20   r = libc.ioctl(-1, req, b)\n\
         \x20   print(tag, r, ctypes.get_errno())\n"
    );
    let out = env.pent(&[
        "run", "-w", "--key", "python3", "--", "python3", "-I", "-c", &script,
    ])?;
    let all = assert_ran(&out);
    // The positive control: an ioctl that the filter does not trap still
    // reaches the kernel and gives EBADF.
    assert!(
        all.contains(&format!("TIOCGWINSZ -1 {}", libc::EBADF)),
        "an ioctl that the filter does not trap did not reach the kernel, \
         so the test proves nothing:\n{all}"
    );
    for tag in ["TIOCSTI", "TIOCLINUX"] {
        assert!(
            all.contains(&format!("{tag} -1 {}", libc::EPERM)),
            "the filter did not block {tag} with EPERM:\n{all}"
        );
    }
    Ok(())
}

// ── README: the signals of the terminal ────────────────────────────────────

/// "Pent ignores SIGINT and SIGQUIT while the child runs: the terminal
/// sends these signals to the child directly." (README) A process group
/// holds its members across a PID namespace, so the command gets the
/// signal and pent waits for it.
#[test]
fn pent_ignores_sigint_and_lets_the_command_see_it() -> TestResult {
    let test = "pent_ignores_sigint_and_lets_the_command_see_it";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let ready_file = env.ws.join("ready");
    let got = env.ws.join("got");
    let script = format!(
        "trap 'echo INT > \"{g}\"' INT; echo {RAN}; echo y > \"{r}\"; \
         i=0; while [ $i -lt 600 ] && [ ! -f \"{g}\" ]; do sleep 0.1; i=$((i+1)); done; \
         sleep 0.2; exit 5",
        g = got.display(),
        r = ready_file.display()
    );
    let child = env
        .command(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let waited = wait_for(&ready_file, 60);
    assert!(
        waited.is_some(),
        "the command did not start within 60 seconds, so the test proves nothing"
    );
    let pid = i32::try_from(child.id()).unwrap_or(-1);
    // The terminal sends the signal to the whole process group.
    // SAFETY: kill(2) with the group of a child of this process.
    unsafe { libc::kill(-pid, libc::SIGINT) };
    let out = child.wait_with_output()?;
    let all = assert_ran(&out);
    assert_eq!(
        std::fs::read_to_string(&got).unwrap_or_default().trim(),
        "INT",
        "the command never saw SIGINT, so the test proves nothing:\n{all}"
    );
    assert_eq!(
        out.status.code(),
        Some(5),
        "pent did not wait for the command after SIGINT: {:?}\n{all}",
        out.status
    );
    Ok(())
}
