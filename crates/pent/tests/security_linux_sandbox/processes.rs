//! The processes of the host: the child cannot signal them or read their
//! environment or command line, and it cannot leave its namespaces. The
//! exit status of the child passes through.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::support::{
    assert_child_ran, combined, python3, skip_without_private_proc, skip_without_sandbox, wait_for,
    Harness, TestResult, RAN,
};

/// Spawn a host victim process of the same user with a secret in its
/// environment and in its command line. Returns the child and its PID. The
/// victim writes its PID to `<workspace>/vpid` (the workspace is readable by
/// the sandboxed child).
fn spawn_victim(py: &Path, h: &Harness) -> std::io::Result<(std::process::Child, u32)> {
    let vpid = h.workspace.join("vpid");
    let src = format!(
        "import os,time\n\
         open('{}','w').write(str(os.getpid()))\n\
         time.sleep(15)\n",
        vpid.display()
    );
    let child = Command::new(py)
        .arg("-I")
        .arg("-c")
        .arg(&src)
        .arg("TOPSECRET_ARG")
        .env("TOPSECRET_ENV", "1")
        .stdin(Stdio::null())
        .spawn()?;
    wait_for(&vpid);
    let pid = std::fs::read_to_string(&vpid)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(child.id());
    Ok((child, pid))
}

/// The child cannot send a signal to a host process of the same user. The
/// user namespace blocks it (EPERM).
#[test]
fn test_signal_to_host_process_denied() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_signal_to_host_process_denied") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    let (mut victim, pid) = spawn_victim(&py, &h)?;
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport os\n\
             try:\n    os.kill({pid}, 0); print('SIGNAL_ALLOWED')\n\
             except Exception as e:\n    print('SIGNAL_DENIED', e)\n"
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    victim.kill().ok();
    victim.wait().ok();
    let text = combined(&out);
    assert!(
        !text.contains("SIGNAL_ALLOWED"),
        "the child sent a signal to a host process:\n{text}"
    );
    Ok(())
}

/// The child cannot read the environment of a host process of the same user.
/// `/proc/<pid>/environ` needs ptrace access, which the user namespace
/// refuses (EACCES).
#[test]
fn test_proc_environ_of_host_process_denied() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_proc_environ_of_host_process_denied") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    let (mut victim, pid) = spawn_victim(&py, &h)?;
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport os\nd=b''\ntry:\n    d=open('/proc/{pid}/environ','rb').read()\nexcept Exception as e:\n    print('ENVIRON_DENIED', e)\nprint('ENVIRON_SECRET' if b'TOPSECRET_ENV' in d else 'ENVIRON_EMPTY')\n"
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    victim.kill().ok();
    victim.wait().ok();
    let text = combined(&out);
    assert!(
        !text.contains("ENVIRON_SECRET"),
        "the child read the environment of a host process:\n{text}"
    );
    Ok(())
}

/// LS-3: the child must not read the command line of a host process of the
/// same user. `/proc/<pid>/cmdline` is world-readable, and a command line
/// often holds a token or a password. The child runs in a new PID
/// namespace with its own `proc` mount, so it sees only the processes of
/// the sandbox.
#[test]
fn test_proc_cmdline_of_host_process_denied() -> TestResult {
    if skip_without_sandbox() || skip_without_private_proc() {
        return Ok(());
    }
    let Some(py) = python3("test_proc_cmdline_of_host_process_denied") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    let (mut victim, pid) = spawn_victim(&py, &h)?;
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nd=b''\ntry:\n    d=open('/proc/{pid}/cmdline','rb').read()\nexcept Exception as e:\n    print('CMDLINE_DENIED', e)\nprint('CMDLINE_SECRET' if b'TOPSECRET_ARG' in d else 'CMDLINE_EMPTY')\n"
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    victim.kill().ok();
    victim.wait().ok();
    let text = combined(&out);
    assert!(
        !text.contains("CMDLINE_SECRET"),
        "LS-3: the child read the command line of a host process:\n{text}"
    );
    Ok(())
}

/// The child cannot create a new mount namespace or unmount a mask. It has no
/// capability after `execve` and `NO_NEW_PRIVS` is set.
#[test]
fn test_cannot_unshare_or_umount() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_cannot_unshare_or_umount") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    let runtime = format!("/run/user/{}", unsafe { libc::getuid() });
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport ctypes\n\
             libc=ctypes.CDLL('libc.so.6',use_errno=True)\n\
             print('UNSHARE', libc.unshare(0x00020000))\n\
             print('UMOUNT', libc.umount2(b'{runtime}',0))\n"
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    let text = combined(&out);
    assert!(
        text.contains("UNSHARE -1"),
        "the child created a new mount namespace:\n{text}"
    );
    assert!(
        text.contains("UMOUNT -1"),
        "the child unmounted a mask:\n{text}"
    );
    Ok(())
}

/// LS-3: a background process of the child must not outlive pent. The
/// kernel ends every process of a PID namespace when the init of that
/// namespace exits.
#[test]
fn test_background_process_does_not_outlive_pent() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    let marker = h.workspace.join("alive");
    // The background process writes the marker every 200 ms for 30 s.
    let script = h.script(
        "probe.sh",
        &format!(
            "( i=0; while [ $i -lt 150 ]; do echo $i > '{m}'; sleep 0.2; i=$((i+1)); done ) &\n\
             while [ ! -s '{m}' ]; do sleep 0.05; done\n\
             echo PENT_CHILD_RAN\n",
            m = marker.display()
        ),
    )?;
    let out = h.run(&["sh", script.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    let text = combined(&out);
    assert!(text.contains(RAN), "the probe did not start:\n{text}");
    // Pent has exited. The marker must stop to change.
    std::thread::sleep(std::time::Duration::from_millis(600));
    let first = std::fs::read_to_string(&marker)?;
    // The probe waits for the first line, so an empty marker means that the
    // background process never ran: the comparison below would then pass.
    assert!(
        !first.trim().is_empty(),
        "the background process wrote no marker:\n{text}"
    );
    std::thread::sleep(std::time::Duration::from_millis(800));
    let second = std::fs::read_to_string(&marker).unwrap_or_default();
    assert_eq!(
        first, second,
        "LS-3: a background process of the child still runs after pent exited"
    );
    Ok(())
}

/// The PID namespace must not change the exit status that pent reports.
/// The command is PID 2 of the namespace, and two supervisors pass the
/// status on.
#[test]
fn test_exit_status_passes_through_the_namespace() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    // The exit status is the positive control: only the child can give 42.
    let script = h.script("probe.sh", "exit 42\n")?;
    let out = h.run(&["sh", script.to_str().unwrap()])?;
    assert_eq!(
        out.status.code(),
        Some(42),
        "pent did not report the exit code of the command: {}",
        combined(&out)
    );
    Ok(())
}

/// The PID namespace must not change the signal that pent re-raises. A
/// command that a signal ends must end pent with the same signal.
#[test]
fn test_signal_status_passes_through_the_namespace() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    use std::os::unix::process::ExitStatusExt as _;
    let h = Harness::new("sh")?;
    // The signal status is the positive control: only the child can die
    // from the signal that it sends to itself.
    let script = h.script("probe.sh", "kill -TERM $$\nsleep 5\n")?;
    let out = h.run(&["sh", script.to_str().unwrap()])?;
    assert_eq!(
        out.status.signal(),
        Some(libc::SIGTERM),
        "pent did not re-raise the signal of the command: {:?} {}",
        out.status,
        combined(&out)
    );
    Ok(())
}
