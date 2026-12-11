//! The tests of the facts of a process.

use super::*;

/// The kernel turns a fatal signal into a pending SIGKILL of each
/// thread (`SigPnd`), or of the process (`ShdPnd`). Another pending
/// signal is no end.
#[test]
fn a_pending_kill_shows_in_the_status() {
    let status = |thread: &str, process: &str| {
        format!("Name:\tls\nSigQ:\t0/1\nSigPnd:\t{thread}\nShdPnd:\t{process}\nSigBlk:\t0000000000000100\n")
    };
    assert!(kill_pending(&status(
        "0000000000000100",
        "0000000000000000"
    )));
    assert!(kill_pending(&status(
        "0000000000000000",
        "0000000000000100"
    )));
    assert!(kill_pending(&status(
        "0000000000004100",
        "0000000000004000"
    )));
    // SIGTERM alone (bit 14), SIGQUIT alone (bit 2: a signal with a core
    // dump, which the kernel does not turn into a SIGKILL), and SIGKILL
    // only as a blocked mask.
    assert!(!kill_pending(&status(
        "0000000000000004",
        "0000000000000004"
    )));
    assert!(!kill_pending(&status(
        "0000000000004000",
        "0000000000004000"
    )));
    assert!(!kill_pending(&status(
        "0000000000000000",
        "0000000000000000"
    )));
    assert!(!kill_pending("Name:\tls\n"));
}

/// A caught signal that asks the task to stop (here SIGINT, bit 1, or
/// SIGTERM, bit 14) and that the task does not block ends the wait too:
/// its handler runs only after the request. A blocked signal waits, and so
/// do no signal and another signal: SIGWINCH of a resize (bit 27), SIGCHLD
/// (bit 16), SIGTSTP of Ctrl-Z (bit 19) and SIGUSR1 (bit 9).
#[test]
fn a_pending_signal_that_the_task_does_not_block_ends_the_wait() {
    let status = |thread: &str, process: &str, blocked: &str| {
        format!("Name:\tpython3\nSigPnd:\t{thread}\nShdPnd:\t{process}\nSigBlk:\t{blocked}\n")
    };
    let none = "0000000000000000";
    assert!(signal_pending(&status("0000000000000002", none, none)));
    assert!(signal_pending(&status(none, "0000000000004000", none)));
    assert!(!signal_pending(&status(
        "0000000000000002",
        none,
        "0000000000000002"
    )));
    assert!(signal_pending(&status(
        "0000000000000002",
        "0000000000004000",
        "0000000000000002"
    )));
    assert!(!signal_pending(&status(none, none, none)));
    assert!(!signal_pending("Name:\tls\n"));
    for other in [
        "0000000008000000",
        "0000000000010000",
        "0000000000080000",
        "0000000000000200",
    ] {
        assert!(!signal_pending(&status(other, other, none)), "{other}");
    }
    assert!(signal_pending(&status("0000000000000001", none, none)));
    assert!(signal_pending(&status("0000000000000004", none, none)));
}

/// A real task with a caught SIGINT that waits stops to wait; a caught
/// SIGWINCH does not end it. A stopped task runs no handler, so its
/// signals stay pending, as the signals of a task in a FUSE request do.
#[test]
fn a_caught_signal_of_a_real_task_ends_the_wait() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::var("PATH").unwrap_or_default();
    let Some(sh) = crate::find_in_path("sh", &path) else {
        crate::test_support::skip("no sh in PATH");
        return Ok(());
    };
    let proc_dir = std::fs::File::open("/proc")?;
    let mut child = std::process::Command::new(&sh)
        .args(["-c", "trap : INT WINCH; while :; do sleep 1; done"])
        .spawn()?;
    let pid = child.id().to_string();
    // The shell sets its trap before the loop.
    std::thread::sleep(std::time::Duration::from_millis(300));
    // The `kill` of the shell: a container can have no `kill` program.
    let signal = |name: &str| {
        std::process::Command::new(&sh)
            .args(["-c", "kill \"$1\" \"$2\"", "sh", name, &pid])
            .status()
    };
    let stopped = signal("-STOP")?.success();
    // The control: a stopped task with no signal waits.
    let before = task_ends(proc_dir.as_fd(), child.id());
    let resized = signal("-WINCH")?.success();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let after_resize = task_ends(proc_dir.as_fd(), child.id());
    let sent = signal("-INT")?.success();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let after = task_ends(proc_dir.as_fd(), child.id());
    child.kill()?;
    child.wait()?;
    assert!(stopped && resized && sent, "kill failed");
    assert!(!before, "a stopped task with no signal ends");
    assert!(!after_resize, "a caught SIGWINCH ends the wait");
    assert!(after, "a caught signal that waits does not end the wait");
    Ok(())
}

/// A task that lives does not end; a task with no directory in `/proc`
/// ends.
#[test]
fn a_task_ends_when_it_is_gone() -> Result<(), Box<dyn std::error::Error>> {
    let Some(sleep) = crate::find_in_path("sleep", &std::env::var("PATH").unwrap_or_default())
    else {
        crate::test_support::skip("no sleep in PATH");
        return Ok(());
    };
    let proc_dir = std::fs::File::open("/proc")?;
    let mut child = std::process::Command::new(sleep).arg("60").spawn()?;
    let alive = task_ends(proc_dir.as_fd(), child.id());
    child.kill()?;
    child.wait()?;
    assert!(!alive, "a live task ends");
    // A PID above the limit of the kernel never names a task, also after
    // the kernel reuses the PID of the child.
    let pid_max: u32 = std::fs::read_to_string("/proc/sys/kernel/pid_max")?
        .trim()
        .parse()?;
    assert!(
        task_ends(proc_dir.as_fd(), pid_max),
        "a missing task does not end"
    );
    Ok(())
}

#[test]
fn the_status_gives_the_name_the_parent_and_the_init() {
    let status = parse_status("Name:\tcargo\nState:\tS\nPPid:\t41\nNSpid:\t4242\t7\n");
    assert_eq!(
        status,
        Status {
            name: "cargo".into(),
            ppid: Some(41),
            init: false
        }
    );
    assert!(parse_status("Name:\tpent\nPPid:\t0\nNSpid:\t900\t1\n").init);
    // A kernel with no `NSpid` gives no init.
    assert!(!parse_status("Name:\tx\nPPid:\t1\n").init);
    // A name with a colon keeps it.
    assert_eq!(parse_status("Name:\ta:b\n").name, "a:b");
}

#[test]
fn a_caller_with_no_process_has_no_facts() {
    let caller = Caller::named("node");
    assert_eq!(caller.name(), "node");
    assert_eq!(caller.facts(), (Vec::new(), None));
}

/// A process and its parent in the same user namespace: the walk goes
/// up from a child of the test through the test, and it stops at the
/// limit or at the first parent in another namespace. A child in a new
/// user namespace is alone in its chain: the walk stops at the test, as
/// it stops at `pent run` or at the graft helper.
#[test]
fn the_chain_stops_at_a_change_of_the_user_namespace() {
    let Ok(mut plain) = std::process::Command::new("sleep")
        .arg("30")
        .current_dir("/")
        .spawn()
    else {
        crate::test_support::skip("no sleep binary");
        return;
    };
    let caller = Caller::in_proc("sleep".into(), ProcRoot::Host, plain.id());
    let (chain, cwd) = caller.facts();
    // The kill fails only if the child ended; the wait reaps it.
    let _ = plain.kill();
    let _ = plain.wait();
    let first = chain.first();
    assert_eq!(first.map(|p| p.name.as_str()), Some("sleep"));
    assert_eq!(
        first.map(|p| p.command.clone()),
        Some(vec!["sleep".to_string(), "30".to_string()])
    );
    // The program file is absolute; on NixOS it is the file of coreutils.
    assert!(
        first.is_some_and(|p| p.exe.as_deref().is_some_and(|e| e.starts_with('/'))),
        "{chain:?}"
    );
    assert_eq!(cwd.as_deref(), Some("/"));
    // The test shares the namespace of its child, so it is the parent.
    assert!(chain.len() >= 2, "{chain:?}");
    assert_eq!(
        chain.get(1).map(|p| p.command.first().cloned()),
        Some(std::env::args().next()),
        "{chain:?}"
    );

    let userns = std::process::Command::new("unshare")
        .args(["--user", "true"])
        .status();
    if !userns.is_ok_and(|s| s.success()) {
        crate::test_support::skip("no unshare binary or no unprivileged user namespace");
        return;
    }
    let Ok(mut nested) = std::process::Command::new("unshare")
        .args(["--user", "sleep", "30"])
        .spawn()
    else {
        crate::test_support::skip("no unshare binary");
        return;
    };
    // `unshare` runs `sleep` with `execve` after its namespace is ready.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let (chain, _) = loop {
        let facts = Caller::in_proc("sleep".into(), ProcRoot::Host, nested.id()).facts();
        let ready = facts.0.first().is_some_and(|p| p.name == "sleep");
        if ready || std::time::Instant::now() > deadline {
            break facts;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // The kill fails only if the child ended; the wait reaps it.
    let _ = nested.kill();
    let _ = nested.wait();
    let names: Vec<&str> = chain.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["sleep"], "{chain:?}");
}
