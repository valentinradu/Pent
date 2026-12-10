//! The tests of the private `/proc` of the child (finding LS-3) and of
//! its probe.

use super::*;

/// The mount table of a plain host: one `proc` mount and nothing in it.
const HOST_MOUNTINFO: &str = "\
23 28 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
24 28 0:23 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
25 28 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw,size=1622056k
28 1 0:21 / / rw,relatime shared:1 - tmpfs none rw
";

/// The mount table inside a container. The runtime hides `/proc/acpi`
/// with a tmpfs and `/proc/kcore` with a bind mount of `/dev/null`.
/// This layout makes the kernel refuse a new `proc` mount.
const CONTAINER_MOUNTINFO: &str = "\
875 307 0:35 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
888 875 0:107 / /proc/acpi rw,relatime - tmpfs tmpfs rw,size=16k
889 875 0:7 /null /proc/kcore rw,nosuid - devtmpfs devtmpfs rw,size=1622056k
890 875 0:7 /null /proc/keys rw,nosuid - devtmpfs devtmpfs rw,size=1622056k
307 1 0:36 / / rw,relatime - overlay overlay rw
";

#[test]
fn a_plain_host_hides_no_part_of_proc() {
    assert!(hidden_proc_paths(HOST_MOUNTINFO).is_empty());
}

#[test]
fn a_container_hides_the_masked_paths_of_proc() {
    assert_eq!(
        hidden_proc_paths(CONTAINER_MOUNTINFO),
        vec![
            "/proc/acpi".to_string(),
            "/proc/kcore".to_string(),
            "/proc/keys".to_string(),
        ]
    );
}

#[test]
fn a_mount_below_another_filesystem_is_not_a_hidden_part_of_proc() {
    // The parent of the tmpfs is the root mount, not the `proc` mount,
    // so the path is not inside `/proc`.
    let layout = "\
23 28 0:22 / /proc rw,relatime - proc proc rw
30 28 0:40 / /var/tmp rw,relatime - tmpfs tmpfs rw
28 1 0:21 / / rw,relatime - tmpfs none rw
";
    assert!(hidden_proc_paths(layout).is_empty());
}

#[test]
fn a_line_without_the_separator_does_not_stop_the_reader() {
    let layout = format!("this line has no separator\n{CONTAINER_MOUNTINFO}");
    assert_eq!(hidden_proc_paths(&layout).len(), 3);
}

#[test]
fn the_mount_step_follows_the_answer_of_the_probe() {
    let shared = ProcIsolation::Shared(ProcDenial(libc::EPERM));
    // The sandbox asks for the namespace. It gets it
    // only where the kernel gives the private `proc` mount with it.
    assert_eq!(
        pid_namespace_flag(PidNamespace::Wanted, ProcIsolation::Private),
        libc::CLONE_NEWPID
    );
    assert_eq!(pid_namespace_flag(PidNamespace::Wanted, shared), 0);
    // A run without enforcement never gets the namespace.
    assert_eq!(
        pid_namespace_flag(PidNamespace::NotWanted, ProcIsolation::Private),
        0
    );
    assert_eq!(pid_namespace_flag(PidNamespace::NotWanted, shared), 0);
}

#[test]
fn a_private_proc_makes_no_warning() {
    assert!(ProcIsolation::Private.warning_lines().is_empty());
}

#[test]
fn a_shared_proc_names_what_the_command_can_see() {
    // The layout comes from the data of the test, not from the host, so
    // the lines are the same on each machine.
    let hidden = hidden_proc_paths(CONTAINER_MOUNTINFO);
    let lines = ProcIsolation::Shared(ProcDenial(libc::EPERM)).warning_lines_from(&hidden);
    let text = lines.join("\n");
    assert!(
        text.contains("private /proc"),
        "the warning must name the protection:\n{text}"
    );
    assert!(
        text.contains("EPERM"),
        "the warning must name the error of the kernel:\n{text}"
    );
    // The words of a denied access must not appear: a reader of the
    // output, and a test, looks for them.
    assert!(
        !text.contains("Operation not permitted"),
        "the warning must not read like a denied access:\n{text}"
    );
    assert!(
        text.contains("/proc/acpi"),
        "the warning must name the mount that hides a part of /proc:\n{text}"
    );
    assert!(
        text.contains("PID namespace of this host"),
        "the warning must say which processes the command sees:\n{text}"
    );
    assert!(
        text.contains("/proc/<pid>/cmdline"),
        "the warning must name the file that leaks:\n{text}"
    );
    // SEC-8: the program can signal pentd, the monitor and the shell.
    assert!(
        text.contains("send a signal to each process of this user") && text.contains("pentd"),
        "the warning must name the signals to the processes of the user:\n{text}"
    );
    // Each line is short enough for one warning of the terminal.
    for line in &lines {
        assert!(line.len() <= 100, "the line is too long: {line}");
    }
}

#[test]
fn the_short_list_names_three_paths_and_counts_the_rest() {
    let four = vec![
        "/proc/a".to_string(),
        "/proc/b".to_string(),
        "/proc/c".to_string(),
        "/proc/d".to_string(),
    ];
    assert_eq!(short_list(&four), "/proc/a, /proc/b, /proc/c and more");
    assert_eq!(short_list(&four[..2]), "/proc/a, /proc/b");
    assert_eq!(short_list(&[]), "");
}

/// The children of the thread that runs this test.
///
/// `/proc/self/task/<tid>/children` names only the children of one
/// thread, so another test that spawns a process does not appear here.
fn children_of_this_thread() -> Option<String> {
    // SAFETY: gettid(2) has no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let tid = unsafe { libc::gettid() };
    std::fs::read_to_string(format!("/proc/self/task/{tid}/children")).ok()
}

#[test]
#[serial]
fn the_probe_answers_and_leaves_no_process_behind() {
    let Some(before) = children_of_this_thread() else {
        eprintln!(
            "SKIP the_probe_answers_and_leaves_no_process_behind: \
                 this kernel has no /proc/<pid>/task/<tid>/children"
        );
        return;
    };
    assert!(
        before.trim().is_empty(),
        "the test starts with a child of its own thread: {before}"
    );
    let answer = probe_proc_isolation();
    // The host of this test either gives the private `proc` mount or
    // names the reason. Both answers are correct; the probe must not
    // hang and must not leave a process.
    match answer {
        ProcIsolation::Private => {}
        ProcIsolation::Shared(denial) => {
            assert_ne!(
                denial.error().raw_os_error(),
                Some(0),
                "a refusal must carry an error number"
            );
        }
    }
    let after = children_of_this_thread().unwrap_or_default();
    assert!(
        after.trim().is_empty(),
        "the probe left a process behind: {after}"
    );
}

#[test]
#[serial]
fn the_probe_costs_one_fork_for_the_life_of_the_process() {
    use std::sync::atomic::Ordering;
    // The answer comes from the cache after the first call, whichever
    // test asked first.
    let first = proc_isolation();
    let runs = PROBE_RUNS.load(Ordering::SeqCst);
    assert!(runs >= 1, "the first call must run the probe");
    for _ in 0..5 {
        assert_eq!(proc_isolation(), first, "the answer must not change");
    }
    assert_eq!(
        PROBE_RUNS.load(Ordering::SeqCst),
        runs,
        "a later call must not fork again"
    );
}
