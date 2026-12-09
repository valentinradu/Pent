
use super::*;

/// A rule below the home area lists each parent, the area root too, so
/// that Landlock lets the program walk to it. In the area such a right
/// covers no listing: not of `~/.ssh`, not of the home directory, and
/// not below a parent deeper in the area or a `list` rule.
#[test]
fn a_listing_right_on_the_area_root_lists_nothing_in_the_area() {
    let home = Path::new("/home/u");
    let mut policy = AccessPolicy::for_fuse();
    policy.add_rule(Path::new("/home"), access::TRAVERSAL);
    policy.add_rule(home, access::TRAVERSAL);
    policy.add_rule(&home.join("proj/file"), access::READ_FILE);
    for dir in [
        ".local",
        ".local/share",
        ".local/share/foo",
        ".config",
        ".config/x",
    ] {
        policy.add_rule(&home.join(dir), access::TRAVERSAL);
    }
    for dir in [
        home.join(".ssh"),
        home.join(".password-store"),
        home.to_path_buf(),
        home.join(".local/share/keyrings"),
        home.join(".local/share/password-store"),
        home.join(".config/gh"),
    ] {
        assert_eq!(
            policy.rights_in_area(&dir, &[]) & access::READ_DIR,
            0,
            "{dir:?}"
        );
    }
    // The rule of the file itself stays.
    assert_ne!(
        policy.rights_in_area(&home.join("proj/file"), &[]) & access::READ_FILE,
        0
    );
}
use crate::SandboxPaths;
use serial_test::serial;
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestDirs {
    workspace: PathBuf,
    _temp: TempDir,
}

fn make_test_dirs() -> TestDirs {
    #[allow(clippy::unwrap_used)] // infra-only helper, no meaningful error recovery
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).ok();
    TestDirs {
        workspace,
        _temp: temp,
    }
}

// ========================================================================
// Constants tests
// ========================================================================

#[test]
fn the_areas_are_the_directories_outside_the_base() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(tmp.path())?;
    for dir in [
        "usr/bin",
        "usr/share",
        "usr/local",
        "etc/x",
        "home/u",
        "opt",
        "tmp/h",
        "srv",
    ] {
        std::fs::create_dir_all(root.join(dir))?;
    }
    std::fs::write(root.join("file"), "")?;
    std::os::unix::fs::symlink("opt", root.join("link"))?;
    let base: Vec<PathBuf> = ["usr/bin", "usr/share", "etc", "tmp"]
        .iter()
        .map(|p| root.join(p))
        .collect();
    let private = vec![root.join("tmp")];
    let areas = |home: &str| fuse_areas_in(&root, &base, &private, Some(&root.join(home)));
    // A directory beside the base is an area; a directory that holds a
    // path of the base is walked; a file, a link and the base are not.
    let expected: Vec<PathBuf> = ["home", "opt", "srv", "tmp/h", "usr/local"]
        .iter()
        .map(|p| root.join(p))
        .collect();
    assert_eq!(areas("tmp/h"), expected);
    // A home directory in an area adds nothing, and one in the base is
    // no area.
    let without_home: Vec<PathBuf> = ["home", "opt", "srv", "usr/local"]
        .iter()
        .map(|p| root.join(p))
        .collect();
    assert_eq!(areas("home/u"), without_home);
    assert_eq!(areas("etc/x"), without_home);
    Ok(())
}

#[test]
fn test_min_landlock_abi() {
    assert_eq!(MIN_LANDLOCK_ABI, 3);
}

// ========================================================================
// The private `/proc` of the child (finding LS-3)
// ========================================================================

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

// ========================================================================
// check_available tests
// ========================================================================

#[test]
fn test_check_available_matches_the_abi_of_the_kernel() {
    // The function says that Landlock is available exactly when the
    // kernel reports an ABI version. An earlier version of this test
    // asserted nothing.
    let abi = crate::linux_landlock::abi_version();
    assert_eq!(
        check_available().is_ok(),
        abi.is_ok(),
        "check_available and abi_version disagree: {abi:?}"
    );
    if let Ok(abi) = abi {
        assert!(
            abi >= crate::linux_landlock::MIN_ABI,
            "pent requires ABI {} or later, and the kernel reports {abi}",
            crate::linux_landlock::MIN_ABI
        );
    }
}

// ========================================================================
// build_landlock_ruleset tests
// ========================================================================

fn make_test_config() -> SandboxConfig {
    SandboxConfig::new(
        PathBuf::from("/tmp/test-workspace"),
        SandboxPaths::default(),
        PathBuf::from("/tmp/test-workspace"),
    )
}

#[test]
fn test_build_landlock_ruleset_basic() {
    let config = make_test_config();
    let result = build_landlock_ruleset(&config, &[]);
    // May fail if Landlock not available, that's ok
    if check_available().is_ok() {
        assert!(
            result.is_ok(),
            "Should build ruleset on Landlock-enabled system"
        );
    }
}

#[test]
fn test_build_landlock_ruleset_with_path_dirs() {
    let config = make_test_config();
    let path_dirs = vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
    let result = build_landlock_ruleset(&config, &path_dirs);
    if check_available().is_ok() {
        assert!(result.is_ok());
    }
}

#[test]
fn test_build_landlock_ruleset_with_mounts() {
    use crate::Mount;
    let config = make_test_config()
        .with_mount(Mount {
            path: PathBuf::from("/opt/tools"),
            readonly: true,
        })
        .with_mount(Mount {
            path: PathBuf::from("/var/data"),
            readonly: false,
        });
    let result = build_landlock_ruleset(&config, &[]);
    if check_available().is_ok() {
        assert!(result.is_ok());
    }
}

#[test]
fn test_build_landlock_ruleset_skips_nonexistent_paths() {
    let config = SandboxConfig::new(
        PathBuf::from("/nonexistent/workspace/12345"),
        SandboxPaths::default(),
        PathBuf::from("/tmp"),
    );
    let result = build_landlock_ruleset(&config, &[]);
    // Should not fail due to nonexistent paths - they're skipped
    if check_available().is_ok() {
        assert!(result.is_ok());
    }
}

// ========================================================================
// spawn_with_landlock tests
// ========================================================================

#[test]
#[serial]
fn test_spawn_with_landlock_true_command() -> TestResult {
    use std::collections::HashMap;

    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    );
    let Some(true_bin) = which("true") else {
        return Ok(()); // skip: no `true` in PATH
    };
    let path_dirs = test_path_dirs(&true_bin);
    let env = HashMap::new();

    let result = spawn_with_landlock(&config, &true_bin.to_string_lossy(), &[], &env, &path_dirs);

    if check_available().is_ok() {
        match result {
            Ok((mut child, _proxy)) => {
                let status = child
                    .wait()
                    .map_err(|e| format!("Failed to wait on child: {e}"))?;
                assert!(status.success(), "true command should succeed");
            }
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                // Some CI/container environments expose Landlock but deny
                // applying it in pre_exec.
            }
            Err(e) => return Err(format!("spawn_with_landlock failed: {e:?}").into()),
        }
    }
    Ok(())
}

#[test]
#[serial]
fn test_spawn_with_landlock_echo_command() -> TestResult {
    use std::collections::HashMap;

    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    );
    let Some(echo_bin) = which("echo") else {
        return Ok(()); // skip: no `echo` in PATH
    };
    let path_dirs = test_path_dirs(&echo_bin);
    let env = HashMap::new();

    let result = spawn_with_landlock(
        &config,
        &echo_bin.to_string_lossy(),
        &["hello".to_string()],
        &env,
        &path_dirs,
    );

    if check_available().is_ok() {
        match result {
            Ok((mut child, _proxy)) => {
                let status = child
                    .wait()
                    .map_err(|e| format!("Failed to wait on child: {e}"))?;
                assert!(status.success());
            }
            Err(SandboxError::SpawnFailed(err))
                if err.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                // Some CI/container environments expose Landlock but deny
                // applying it in pre_exec.
            }
            Err(e) => return Err(format!("spawn_with_landlock failed: {e:?}").into()),
        }
    }
    Ok(())
}

#[test]
#[serial]
fn test_spawn_with_landlock_nonexistent_command() {
    use std::collections::HashMap;

    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    );
    let env = HashMap::new();

    let result = spawn_with_landlock(&config, "/nonexistent/command/12345", &[], &env, &[]);

    if check_available().is_ok() {
        // Should fail to spawn nonexistent command
        assert!(result.is_err());
    }
}
/// Execute-only access must NOT include `ReadFile`.
///
/// Paths in `paths.execute` should be execute-only: the sandboxed process
/// can `execve` binaries there but cannot `open(O_RDONLY)` them (which
/// would let an attacker exfiltrate binary content).
///
/// System library paths (`READ_EXECUTE`) intentionally DO include
/// `ReadFile` because the dynamic linker uses `open()` to load `.so` files.
#[test]
fn test_execute_access_excludes_read_file() {
    assert_eq!(access::EXECUTE_ONLY & access::READ_FILE, 0);
    assert_ne!(access::READ_EXECUTE & access::READ_FILE, 0);
    assert_eq!(access::ALL & access::EXECUTE_ONLY, access::EXECUTE_ONLY);
}

// ========================================================================
// Device set, masks and ordering
// ========================================================================

#[test]
fn test_dev_paths_are_minimal() {
    assert!(!DEV_RW_PATHS.contains(&"/dev"));
    assert!(!DEV_READ_PATHS.contains(&"/dev"));
    for p in ["/dev/shm", "/dev/mqueue"] {
        assert!(!DEV_RW_PATHS.contains(&p), "{p} must not be a device path");
        assert!(!DEV_READ_PATHS.contains(&p));
    }
    // `/dev/shm` is writable only as a private tmpfs.
    assert!(TEMP_PATHS.contains(&"/dev/shm"));
    assert!(PRIVATE_DIRS.iter().any(|d| d.path == "/dev/shm"));
    assert!(!TEMP_PATHS.contains(&"/dev/mqueue"));
    for p in ["/dev/null", "/dev/tty", "/dev/pts", "/dev/ptmx"] {
        assert!(DEV_RW_PATHS.contains(&p), "{p} must be writable");
    }
    assert!(DEV_READ_PATHS.contains(&"/dev/urandom"));
}

#[test]
fn a_machine_id_has_the_form_of_systemd() {
    let text = machine_id_text([0xff; 16]);
    let (hex, newline) = text.split_at(32);
    assert_eq!(newline, b"\n");
    assert!(hex
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)));
    // The version nibble is 4 and the variant bits are `10`.
    assert_eq!(hex.get(12), Some(&b'4'));
    assert_eq!(hex.get(16), Some(&b'b'));
    assert_eq!(
        machine_id_text([0; 16]).get(..32),
        Some(b"00000000000040008000000000000000".as_slice())
    );
    assert_eq!(
        machine_id_text([0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xab]).get(..32),
        Some(b"123400000000400080000000000000ab".as_slice())
    );
}

#[test]
fn two_plans_give_two_machine_ids() {
    let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
    let (Some(Ok(a)), Some(Ok(b))) = (plan_machine_id(&plan), plan_machine_id(&plan)) else {
        eprintln!("skip: this host has no machine-id or no private tmpfs");
        return;
    };
    assert_ne!(a.content, b.content);
    assert_eq!(a.targets, b.targets);
    // The stage is inside a private tmpfs, never on the host.
    let stage = PathBuf::from(a.stage.to_string_lossy().into_owned());
    assert!(
        plan.hides(&stage),
        "the stage {} is on the host",
        stage.display()
    );
}

/// The mask covers the copy of D-Bus too, one time when it is a link
/// to the file of systemd.
#[test]
fn the_machine_id_mask_covers_each_copy_one_time() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = std::fs::canonicalize(temp.path())?;
    let systemd = root.join("machine-id");
    let dbus = root.join("dbus-machine-id");
    let link = root.join("dbus-link");
    std::fs::write(&systemd, "x\n")?;
    std::fs::write(&dbus, "y\n")?;
    std::os::unix::fs::symlink(&systemd, &link)?;
    let missing = root.join("missing");
    let plan = PrivatePlan::default();
    let paths = [
        systemd.as_path(),
        dbus.as_path(),
        link.as_path(),
        missing.as_path(),
    ];
    assert_eq!(machine_id_targets(&paths, &plan), vec![systemd, dbus]);
    Ok(())
}

#[test]
fn the_unified_cgroup_comes_from_the_line_of_cgroup_v2() {
    let text = "12:cpu,cpuacct:/old\n0::/user.slice/app.scope\n";
    assert_eq!(
        unified_cgroup(text),
        Some(PathBuf::from("user.slice/app.scope"))
    );
    assert_eq!(unified_cgroup("0::/\n"), Some(PathBuf::new()));
    assert_eq!(unified_cgroup("12:cpu:/old\n"), None);
    assert_eq!(unified_cgroup("0::relative\n"), None);
    assert_eq!(unified_cgroup("0::/a/../../etc\n"), None);
    assert_eq!(unified_cgroup("0::/a/./b\n"), Some(PathBuf::from("a/b")));
}

#[test]
fn the_limit_files_come_from_the_cgroup_and_its_parents() -> TestResult {
    let root = tempfile::tempdir()?;
    let leaf = root.path().join("a/b");
    std::fs::create_dir_all(&leaf)?;
    for (dir, name) in [
        (root.path().to_path_buf(), "cgroup.controllers"),
        (root.path().join("a"), "memory.max"),
        (leaf.clone(), "cpu.max"),
        (leaf.clone(), "cgroup.procs"),
        (leaf.clone(), "memory.stat"),
    ] {
        std::fs::write(dir.join(name), "max\n")?;
    }
    let mut files = cgroup_limit_files_in(root.path(), Path::new("a/b"));
    files.sort();
    let mut want = vec![
        root.path().join("cgroup.controllers"),
        root.path().join("a/memory.max"),
        leaf.join("cpu.max"),
    ];
    want.sort();
    assert_eq!(files, want);
    Ok(())
}

#[test]
fn the_base_holds_a_path_dir_only_inside_a_system_path() -> TestResult {
    let Some(system) = SYSTEM_PATHS.iter().map(Path::new).find(|p| p.is_dir()) else {
        eprintln!("skip: this host has no system path");
        return Ok(());
    };
    let temp = tempfile::tempdir()?;
    let own = temp.path().join("bin");
    std::fs::create_dir(&own)?;
    let link = temp.path().join("profile-bin");
    std::os::unix::fs::symlink(system, &link)?;
    let path_env = format!("{}:{}", own.display(), link.display());
    let dirs = base_path_dirs(&path_env);
    assert!(
        !dirs.contains(&own),
        "{own:?} is not a system path: {dirs:?}"
    );
    assert!(
        dirs.contains(&link),
        "the link reaches {system:?}: {dirs:?}"
    );
    assert!(dirs.contains(&std::fs::canonicalize(system)?));
    Ok(())
}

#[test]
fn test_system_paths_include_nix_store() {
    assert!(SYSTEM_PATHS.contains(&"/nix/store"));
    assert!(!SYSTEM_PATHS.contains(&"/"));
}

// ========================================================================
// Private temporary and runtime directories
// ========================================================================

/// A configuration with the workspace under `/tmp`.
fn private_test_config(workspace: &Path) -> SandboxConfig {
    SandboxConfig::new(
        workspace.to_path_buf(),
        SandboxPaths::default(),
        workspace.to_path_buf(),
    )
}

#[test]
fn test_private_dirs_cover_tmp_and_run() {
    let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
    assert!(
        plan.covered.contains(&PathBuf::from("/tmp")),
        "/tmp must get a private tmpfs"
    );
    assert!(
        plan.covered.contains(&PathBuf::from("/run")),
        "/run must get a private tmpfs"
    );
    if Path::new("/dev/shm").is_dir() {
        assert!(
            plan.covered.contains(&PathBuf::from("/dev/shm")),
            "/dev/shm must get a private tmpfs"
        );
    }
    // `/var/run` points to `/run` on this host, so it needs no own mount.
    assert_eq!(plan.covered.len(), plan.mounts.len());
}

#[test]
fn test_private_dirs_bind_a_workspace_under_tmp() -> TestResult {
    let temp = tempfile::Builder::new()
        .prefix("pent-private-")
        .tempdir_in("/tmp")?;
    let workspace = temp.path().join("ws");
    std::fs::create_dir_all(&workspace)?;
    let plan = plan_private_dirs(&private_test_config(&workspace), &[], &[], 4242);
    assert!(
        plan.visible.contains(&workspace),
        "the workspace under /tmp must stay visible: {:?}",
        plan.visible
    );
    assert!(!plan.hides(&workspace));
    assert!(plan.hides(Path::new("/tmp/some-host-file")));
    Ok(())
}

#[test]
fn test_private_dirs_keep_the_system_paths() {
    let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
    for keep in ["/run/current-system", "/run/wrappers/bin"] {
        if !Path::new(keep).exists() {
            continue; // not a NixOS host
        }
        assert!(
            plan.visible.contains(&PathBuf::from(keep)),
            "{keep} must stay visible"
        );
    }
    assert!(plan.hides(Path::new("/run/dbus/system_bus_socket")));
    assert!(plan.hides(Path::new("/run/tailscale/tailscaled.sock")));
}

#[test]
fn test_private_dirs_make_an_empty_runtime_directory() {
    let plan = plan_private_dirs(&make_test_config(), &[], &[], 4242);
    let runtime = CString::new("/run/user/4242").unwrap_or_default();
    let bind = plan.binds.iter().find(|b| b.target == runtime);
    assert_eq!(
        bind.map(|b| b.kind),
        Some(BindKind::EmptyDirectory(0o700)),
        "the plan must make an empty /run/user/4242"
    );
    assert!(
        plan.hides(Path::new("/run/user/4242/bus")),
        "the runtime directory stays empty"
    );
}

/// NET-3. A rule for one path below a private directory gives the child
/// that path only. The parent of the path stays an empty directory of
/// the tmpfs, so the sibling sockets of the host do not come back.
#[test]
fn test_private_dirs_bind_the_named_path_not_its_parent() -> TestResult {
    let temp = tempfile::Builder::new()
        .prefix("pent-net3-")
        .tempdir_in("/tmp")?;
    let base = std::fs::canonicalize(temp.path())?;
    let allowed = base.join("allowed");
    std::fs::create_dir_all(&allowed)?;
    let mut config = make_test_config();
    config.paths.read_write = vec![allowed.to_string_lossy().into_owned()];
    // The CLI adds each parent of a rule to the traversal list.
    config.paths.traversal = base
        .ancestors()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let plan = plan_private_dirs(&config, &[], &[], 4242);
    assert!(
        plan.visible.contains(&allowed),
        "the named directory must stay visible: {:?}",
        plan.visible
    );
    assert!(
        plan.hides(&base.join("victim.sock")),
        "a sibling of the named directory must stay hidden"
    );
    assert!(
        !plan.visible.contains(&base),
        "the parent of the named directory must not be bound: {:?}",
        plan.visible
    );
    Ok(())
}

/// NET-3. A rule for a file below a private directory binds that file,
/// not the directory that holds it.
#[test]
fn test_private_dirs_bind_a_named_file() -> TestResult {
    let temp = tempfile::Builder::new()
        .prefix("pent-net3-file-")
        .tempdir_in("/tmp")?;
    let base = std::fs::canonicalize(temp.path())?;
    let file = base.join("config.toml");
    std::fs::write(&file, b"x")?;
    let mut config = make_test_config();
    config.paths.read = vec![file.to_string_lossy().into_owned()];
    config.paths.traversal = vec![base.to_string_lossy().into_owned()];
    let plan = plan_private_dirs(&config, &[], &[], 4242);
    let target = CString::new(file.to_string_lossy().as_bytes()).unwrap_or_default();
    let bind = plan.binds.iter().find(|b| b.target == target);
    assert_eq!(
        bind.map(|b| b.kind),
        Some(BindKind::File),
        "the plan must bind the file itself"
    );
    assert!(plan.hides(&base.join("secret")));
    Ok(())
}

#[test]
fn test_mount_point_parents() {
    let parents = mount_point_parents(Path::new("/tmp/a/b/c"), Path::new("/tmp"));
    let want: Vec<CString> = ["/tmp/a", "/tmp/a/b"]
        .iter()
        .filter_map(|p| CString::new(*p).ok())
        .collect();
    assert_eq!(parents, want);
    assert!(mount_point_parents(Path::new("/tmp/a"), Path::new("/tmp")).is_empty());
}

#[test]
fn test_fd_path() {
    let mut buf = [0u8; FD_PATH_LEN];
    assert_eq!(fd_path(0, &mut buf), Some(c"/proc/self/fd/0"));
    let mut buf = [0u8; FD_PATH_LEN];
    assert_eq!(fd_path(1234, &mut buf), Some(c"/proc/self/fd/1234"));
    let mut buf = [0u8; FD_PATH_LEN];
    assert_eq!(fd_path(-1, &mut buf), None);
}

/// The runtime directory of pentd is safe only below a directory that
/// the sandbox covers, so the two lists must agree.
#[test]
fn test_hidden_roots_are_the_private_dirs() {
    let private: Vec<&str> = PRIVATE_DIRS.iter().map(|d| d.path).collect();
    let mut hidden = pent_settings::HIDDEN_ROOTS.to_vec();
    let mut sorted = private.clone();
    hidden.sort_unstable();
    sorted.sort_unstable();
    assert_eq!(hidden, sorted);
}

#[test]
fn test_escape_sockets_hold_the_system_bus() {
    assert!(ESCAPE_SOCKETS.contains(&"/run/dbus/system_bus_socket"));
    assert!(ESCAPE_SOCKETS.contains(&"/var/run/dbus/system_bus_socket"));
    assert!(RESOLVER_SOCKETS.contains(&"/run/tailscale/tailscaled.sock"));
}

#[test]
fn test_home_agent_sockets_find_a_gpg_socket() -> TestResult {
    use std::os::unix::net::UnixListener;
    let temp = tempfile::tempdir()?;
    let gnupg = temp.path().join(".gnupg");
    std::fs::create_dir_all(&gnupg)?;
    let socket = gnupg.join("S.gpg-agent.ssh");
    let listener = UnixListener::bind(&socket)?;
    let mut config = make_test_config();
    config.env.insert(
        "HOME".to_string(),
        temp.path().to_string_lossy().into_owned(),
    );
    let found = home_agent_sockets(&config);
    drop(listener);
    assert!(found.contains(&socket), "{found:?}");
    Ok(())
}

#[test]
fn test_mask_targets_hide_a_home_agent_socket() -> TestResult {
    use std::os::unix::net::UnixListener;
    let temp = tempfile::tempdir()?;
    let ssh = temp.path().join(".ssh");
    std::fs::create_dir_all(&ssh)?;
    let socket = ssh.join("agent.4242");
    let listener = UnixListener::bind(&socket)?;
    let mut config = make_test_config();
    config.env.insert(
        "HOME".to_string(),
        temp.path().to_string_lossy().into_owned(),
    );
    let (_, files) = mask_targets(&config, 4242);
    let real = std::fs::canonicalize(&socket)?;
    drop(listener);
    assert!(files.contains(&real), "{files:?}");
    Ok(())
}

/// The layout of Ubuntu, of Fedora and of every host with
/// `systemd-resolved`: `/etc/resolv.conf` is a relative symbolic link
/// into `/run`. The test gives the link as data, so it runs on a host
/// of any layout.
#[test]
fn test_resolv_target_follows_a_link_into_run() {
    let target = resolv_link_target(Path::new(RESOLV_CONF_PATH), |path| {
        if path == Path::new("/etc/resolv.conf") {
            Some(PathBuf::from("../run/systemd/resolve/stub-resolv.conf"))
        } else {
            None
        }
    });
    assert_eq!(
        target,
        Some(PathBuf::from("/run/systemd/resolve/stub-resolv.conf"))
    );
}

/// The plan of the child must hold the directory chain inside the tmpfs
/// of `/run` and the bind at the target of the link. Without the chain
/// the bind has no mount point, and the child reads no resolver.
#[test]
fn test_resolv_bind_makes_the_chain_inside_the_tmpfs() -> TestResult {
    let target = resolv_link_target(Path::new(RESOLV_CONF_PATH), |path| {
        if path == Path::new("/etc/resolv.conf") {
            Some(PathBuf::from("../run/systemd/resolve/stub-resolv.conf"))
        } else {
            None
        }
    })
    .ok_or("the link chain must have a target")?;
    let covered = vec![PathBuf::from("/tmp"), PathBuf::from("/run")];
    let source = Path::new("/run/user/1000/pent/resolv.conf");
    let bind = resolv_bind(source, &target, &covered).ok_or("the bind must exist")?;
    assert_eq!(
        bind.target.to_bytes(),
        b"/run/systemd/resolve/stub-resolv.conf"
    );
    let parents: Vec<&[u8]> = bind.parents.iter().map(|p| p.to_bytes()).collect();
    assert_eq!(parents, vec![&b"/run/systemd"[..], b"/run/systemd/resolve"]);
    assert_eq!(bind.kind, BindKind::File);
    assert_eq!(bind.access, BindAccess::ReadOnly);
    let mode = bind.forced_mode.ok_or("the bind must force the modes")?;
    assert_eq!((mode.dir, mode.file), (0o755, 0o644));
    Ok(())
}

/// A host where `/etc/resolv.conf` is a plain file (NixOS): the chain
/// has no step, and the bind needs no directory above it.
#[test]
fn test_resolv_bind_of_a_plain_file_needs_no_chain() -> TestResult {
    let target = resolv_link_target(Path::new(RESOLV_CONF_PATH), |_| None)
        .ok_or("a plain file is its own target")?;
    assert_eq!(target, PathBuf::from("/etc/resolv.conf"));
    let covered = vec![PathBuf::from("/tmp"), PathBuf::from("/run")];
    let bind = resolv_bind(Path::new("/tmp/pent-1000/resolv.conf"), &target, &covered)
        .ok_or("the bind must exist")?;
    assert!(bind.parents.is_empty(), "{:?}", bind.parents);
    assert_eq!(bind.target.to_bytes(), b"/etc/resolv.conf");
    Ok(())
}

/// A chain of two links ends at the last path, and the chain stops at
/// [`RESOLV_LINK_LIMIT`] steps, so a loop gives no target.
#[test]
fn test_resolv_target_follows_two_links_and_keeps_a_limit() {
    let two = |path: &Path| match path.to_str() {
        Some("/etc/resolv.conf") => Some(PathBuf::from("/run/resolvconf/resolv.conf")),
        Some("/run/resolvconf/resolv.conf") => {
            Some(PathBuf::from("../systemd/resolve/resolv.conf"))
        }
        _ => None,
    };
    assert_eq!(
        resolv_link_target(Path::new(RESOLV_CONF_PATH), two),
        Some(PathBuf::from("/run/systemd/resolve/resolv.conf"))
    );
    // A loop of two links. The limit ends the walk.
    let loop_links = |path: &Path| match path.to_str() {
        Some("/etc/resolv.conf") => Some(PathBuf::from("/run/a")),
        Some("/run/a") => Some(PathBuf::from("/run/b")),
        Some("/run/b") => Some(PathBuf::from("/run/a")),
        _ => None,
    };
    assert_eq!(
        resolv_link_target(Path::new(RESOLV_CONF_PATH), loop_links),
        None
    );
    // A chain of exactly the limit of links still has no end.
    let long = |path: &Path| {
        let name = path.to_str()?;
        let step: usize = name.strip_prefix("/run/step")?.parse().ok()?;
        Some(PathBuf::from(format!(
            "/run/step{}",
            step.saturating_add(1)
        )))
    };
    assert_eq!(resolv_link_target(Path::new("/run/step0"), long), None);
}

/// A link inside a private directory that points out of every private
/// directory gives no target: pent does not control that path, so the
/// child keeps no resolver and each name lookup fails.
#[test]
fn test_resolv_target_refuses_a_link_out_of_a_private_dir() {
    let out = |path: &Path| match path.to_str() {
        Some("/etc/resolv.conf") => Some(PathBuf::from("/run/resolvconf/resolv.conf")),
        Some("/run/resolvconf/resolv.conf") => Some(PathBuf::from("/etc/resolv.conf.host")),
        _ => None,
    };
    assert_eq!(resolv_link_target(Path::new(RESOLV_CONF_PATH), out), None);
}

#[test]
fn test_is_explicitly_allowed() {
    let mask = Path::new("/run/user/1000");
    let ancestor_only = vec![PathBuf::from("/"), PathBuf::from("/run")];
    assert!(!is_explicitly_allowed(mask, &ancestor_only));
    let inside = vec![PathBuf::from("/run/user/1000/bus")];
    assert!(is_explicitly_allowed(mask, &inside));
    let exact = vec![PathBuf::from("/run/user/1000")];
    assert!(is_explicitly_allowed(mask, &exact));
    let sibling = vec![PathBuf::from("/run/user/10000")];
    assert!(!is_explicitly_allowed(mask, &sibling));
}

#[test]
fn test_mask_targets_skip_configured_runtime_dir() {
    let mut paths = SandboxPaths::default();
    paths.read_write.push("/run/user/4242/app".to_string());
    let config = SandboxConfig::new(PathBuf::from("/tmp"), paths, PathBuf::from("/tmp"));
    let (dirs, _) = mask_targets(&config, 4242);
    assert!(!dirs.contains(&PathBuf::from("/run/user/4242")));
}

/// The child hides the host resolver sockets unless the network is
/// unrestricted. The test checks only the sockets that exist here.
#[test]
fn test_mask_targets_hide_resolver_sockets() {
    let present: Vec<PathBuf> = RESOLVER_SOCKETS
        .iter()
        .filter_map(|s| std::fs::canonicalize(s).ok())
        .collect();
    let base = || {
        SandboxConfig::new(
            PathBuf::from("/tmp"),
            SandboxPaths::default(),
            PathBuf::from("/tmp"),
        )
    };
    let (_, restricted) = mask_targets(
        &base().with_network(NetworkMode::ProxyOnly {
            proxy_addr: crate::linux_proxynet::child_proxy_addr(),
            dns_port: crate::linux_proxynet::CHILD_DNS_PORT,
        }),
        4242,
    );
    let (_, open) = mask_targets(&base().with_network(NetworkMode::Unrestricted), 4242);
    for socket in &present {
        assert!(restricted.contains(socket), "{}", socket.display());
        assert!(!open.contains(socket), "{}", socket.display());
    }
}

#[test]
fn test_write_helper_writes_all() -> TestResult {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let (mut r, w) = std::os::unix::net::UnixStream::pair()?;
    write_all_fd(w.as_raw_fd(), b"abcd")?;
    drop(w);
    let mut buf = Vec::new();
    r.read_to_end(&mut buf)?;
    assert_eq!(buf, b"abcd");
    Ok(())
}

/// With `LocalhostOnly`, the child must write its UID map
/// before Landlock applies. A wrong order runs the child as UID 65534.
#[test]
#[serial]
fn test_spawn_keeps_real_uid() -> TestResult {
    use std::collections::HashMap;
    if check_available().is_err() {
        return Ok(());
    }
    let (Some(sh), Some(id_bin)) = (which("sh"), which("id")) else {
        return Ok(()); // skip: no sh or id in PATH
    };
    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    )
    .with_network(NetworkMode::LocalhostOnly);
    let mut path_dirs = test_path_dirs(&sh);
    path_dirs.extend(test_path_dirs(&id_bin));
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let script = format!("[ \"$({} -u)\" = {uid} ]", id_bin.display());
    let (mut child, _proxy) = spawn_with_landlock(
        &config,
        &sh.to_string_lossy(),
        &["-c".to_string(), script],
        &HashMap::new(),
        &path_dirs,
    )
    .map_err(|e| format!("spawn failed: {e:?}"))?;
    assert!(
        child.wait()?.success(),
        "the child must run with the real UID, not 65534"
    );
    Ok(())
}

/// A number without a space after it is a part of a PID, and 0 is
/// never a PID: `kill(0)` would reach the whole process group.
#[test]
fn the_children_list_gives_only_whole_pids_above_zero() {
    let pids = |list: &[u8]| child_pids(list).collect::<Vec<_>>();
    assert_eq!(pids(b"12 345 "), [12, 345]);
    assert_eq!(pids(b"12 345"), [12]);
    assert_eq!(pids(b"123"), Vec::<libc::pid_t>::new());
    assert_eq!(pids(b""), Vec::<libc::pid_t>::new());
    assert_eq!(pids(b"0 7 "), [7]);
    assert_eq!(pids(b"-1 x1 8 "), [8]);
    assert_eq!(pids(b"99999999999 9 "), [9]);
    assert_eq!(pids(b"  4  "), [4]);
}

/// A model of the children of the stub for [`end_tree`]. A process
/// dies one reap after its kill, unless it is `stuck` (an
/// uninterruptible sleep). When it dies, its own children come up to
/// the stub.
#[derive(Default)]
struct ModelTree {
    children: Vec<libc::pid_t>,
    killed: Vec<libc::pid_t>,
    reaped: Vec<libc::pid_t>,
    stuck: Vec<libc::pid_t>,
    /// The children of each process: they come up when it dies.
    below: Vec<(libc::pid_t, Vec<libc::pid_t>)>,
    /// The number of `expired` calls that answer false.
    time_left: usize,
    pauses: usize,
    read_error: bool,
}

impl OrphanTree for ModelTree {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.read_error {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        let text: String = self.children.iter().map(|p| format!("{p} ")).collect();
        let bytes = text.as_bytes();
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn kill(&mut self, pid: libc::pid_t) {
        assert!(
            self.children.contains(&pid),
            "a kill of {pid}, which is no child"
        );
        self.killed.push(pid);
    }

    fn reap(&mut self, pid: libc::pid_t) -> bool {
        assert!(
            self.children.contains(&pid),
            "a reap of {pid}, which is no child"
        );
        if !self.killed.contains(&pid) || self.stuck.contains(&pid) {
            return false;
        }
        self.children.retain(|p| *p != pid);
        self.reaped.push(pid);
        if let Some((_, below)) = self.below.iter().find(|(p, _)| *p == pid) {
            self.children.extend(below.iter().copied());
        }
        true
    }

    fn expired(&mut self) -> bool {
        match self.time_left.checked_sub(1) {
            Some(left) => {
                self.time_left = left;
                false
            }
            None => true,
        }
    }

    fn pause(&mut self) {
        self.pauses += 1;
        assert!(self.pauses < 10_000, "end_tree waits without end");
    }
}

/// Each level of the tree comes up to the stub and dies: the
/// grandchildren of a killed process too.
#[test]
fn the_end_of_the_orphans_reaches_each_level_of_the_tree() {
    let mut tree = ModelTree {
        children: vec![10, 11],
        below: vec![(10, vec![20, 21]), (21, vec![30])],
        time_left: 100,
        ..ModelTree::default()
    };
    assert_eq!(end_tree(&mut tree), OrphanEnd::Done);
    let mut reaped = tree.reaped.clone();
    reaped.sort_unstable();
    assert_eq!(reaped, [10, 11, 20, 21, 30]);
    assert!(tree.children.is_empty());
}

/// A child that does not die (an uninterruptible sleep) does not hold
/// the stub without end: after the deadline, the result names the
/// children that are left, and each other child is reaped.
#[test]
fn the_end_of_the_orphans_stops_at_the_deadline() {
    let mut tree = ModelTree {
        children: vec![10, 11],
        stuck: vec![11],
        time_left: 50,
        ..ModelTree::default()
    };
    assert_eq!(end_tree(&mut tree), OrphanEnd::Left(1));
    assert_eq!(tree.reaped, [10]);
    assert!(tree.killed.contains(&11));
    assert!(tree.pauses > 0, "the loop must pause between two reads");
}

/// An empty list ends at once, and a list that cannot be read ends
/// with its own result.
#[test]
fn the_end_of_the_orphans_ends_on_an_empty_or_a_broken_list() {
    let mut empty = ModelTree::default();
    assert_eq!(end_tree(&mut empty), OrphanEnd::Done);
    assert!(empty.killed.is_empty());
    let mut broken = ModelTree {
        children: vec![10],
        read_error: true,
        ..ModelTree::default()
    };
    assert_eq!(end_tree(&mut broken), OrphanEnd::ReadFailed);
    assert!(broken.killed.is_empty());
}

#[test]
fn decimal_writes_the_digits_of_a_number() {
    let mut buf = [0u8; 20];
    assert_eq!(decimal(0, &mut buf), b"0");
    assert_eq!(decimal(7, &mut buf), b"7");
    assert_eq!(decimal(4096, &mut buf), b"4096");
    assert_eq!(
        decimal(usize::MAX, &mut buf),
        usize::MAX.to_string().as_bytes()
    );
}

/// The file of a background process changes no more for `window`.
fn quiet_for(path: &Path, window: std::time::Duration) -> bool {
    // Let the last write of a process that the stub just ended land.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let first = std::fs::read_to_string(path).unwrap_or_default();
    let deadline = std::time::Instant::now() + window;
    while std::time::Instant::now() < deadline {
        if std::fs::read_to_string(path).unwrap_or_default() != first {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    true
}

/// Without a PID namespace (a container), no orphan of the command
/// outlives it: the stub is a child subreaper, and it ends each orphan
/// when the command exits. The test asks for the answer of a container
/// (`TEST_NO_PID_NAMESPACE`), with FUSE areas (the stub serves the
/// grafts) and without them (the stub only waits).
#[test]
#[serial]
fn no_orphan_outlives_the_command_without_a_pid_namespace() -> TestResult {
    if check_available().is_err() || check_user_namespaces().is_err() {
        eprintln!("skip: no Landlock or no user namespaces");
        return Ok(());
    }
    TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
    let result = (|| -> TestResult {
        for with_areas in [false, true] {
            for (name, body) in [
                ("background", "sh \"$T/beat.sh\" &"),
                ("double-fork", "( sh \"$T/beat.sh\" & ) &"),
            ] {
                orphan_run(name, with_areas, body)?;
            }
        }
        Ok(())
    })();
    TEST_NO_PID_NAMESPACE.with(|flag| flag.set(false));
    result
}

/// One run of [`no_orphan_outlives_the_command_without_a_pid_namespace`].
fn orphan_run(name: &str, with_areas: bool, body: &str) -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, area) = (base.join("ws"), base.join("area"));
    std::fs::create_dir(&ws)?;
    std::fs::create_dir(&area)?;
    let beat = ws.join("beat");
    std::fs::write(
        ws.join("beat.sh"),
        "i=0\nwhile [ $i -lt 300 ]; do\n  echo $i > \"$T/beat\"\n  sleep 0.1\n  i=$((i+1))\ndone\n",
    )?;
    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), ws.to_string_lossy().into_owned());
    let mut config = SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
        .with_env(env.clone())
        .with_network(NetworkMode::LocalhostOnly);
    config.file_areas = if with_areas {
        crate::FuseAreas::Listed(vec![area.clone()])
    } else {
        crate::FuseAreas::Listed(Vec::new())
    };
    // The command names its parent, waits until the background process
    // wrote its file one time and the test looked at the stub, and
    // exits with a code of its own.
    let script = format!(
        "echo $PPID > \"$T/ppid\"; {body} \
             while [ ! -f \"$T/beat\" ] || [ ! -f \"$T/go\" ]; do sleep 0.05; done; exit 3"
    );
    let args = vec!["-c".to_string(), script];
    let path_dirs = crate::resolve_path_directories();
    let spawned = spawn_linux(&config, "sh", &args, &env, &path_dirs)?;
    let mut child = spawned.child;
    let _files = spawned.files;
    let what = format!("{name} (FUSE areas: {with_areas})");
    // Without FUSE areas the stub stays in the user namespace of pent,
    // so the walk up the parents of a question stops at it (RN-31).
    // With FUSE areas it is the graft helper, which is not dumpable.
    let stub_ns = std::fs::read_link(format!("/proc/{}/ns/user", child.id()));
    std::fs::write(ws.join("go"), "")?;
    match (with_areas, stub_ns) {
        (false, Ok(ns)) => assert_eq!(
            ns,
            std::fs::read_link("/proc/self/ns/user")?,
            "{what}: the stub left the user namespace of pent"
        ),
        (true, Err(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        (_, other) => return Err(format!("{what}: the namespace of the stub: {other:?}").into()),
    }
    let status = child.wait()?;
    assert_eq!(status.code(), Some(3), "{what}: the status of the command");
    // The positive controls: the run had no PID namespace, the stub
    // was the parent of the command, and the background process ran.
    let ppid = std::fs::read_to_string(ws.join("ppid"))?;
    assert_eq!(
        ppid.trim(),
        child.id().to_string(),
        "{what}: the stub is not the parent of the command"
    );
    assert!(beat.exists(), "{what}: the background process never ran");
    assert!(
        quiet_for(&beat, std::time::Duration::from_secs(3)),
        "{what}: a background process still wrote its file after the run"
    );
    Ok(())
}

/// A session for a test of the stub: a workspace `ws` with the script
/// `beat.sh` (a background process that writes `beat` ten times in a
/// second, for 30 s), and an area when `with_areas` is true.
struct StubSession {
    _tmp: tempfile::TempDir,
    ws: PathBuf,
    config: SandboxConfig,
    env: std::collections::HashMap<String, String>,
}

impl StubSession {
    fn new(with_areas: bool) -> Result<Self, Box<dyn std::error::Error>> {
        let tmp = tempfile::tempdir()?;
        let base = std::fs::canonicalize(tmp.path())?;
        let (ws, area) = (base.join("ws"), base.join("area"));
        std::fs::create_dir(&ws)?;
        std::fs::create_dir(&area)?;
        std::fs::write(
                ws.join("beat.sh"),
                "i=0\nwhile [ $i -lt 300 ]; do\n  echo $i > \"$T/beat\"\n  sleep 0.1\n  i=$((i+1))\ndone\n",
            )?;
        let mut env = crate::build_env(&[]);
        env.insert("T".to_string(), ws.to_string_lossy().into_owned());
        let mut config = SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(NetworkMode::LocalhostOnly);
        config.file_areas = if with_areas {
            crate::FuseAreas::Listed(vec![area])
        } else {
            crate::FuseAreas::Listed(Vec::new())
        };
        Ok(Self {
            _tmp: tmp,
            ws,
            config,
            env,
        })
    }

    fn spawn(&self, script: &str) -> Result<Spawned, SandboxError> {
        let args = vec!["-c".to_string(), script.to_string()];
        let path_dirs = crate::resolve_path_directories();
        spawn_linux(&self.config, "sh", &args, &self.env, &path_dirs)
    }
}

/// Wait until `path` exists, for at most `limit`.
fn wait_for_file(path: &Path, limit: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    while std::time::Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    path.exists()
}

/// The children of `parent` and the state of each (`R`, `S`, `Z`, ...),
/// from `/proc/<pid>/stat`. The file names the state and the parent
/// also for a process that is not dumpable.
fn children_of(parent: u32) -> Vec<(u32, char)> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.filter_map(|entry| {
        let pid: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = stat.get(stat.rfind(')')?.checked_add(2)?..)?;
        let mut fields = rest.split(' ');
        let state = fields.next()?.chars().next()?;
        let ppid: u32 = fields.next()?.parse().ok()?;
        (ppid == parent).then_some((pid, state))
    })
    .collect()
}

/// Without a PID namespace, an orphan that ends during the run does not
/// stay a zombie of the stub: the stub reaps it also while it serves
/// the grafts. Each zombie would hold a PID until the end of the run.
#[test]
#[serial]
fn the_stub_reaps_the_orphans_that_end_during_the_run() -> TestResult {
    if check_available().is_err() || check_user_namespaces().is_err() {
        eprintln!("skip: no Landlock or no user namespaces");
        return Ok(());
    }
    TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
    let result = (|| -> TestResult {
        for with_areas in [false, true] {
            zombie_run(with_areas)?;
        }
        Ok(())
    })();
    TEST_NO_PID_NAMESPACE.with(|flag| flag.set(false));
    result
}

/// One run of [`the_stub_reaps_the_orphans_that_end_during_the_run`].
fn zombie_run(with_areas: bool) -> TestResult {
    let session = StubSession::new(with_areas)?;
    let ws = &session.ws;
    // Each `( sleep 0.5 & )` leaves an orphan, which comes up to the
    // stub and ends after 0.5 s. The command runs until `go` exists.
    let script = "echo $$ > \"$T/cmd\"; i=0; \
             while [ $i -lt 40 ]; do ( sleep 0.5 & ); i=$((i+1)); done; \
             touch \"$T/ready\"; \
             while [ ! -f \"$T/go\" ]; do sleep 0.05; done; exit 0";
    let spawned = session.spawn(script)?;
    let mut child = spawned.child;
    let _files = spawned.files;
    let stub = child.id();
    let what = format!("FUSE areas: {with_areas}");
    let check = (|| -> TestResult {
        if !wait_for_file(&ws.join("ready"), std::time::Duration::from_secs(10)) {
            return Err(format!("{what}: the command never got ready").into());
        }
        let command: u32 = std::fs::read_to_string(ws.join("cmd"))?.trim().parse()?;
        // The positive control: the orphans are children of the stub.
        let orphans = children_of(stub)
            .iter()
            .filter(|(pid, _)| *pid != command)
            .count();
        assert!(orphans > 0, "{what}: no orphan came up to the stub");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut zombies = usize::MAX;
        while std::time::Instant::now() < deadline {
            let children = children_of(stub);
            zombies = children.iter().filter(|(_, state)| *state == 'Z').count();
            let others = children.iter().filter(|(pid, _)| *pid != command).count();
            if others == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(zombies, 0, "{what}: the stub keeps zombies during the run");
        assert!(
            children_of(stub).iter().all(|(pid, _)| *pid == command),
            "{what}: the stub still has orphans after 5 s"
        );
        Ok(())
    })();
    std::fs::write(ws.join("go"), "")?;
    let status = child.wait()?;
    check?;
    assert!(
        status.success(),
        "{what}: the status of the command: {status:?}"
    );
    Ok(())
}

/// The `SIGTERM` of `request_end` ends the session also when the
/// command ignores `SIGTERM`. Without a PID namespace, the stub sends
/// `SIGKILL` to the command and ends each orphan before it exits. With
/// a PID namespace, the outer stub sends `SIGKILL` to PID 1, and the
/// kernel ends the namespace.
#[test]
#[serial]
fn a_request_to_end_kills_the_command_and_the_orphans() -> TestResult {
    if check_available().is_err() || check_user_namespaces().is_err() {
        eprintln!("skip: no Landlock or no user namespaces");
        return Ok(());
    }
    if proc_isolation() == ProcIsolation::Private {
        for with_areas in [false, true] {
            end_request_run(with_areas)?;
        }
    } else {
        eprintln!("skip: no PID namespace here; only the case without one runs");
    }
    TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
    let result = (|| -> TestResult {
        for with_areas in [false, true] {
            end_request_run(with_areas)?;
        }
        Ok(())
    })();
    TEST_NO_PID_NAMESPACE.with(|flag| flag.set(false));
    result
}

/// One run of [`a_request_to_end_kills_the_command_and_the_orphans`].
fn end_request_run(with_areas: bool) -> TestResult {
    use std::os::unix::process::ExitStatusExt as _;
    let session = StubSession::new(with_areas)?;
    let ws = &session.ws;
    let script = "trap '' TERM; sh \"$T/beat.sh\" & \
             while [ ! -f \"$T/beat\" ]; do sleep 0.05; done; touch \"$T/ready\"; \
             while true; do sleep 0.1; done";
    let spawned = session.spawn(script)?;
    let mut child = spawned.child;
    let _files = spawned.files;
    let what = format!("FUSE areas: {with_areas}");
    if !wait_for_file(&ws.join("ready"), std::time::Duration::from_secs(10)) {
        child.kill()?;
        child.wait()?;
        return Err(format!("{what}: the command never got ready").into());
    }
    // A plain `SIGTERM` goes on to the command, which ignores it.
    // SAFETY: kill(2) on the PID of a child that nobody reaped.
    let pid = libc::pid_t::try_from(child.id())?;
    unsafe { libc::kill(pid, libc::SIGTERM) };
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(
        child.try_wait()?.is_none(),
        "{what}: a plain SIGTERM ended the run"
    );
    crate::request_end(child.id())?;
    let Some(status) = wait_with_limit(&mut child, std::time::Duration::from_secs(10))? else {
        child.kill()?;
        child.wait()?;
        return Err(format!("{what}: the run did not end after the request").into());
    };
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{what}: {status:?}");
    assert!(
        quiet_for(&ws.join("beat"), std::time::Duration::from_secs(2)),
        "{what}: a background process still wrote its file after the end"
    );
    Ok(())
}

/// The status of `child` when it exits within `limit`, else `None`.
fn wait_with_limit(
    child: &mut std::process::Child,
    limit: std::time::Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let deadline = std::time::Instant::now() + limit;
    while std::time::Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    child.try_wait()
}

/// The environment variable that starts
/// [`helper_stub_for_the_parent_death_test`] in a child process.
const PARENT_DEATH_DIR: &str = "PENT_TEST_PARENT_DEATH_DIR";

/// Without a PID namespace, the death of pent ends the command and its
/// orphans: the parent-death signal of the stub is `SIGTERM`, and the
/// stub ends the tree before it exits. A `SIGKILL` there would end the
/// stub at once, and the orphans would live on.
///
/// The parent-death signal comes when the process of pent dies, so a
/// child process of the test plays pent
/// ([`helper_stub_for_the_parent_death_test`]), and the test kills it.
#[test]
#[serial]
fn the_death_of_pent_ends_the_orphans_without_a_pid_namespace() -> TestResult {
    if check_available().is_err() || check_user_namespaces().is_err() {
        eprintln!("skip: no Landlock or no user namespaces");
        return Ok(());
    }
    for with_areas in [false, true] {
        let tmp = tempfile::tempdir()?;
        let dir = std::fs::canonicalize(tmp.path())?;
        let mut pent = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "linux::tests::helper_stub_for_the_parent_death_test",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PARENT_DEATH_DIR, &dir)
            // The session of the helper lives in `dir`, so the end of
            // the test removes it.
            .env("TMPDIR", &dir)
            .env("PENT_TEST_WITH_AREAS", if with_areas { "1" } else { "0" })
            .stdout(std::process::Stdio::null())
            .spawn()?;
        let what = format!("FUSE areas: {with_areas}");
        let ready = wait_for_file(&dir.join("ready"), std::time::Duration::from_secs(20));
        pent.kill()?;
        pent.wait()?;
        if !ready {
            return Err(format!("{what}: the helper never got ready").into());
        }
        let ws = PathBuf::from(std::fs::read_to_string(dir.join("ready"))?);
        let command: libc::pid_t = std::fs::read_to_string(ws.join("cmd"))?.trim().parse()?;
        assert!(
            quiet_for(&ws.join("beat"), std::time::Duration::from_secs(2)),
            "{what}: a background process still wrote its file after the death of pent"
        );
        // SAFETY: kill(2) with signal 0 only asks whether the process is
        // there.
        let alive = unsafe { libc::kill(command, 0) } == 0;
        assert!(!alive, "{what}: the command lives after the death of pent");
    }
    Ok(())
}

/// The part of pent in [`the_death_of_pent_ends_the_orphans_without_a_pid_namespace`].
/// It runs only in the child process of that test.
#[test]
#[ignore = "a helper process of another test"]
fn helper_stub_for_the_parent_death_test() -> TestResult {
    let Some(dir) = std::env::var_os(PARENT_DEATH_DIR) else {
        return Ok(());
    };
    let dir = PathBuf::from(dir);
    let with_areas = std::env::var("PENT_TEST_WITH_AREAS").is_ok_and(|v| v == "1");
    TEST_NO_PID_NAMESPACE.with(|flag| flag.set(true));
    let session = StubSession::new(with_areas)?;
    let ws = session.ws.clone();
    let script = "echo $$ > \"$T/cmd\"; trap '' TERM; sh \"$T/beat.sh\" & \
             while true; do sleep 0.1; done";
    let spawned = session.spawn(script)?;
    let _files = spawned.files;
    let _child = spawned.child;
    if wait_for_file(&ws.join("beat"), std::time::Duration::from_secs(10))
        && wait_for_file(&ws.join("cmd"), std::time::Duration::from_secs(10))
    {
        std::fs::write(dir.join("ready"), ws.to_string_lossy().as_bytes())?;
    }
    // The test kills this process. The session must live until then.
    std::thread::sleep(std::time::Duration::from_secs(60));
    drop(session);
    Ok(())
}

/// `ProxyOnly` without privileges: the child makes the proxy listeners
/// in its network namespace, and the parent receives them. The child
/// reaches the proxy on 127.0.0.1:3128 and its DNS on 127.0.0.1:53, and
/// it has no route to another address.
#[test]
#[serial]
fn test_proxy_only_passes_the_listeners() -> TestResult {
    use std::io::Read as _;
    if check_available().is_err() || check_user_namespaces().is_err() {
        return Ok(());
    }
    let Some(bash) = which("bash") else {
        return Ok(()); // skip: the test uses /dev/tcp of bash
    };
    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths::default(),
        dirs.workspace.clone(),
    )
    .with_network(NetworkMode::ProxyOnly {
        proxy_addr: crate::linux_proxynet::child_proxy_addr(),
        dns_port: crate::linux_proxynet::CHILD_DNS_PORT,
    });
    // The first connection succeeds. A connection to a public address
    // fails at once (no route), so the script then writes "isolated".
    let script = "exec 3<>/dev/tcp/127.0.0.1/3128 && printf ok >&3; \
                      if (exec 4<>/dev/tcp/192.0.2.1/80) 2>/dev/null; then printf leak >&3; \
                      else printf ' isolated' >&3; fi; \
                      read -r ns < /etc/resolv.conf; \
                      [ \"$ns\" = 'nameserver 127.0.0.1' ] && printf ' resolv' >&3; \
                      [ \"$HTTPS_PROXY\" = http://127.0.0.1:3128 ] && printf ' env' >&3";
    let (mut child, listeners) = spawn_with_landlock(
        &config,
        &bash.to_string_lossy(),
        &["-c".to_string(), script.to_string()],
        &std::collections::HashMap::new(),
        &test_path_dirs(&bash),
    )
    .map_err(|e| format!("spawn failed: {e:?}"))?;
    let listeners = listeners.ok_or("no proxy listeners")?;
    assert_eq!(listeners.dns_udp.local_addr()?.to_string(), "127.0.0.1:53");
    assert_eq!(listeners.dns_tcp.local_addr()?.to_string(), "127.0.0.1:53");
    let tcp = listeners.tcp.first().ok_or("no TCP listener")?;
    assert_eq!(tcp.local_addr()?.to_string(), "127.0.0.1:3128");
    let (mut conn, _) = tcp.accept()?;
    conn.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let mut got = String::new();
    conn.read_to_string(&mut got)?;
    assert!(child.wait()?.success());
    assert_eq!(got, "ok isolated resolv env");
    Ok(())
}

// ========================================================================
// Test helpers
// ========================================================================

/// Find `name` in PATH (like `which`). Returns `None` if it is absent.
fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    })
}

/// PATH-like directories for a test binary: its directory and the
/// directory of its canonical target.
fn test_path_dirs(bin: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = bin.parent().map(Path::to_path_buf).into_iter().collect();
    if let Some(real) = std::fs::canonicalize(bin)
        .ok()
        .and_then(|r| r.parent().map(Path::to_path_buf))
    {
        v.push(real);
    }
    v.push(PathBuf::from("/usr/bin"));
    v.push(PathBuf::from("/bin"));
    v
}

/// Without `pent run -w` the workspace is not in the base: no rule
/// gives the working directory a right.
#[test]
fn a_run_with_no_workspace_gives_the_cwd_no_right() -> TestResult {
    // A directory outside each base path: a test directory below
    // `/tmp` would get the right of the temporary directory. The policy
    // keeps a rule only for a path that exists.
    let temp = tempfile::Builder::new()
        .prefix(".pent-test-ws-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
    let ws = std::fs::canonicalize(temp.path())?;
    let config = SandboxConfig::new(ws.clone(), SandboxPaths::default(), ws.clone());
    let file = ws.join("a.txt");
    let allows = |config: &SandboxConfig, needed: u64| {
        let mut policy = AccessPolicy::default();
        add_ruleset_rules(&mut policy, config, &[], &[], None);
        policy.rights(&file) & needed == needed
    };
    assert!(allows(&config, access::WRITE_FILE));
    let bare = config.with_workspace(None);
    assert!(!allows(&bare, access::READ_FILE));
    assert!(!allows(&bare, access::WRITE_FILE));
    Ok(())
}

/// The policy holds the same rights as the Landlock ruleset. Landlock
/// checks a new or a removed entry on the parent directory.
#[test]
fn access_policy_holds_the_rights_of_landlock() -> TestResult {
    let dirs = make_test_dirs();
    let config = SandboxConfig::new(
        dirs.workspace.clone(),
        SandboxPaths {
            traversal: vec!["/".to_string()],
            read: vec!["/etc".to_string()],
            execute: Vec::new(),
            read_write: Vec::new(),
        },
        dirs.workspace.clone(),
    );
    let mut policy = AccessPolicy::default();
    add_ruleset_rules(&mut policy, &config, &[], &[], None);
    let ws = std::fs::canonicalize(&dirs.workspace)?;
    let allows = |path: &Path, needed: u64| policy.rights(path) & needed == needed;
    assert!(allows(Path::new("/etc/passwd"), access::READ_FILE));
    assert!(!allows(Path::new("/etc/passwd"), access::WRITE_FILE));
    // A new file in `/etc`, and a new and a removed file in the
    // workspace.
    assert!(!allows(Path::new("/etc"), access::MAKE_REG));
    assert!(allows(&ws, access::MAKE_REG));
    assert!(allows(&ws, access::REMOVE_FILE));
    // The traversal grant on / allows a directory listing, not a read.
    assert!(allows(Path::new("/var"), access::READ_DIR));
    assert!(!allows(Path::new("/var/x"), access::READ_FILE));
    assert!(!allows(Path::new("/var/x"), access::EXECUTE));
    Ok(())
}
/// SEC-3: in a FUSE area a rule on a path that is a file at the start
/// gives only that path, as Landlock gives only the inode of the file.
/// A directory that the program puts in its place gets no rights below
/// it. A rule on a directory and a rule on a missing path (a subtree
/// that the program may make) keep their trees.
#[test]
fn a_rule_on_a_file_gives_nothing_below_its_path_in_an_area() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (file, dir, missing) = (base.join("f"), base.join("d"), base.join("m"));
    std::fs::write(&file, "")?;
    std::fs::create_dir(&dir)?;
    let policy = AccessPolicy::for_fuse()
        .with_rule(&file, access::ALL)
        .with_rule(&dir, access::ALL)
        .with_rule(&missing, access::ALL);
    // The program puts a directory where the file was.
    std::fs::remove_file(&file)?;
    std::fs::create_dir(&file)?;
    assert_eq!(policy.rights_in_area(&file, &[]), access::ALL);
    assert_eq!(policy.rights_in_area(&file.join("config"), &[]), 0);
    assert_eq!(policy.rights_in_area(&dir.join("x/y"), &[]), access::ALL);
    assert_eq!(policy.rights_in_area(&missing.join("x"), &[]), access::ALL);
    Ok(())
}
