//! The tests of the Landlock rules, of the base and of the FUSE areas.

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
