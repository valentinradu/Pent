//! The tests of the private temporary and runtime directories and of the
//! binds back into them.

use super::*;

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
