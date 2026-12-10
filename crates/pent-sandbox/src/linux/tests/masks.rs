//! The tests of the masks: the sockets of the host, the runtime
//! directories and `/etc/machine-id`.

use super::*;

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
        crate::test_support::skip("this host has no machine-id or no private tmpfs");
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
