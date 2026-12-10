//! The tests of the `resolv.conf` of the proxy (NET-5).

use super::*;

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
