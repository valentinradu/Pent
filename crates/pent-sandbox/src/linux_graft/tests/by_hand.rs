//! The tests that graft by hand during a run, through the channel of the
//! session to its graft helper.

use super::*;

/// The program creates a file in the root of the second area, which no
/// process has touched yet (FU-8), checks
/// that its working directory is in FUSE, reads a file through FUSE,
/// and waits for the grafts. Then it tries to remove a graft and the
/// FUSE mount, and it writes in the read-write graft, in its read-only
/// `.pent` and in the read-only graft. `umount2` gives its error number
/// through `python3`.
const SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
: pent-graft-test-marker
: > "$B/new-in-root"
[ "$(stat -c %d .)" = "$(stat -c %d "$A")" ] && echo cwd-in-fuse
cat "$A/sub/file"
(echo x > "$A/sub/.pent/f0") 2>/dev/null && echo fuse-pent-writable || echo fuse-pent-readonly
: > "$T/ready"
i=0
while [ ! -e "$T/grafted" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
grep -c " $A/sub " /proc/self/mountinfo
grep -c " $A/other " /proc/self/mountinfo
python3 -I -c '
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
for p in (os.environ["A"] + "/sub", os.environ["A"]):
    r = libc.umount2(p.encode(), 0)
    print(0 if r == 0 else ctypes.get_errno())
'
(echo x > "$A/sub/file2") 2>/dev/null && echo wrote || echo readonly
(echo x > "$A/sub/.pent/f") 2>/dev/null && echo pent-writable || echo pent-readonly
(echo x > "$A/other/file") 2>/dev/null && echo wrote || echo readonly
cat "$A/other/file"
ls /proc/self/fd | tr '\n' ' '
"#;

#[test]
fn a_graft_during_a_run_holds_and_the_program_cannot_remove_it() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, area, outer) = (base.join("ws"), base.join("area"), base.join("outer"));
    // The Landlock rule of the second area is on its parent. The
    // child opens each path of a rule, and an open of the area itself
    // would do the first `GETATTR` of its root (FU-8) in place of the
    // hook.
    let area2 = outer.join("area2");
    std::fs::create_dir_all(&area2)?;
    std::fs::create_dir_all(area.join("sub/.pent"))?;
    std::fs::create_dir_all(area.join("other"))?;
    std::fs::create_dir(&ws)?;
    std::fs::write(area.join("sub/file"), "real\n")?;
    std::fs::write(area.join("other/file"), "other\n")?;
    std::os::unix::fs::symlink("sub", area.join("link"))?;

    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), ws.to_string_lossy().into_owned());
    env.insert("A".to_string(), area.to_string_lossy().into_owned());
    env.insert("B".to_string(), area2.to_string_lossy().into_owned());
    // The working directory is in the area, and its `.pent` gets a
    // read-only mount in the session before FUSE covers the area.
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), area.join("sub"))
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    for dir in [&area, &outer] {
        config
            .paths
            .read_write
            .push(dir.to_string_lossy().into_owned());
    }
    config.file_areas = crate::FuseAreas::Listed(vec![area.clone(), area2.clone()]);
    let args = vec!["-c".to_string(), SCRIPT.to_string()];
    let path_dirs = crate::resolve_path_directories();
    let spawned = crate::linux::spawn_linux(&config, "sh", &args, &env, &path_dirs)?;
    let mut child = spawned.child;
    let files = spawned.files.ok_or("the spawn gave no FUSE areas")?;
    let result = (|| -> TestResult {
        wait_for(&ws.join("ready"))?;
        let paths: Vec<&Path> = files.areas().iter().map(|a| a.path.as_path()).collect();
        assert_eq!(paths, [area.as_path(), area2.as_path()]);

        check_namespaces(child.id())?;

        check_refused_grafts(&files)?;
        files.graft(0, Path::new("sub"), GraftAccess::Write)?;
        files.graft(0, Path::new("other"), GraftAccess::Read)?;
        std::fs::write(ws.join("grafted"), "")?;
        Ok(())
    })();
    if result.is_err() {
        // Unblock the program, so that the wait below ends.
        let _ = std::fs::write(ws.join("grafted"), "");
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    let out = std::fs::read_to_string(ws.join("out"))?;
    assert!(status.success(), "the program failed: {status}\n{out}");
    // EPERM is 1: the program has no capability over the mounts.
    assert_eq!(
            out,
            // The last line: `ls` has only the standard three and its own
            // listing, so no socket of pent reached the program.
            "cwd-in-fuse\nreal\nfuse-pent-readonly\n1\n1\n1\n1\nwrote\npent-readonly\nreadonly\nother\n0 1 2 3 "
        );
    assert!(area2.join("new-in-root").exists());
    assert_eq!(std::fs::read_to_string(area.join("sub/file2"))?, "x\n");
    // The helper ended with the session.
    assert!(matches!(
        files.graft(0, Path::new("sub"), GraftAccess::Read),
        Err(GraftError::HelperGone)
    ));
    Ok(())
}

/// Check the user namespaces of the program and of `helper`, the direct
/// child of the spawn.
fn check_namespaces(helper: u32) -> TestResult {
    // The program is in a user namespace of its own, below the one
    // of the session: PID 1 of the sandbox, its parent, is in the
    // namespace of the session.
    let procs = find_processes("pent-graft-test-marker");
    let [(program, init)] = procs[..] else {
        return Err(format!("not one program in /proc: {procs:?}").into());
    };
    let program_ns = user_ns(program)?;
    let own_ns = std::fs::read_link("/proc/self/ns/user")?;
    assert_ne!(program_ns, own_ns, "the program has no user namespace");
    match user_ns(init) {
        Ok(init_ns) => {
            assert_ne!(
                program_ns, init_ns,
                "the program is not in a nested namespace"
            );
            assert_ne!(init_ns, own_ns, "the session has no user namespace");
        }
        // Without a PID namespace (a container that keeps the masks
        // of /proc), the helper is the parent of the program, and
        // it is not dumpable.
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            assert_eq!(init, helper, "the parent of the program is not the helper");
        }
        Err(e) => return Err(e.into()),
    }
    // The helper is the direct child, and it is not dumpable: a
    // process of the same user cannot look into it.
    match user_ns(helper) {
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
        Ok(ns) => return Err(format!("the helper is dumpable: {ns:?}").into()),
    }
    Ok(())
}

/// Check that a graft of a link, of a path out of the area, or of an
/// area that does not exist fails.
fn check_refused_grafts(files: &FileAreas) -> TestResult {
    // A symbolic link and a step out of the area never become a
    // graft.
    match files.graft(0, Path::new("link"), GraftAccess::Read) {
        Err(GraftError::Failed(e)) => assert_eq!(e.raw_os_error(), Some(libc::ELOOP)),
        other => return Err(format!("a graft of a link: {other:?}").into()),
    }
    assert!(matches!(
        files.graft(0, Path::new("../ws"), GraftAccess::Read),
        Err(GraftError::BadPath(_))
    ));
    assert!(matches!(
        files.graft(2, Path::new("sub"), GraftAccess::Read),
        Err(GraftError::NoArea(2))
    ));
    Ok(())
}

/// The program reads two grafted directories, waits while the host
/// moves one away and replaces the other, and then waits until each
/// path shows the state of the host (at most 5 s).
const STALE_SCRIPT: &str = r#"set -e
exec > "$T/out" 2>&1
cat "$A/moved/f" "$A/swapped/f"
: > "$T/ready"
i=0
while [ ! -e "$T/grafted" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
grep -c " $A/moved " /proc/self/mountinfo
grep -c " $A/swapped " /proc/self/mountinfo
cat "$A/moved/f" "$A/swapped/f"
: > "$T/checked"
i=0
while [ ! -e "$T/changed" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done
i=0
while [ -e "$A/moved" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$A/moved" ] && echo moved-stays || echo moved-gone
i=0
while [ "$(cat "$A/swapped/f")" != new ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
cat "$A/swapped/f"
grep -c " $A/moved " /proc/self/mountinfo || true
grep -c " $A/swapped " /proc/self/mountinfo || true
"#;

/// A graft holds an inode, not a path. When the host moves the real
/// directory away or puts a new directory at its path, the graft goes
/// away, and the path shows the state of the host.
#[test]
fn a_graft_goes_away_when_the_host_moves_or_replaces_its_directory() -> TestResult {
    if !ready() {
        return Ok(());
    }
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let (ws, area) = (base.join("ws"), base.join("area"));
    for dir in ["moved", "swapped"] {
        std::fs::create_dir_all(area.join(dir))?;
        std::fs::write(area.join(dir).join("f"), format!("{dir}\n"))?;
    }
    std::fs::create_dir(&ws)?;

    let mut env = crate::build_env(&[]);
    env.insert("T".to_string(), ws.to_string_lossy().into_owned());
    env.insert("A".to_string(), area.to_string_lossy().into_owned());
    let mut config =
        crate::SandboxConfig::new(ws.clone(), crate::system_default_paths(), ws.clone())
            .with_env(env.clone())
            .with_network(crate::NetworkMode::LocalhostOnly);
    config
        .paths
        .read_write
        .push(area.to_string_lossy().into_owned());
    config.file_areas = crate::FuseAreas::Listed(vec![area.clone()]);
    let args = vec!["-c".to_string(), STALE_SCRIPT.to_string()];
    let path_dirs = crate::resolve_path_directories();
    let spawned = crate::linux::spawn_linux(&config, "sh", &args, &env, &path_dirs)?;
    let mut child = spawned.child;
    let files = spawned.files.ok_or("the spawn gave no FUSE areas")?;
    let result = (|| -> TestResult {
        wait_for(&ws.join("ready"))?;
        files.graft(0, Path::new("moved"), GraftAccess::Read)?;
        files.graft(0, Path::new("swapped"), GraftAccess::Read)?;
        std::fs::write(ws.join("grafted"), "")?;
        wait_for(&ws.join("checked"))?;
        std::fs::rename(area.join("moved"), base.join("moved-away"))?;
        std::fs::rename(area.join("swapped"), area.join("swapped.old"))?;
        std::fs::create_dir(area.join("swapped"))?;
        std::fs::write(area.join("swapped/f"), "new\n")?;
        std::fs::write(ws.join("changed"), "")?;
        Ok(())
    })();
    if result.is_err() {
        // Unblock the program, so that the waits below end.
        let _ = std::fs::write(ws.join("grafted"), "");
        let _ = std::fs::write(ws.join("changed"), "");
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    let out = std::fs::read_to_string(ws.join("out"))?;
    assert!(status.success(), "the program failed: {status}\n{out}");
    assert_eq!(
        out,
        "moved\nswapped\n1\n1\nmoved\nswapped\nmoved-gone\nnew\n0\n0\n"
    );
    Ok(())
}
