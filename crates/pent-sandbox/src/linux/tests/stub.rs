//! The tests of the stub of a session with no PID namespace, with real
//! sandboxes.

use super::*;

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
        crate::test_support::skip("no Landlock or no user namespaces");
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
        crate::test_support::skip("no Landlock or no user namespaces");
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
        crate::test_support::skip("no Landlock or no user namespaces");
        return Ok(());
    }
    if proc_isolation() == ProcIsolation::Private {
        for with_areas in [false, true] {
            end_request_run(with_areas)?;
        }
    } else {
        crate::test_support::limit("no PID namespace here; only the case without one runs");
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
        crate::test_support::skip("no Landlock or no user namespaces");
        return Ok(());
    }
    for with_areas in [false, true] {
        let tmp = tempfile::tempdir()?;
        let dir = std::fs::canonicalize(tmp.path())?;
        let mut pent = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "linux::tests::stub::helper_stub_for_the_parent_death_test",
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
