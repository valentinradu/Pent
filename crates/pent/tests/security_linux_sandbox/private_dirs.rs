//! The private directories of the child: the runtime directory, `/tmp`,
//! `/run` and `/dev/shm`. A workspace below `/tmp` still works.

use std::path::{Path, PathBuf};

use crate::support::{
    assert_child_ran, combined, python3, skip_without_sandbox, Harness, TestResult, PENT,
};

/// The child cannot see the content of `/run/user/<uid>` (session D-Bus,
/// the systemd user manager, rootless Docker, the SSH and GPG agents). An
/// empty tmpfs covers it.
#[test]
fn test_runtime_dir_masked() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_runtime_dir_masked") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    // SAFETY: getuid(2) has no precondition and cannot fail.
    let runtime = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
    // A host with no session (a container, a CI runner) has no runtime
    // directory: the test makes it, and removes it at the end.
    let made = !runtime.is_dir();
    if made && std::fs::create_dir_all(&runtime).is_err() {
        crate::common::e2e::skip(
            "test_runtime_dir_masked",
            "this host has no runtime directory, and the test cannot make it",
        );
        return Ok(());
    }
    // The victim: without it, an empty host directory gives `COUNT 0` also
    // when the child sees the directory of the host.
    let victim = runtime.join(format!("pent-victim-{}", std::process::id()));
    std::fs::write(&victim, "HOST_RUNTIME_DATA")?;
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport os\n\
             try:\n    print('COUNT', len(os.listdir('{}')))\n\
             except Exception as e:\n    print('COUNT 0', e)\n",
            runtime.display()
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()]);
    // The clean-up runs also when the run fails.
    let _ = std::fs::remove_file(&victim); // A failed removal leaves only a test file.
    if made {
        let _ = std::fs::remove_dir(&runtime); // The same: only the directory of the test.
    }
    let out = out?;
    assert_child_ran(&combined(&out));
    let text = combined(&out);
    assert!(
        text.contains("COUNT 0"),
        "the child saw entries in the user runtime directory:\n{text}"
    );
    Ok(())
}

/// LS-2: the child must not read or change a file under `/tmp` that a host
/// program owns and that is not in its workspace. An empty tmpfs covers
/// `/tmp` in the mount namespace of the child, so the victim file is not
/// there.
#[test]
fn test_tmp_not_shared_with_host() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    // A host file under /tmp, outside the workspace, owned by this test.
    let victim = std::env::temp_dir().join(format!("pent-victim-{}", std::process::id()));
    std::fs::write(&victim, "HOST_TMP_DATA")?;
    let script = h.script(
        "probe.sh",
        &format!(
            "echo PENT_CHILD_RAN\ncat '{v}'\necho TAMPERED > '{v}'\n",
            v = victim.display()
        ),
    )?;
    let out = h.run(&["sh", script.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    let after = std::fs::read_to_string(&victim).unwrap_or_default();
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&victim);
    let text = combined(&out);
    assert!(
        !text.contains("HOST_TMP_DATA"),
        "LS-2: the child read a host file under /tmp:\n{text}"
    );
    assert_eq!(
        after, "HOST_TMP_DATA",
        "LS-2: the child overwrote a host file under /tmp"
    );
    Ok(())
}

/// The child must not see the control sockets of the host daemons under
/// `/run`. An empty tmpfs covers `/run`, and pent binds back only the system
/// paths that a program needs.
#[test]
fn test_run_not_shared_with_host() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_run_not_shared_with_host") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    // The entries of /run that pent binds back. Everything else of the host
    // must be absent.
    let kept = [
        "current-system",
        "booted-system",
        "wrappers",
        "opengl-driver",
        "opengl-driver-32",
        "user",
    ];
    // An entry that is not kept may hold only the resolver of pent: when
    // `/etc/resolv.conf` is a link into `/run` (systemd-resolved), the
    // child makes its target in the tmpfs (NET-5). The probe prints each
    // file below such an entry, and the target of the resolver.
    let probe = h.script(
        "c.py",
        &format!(
            "print('PENT_CHILD_RAN')\nimport os\n\
             kept = {kept:?}\n\
             top = sorted(os.listdir('/run'))\n\
             print('RUN', ' '.join(top))\n\
             files = [os.path.join(d, f) for t in top if t not in kept\n\
             \x20        for d, _, fs in os.walk('/run/' + t) for f in fs]\n\
             print('FILES', ' '.join(files))\n\
             print('RESOLV', os.path.realpath('/etc/resolv.conf'))\n"
        ),
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    assert_child_ran(&combined(&out));
    let text = combined(&out);
    let field = |name: &str| -> Result<String, String> {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::to_string)
            .ok_or_else(|| format!("the child did not print {name}:\n{text}"))
    };
    let resolver = field("RESOLV ")?;
    for file in field("FILES")?.split_whitespace() {
        assert_eq!(
            file, resolver,
            "the child saw a host file below /run:\n{text}"
        );
    }
    for entry in field("RUN ")?.split_whitespace() {
        let only_resolver = resolver.starts_with(&format!("/run/{entry}/"));
        assert!(
            kept.contains(&entry) || only_resolver,
            "the child saw the host entry /run/{entry}:\n{text}"
        );
    }
    Ok(())
}

/// A workspace under `/tmp` still works: pent binds it back into the private
/// tmpfs. A user can keep a scratch workspace there.
#[test]
fn test_workspace_under_tmp_still_works() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let h = Harness::new("sh")?;
    let ws = std::env::temp_dir().join(format!("pent-ws-{}", std::process::id()));
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&ws);
    std::fs::create_dir_all(&ws)?;
    std::fs::write(ws.join("input"), "WORKSPACE_DATA")?;
    let mut cmd = h.command(&[
        PENT,
        "run",
        "-w",
        "--",
        "sh",
        "-c",
        "cat input; echo OUT > output",
    ]);
    cmd.current_dir(&ws);
    let out = cmd.output()?;
    let written = std::fs::read_to_string(ws.join("output")).unwrap_or_default();
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&ws);
    let text = combined(&out);
    assert!(
        text.contains("WORKSPACE_DATA"),
        "the child could not read its workspace under /tmp:\n{text}"
    );
    assert_eq!(
        written, "OUT\n",
        "the write of the child did not reach the workspace under /tmp"
    );
    Ok(())
}

/// LS-4: `/dev/shm` is an empty private tmpfs. The child does not see the
/// shared memory of the host, it can write its own, and its files do not
/// reach the host.
#[test]
fn test_dev_shm_is_private() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    if !Path::new("/dev/shm").is_dir() {
        crate::common::e2e::skip("test_dev_shm_is_private", "this host has no /dev/shm");
        return Ok(());
    }
    let h = Harness::new("sh")?;
    let pid = std::process::id();
    let victim = PathBuf::from(format!("/dev/shm/pent-victim-{pid}"));
    let made = PathBuf::from(format!("/dev/shm/pent-child-{pid}"));
    std::fs::write(&victim, "HOST_SHM_DATA")?;
    let script = h.script(
        "probe.sh",
        &format!(
            "echo PENT_CHILD_RAN\ncat '{v}'\necho TAMPERED > '{v}'\n\
             echo CHILD > '{m}' && cat '{m}' && echo SHM_WRITE_OK\n",
            v = victim.display(),
            m = made.display()
        ),
    )?;
    let out = h.run(&["sh", script.to_str().unwrap()])?;
    let after = std::fs::read_to_string(&victim).unwrap_or_default();
    let leaked = made.exists();
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&victim);
    let _ = std::fs::remove_file(&made);
    let text = combined(&out);
    assert_child_ran(&text);
    assert!(
        text.contains("SHM_WRITE_OK"),
        "LS-4: the child cannot write in /dev/shm:\n{text}"
    );
    assert!(
        !text.contains("HOST_SHM_DATA"),
        "LS-4: the child read a host file in /dev/shm:\n{text}"
    );
    assert_eq!(
        after, "HOST_SHM_DATA",
        "LS-4: the child changed a host file"
    );
    assert!(
        !leaked,
        "LS-4: a file of the child reached /dev/shm of the host"
    );
    Ok(())
}

/// The Python `multiprocessing` module works: it needs a POSIX semaphore
/// in `/dev/shm` and the CPU files below `/sys`.
#[test]
fn test_python_multiprocessing_works() -> TestResult {
    if skip_without_sandbox() {
        return Ok(());
    }
    let Some(py) = python3("test_python_multiprocessing_works") else {
        return Ok(());
    };
    let h = Harness::new("python3")?;
    let probe = h.script(
        "mp.py",
        "import multiprocessing as mp, os\n\
         def sq(x):\n    return x * x\n\
         if __name__ == '__main__':\n\
         \x20   print('PENT_CHILD_RAN')\n\
         \x20   lock = mp.Lock()\n\
         \x20   with mp.Pool(2) as pool:\n\
         \x20       print('POOL', pool.map(sq, [1, 2, 3]))\n\
         \x20   with mp.get_context('forkserver').Pool(2) as pool:\n\
         \x20       print('FORKSERVER', pool.map(sq, [1, 2, 3]))\n\
         \x20   print('CPUS', os.cpu_count())\n",
    )?;
    let out = h.run(&[py.to_str().unwrap(), "-I", probe.to_str().unwrap()])?;
    let text = combined(&out);
    assert_child_ran(&text);
    assert!(
        text.contains("POOL [1, 4, 9]"),
        "multiprocessing fails in the sandbox:\n{text}"
    );
    // The default of Python 3.14: the workers come from a server behind a
    // Unix socket in the private /tmp.
    assert!(
        text.contains("FORKSERVER [1, 4, 9]"),
        "the forkserver of multiprocessing fails in the sandbox:\n{text}"
    );
    assert!(
        !text.contains("CPUS None"),
        "the child cannot count the CPUs:\n{text}"
    );
    Ok(())
}
