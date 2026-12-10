//! The child cannot undo a mount, also in a nested user namespace.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_absent, assert_allowed, assert_ran, host_tmp, ready, RAN};

// ── Property 4: the child cannot undo a mount ───────────────────────────────

/// The child cannot undo a mount: no `umount`, no lazy `umount`, no new
/// mount namespace, no new mount, and no `pivot_root`.
#[test]
fn the_child_cannot_undo_a_mount() -> TestResult {
    let test = "the_child_cannot_undo_a_mount";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let victim = host_tmp("umount-victim");
    std::fs::write(&victim, "PENT_HOST_TMP_SECRET")?;
    let allowed = env.ws.join("allowed.txt");
    std::fs::write(&allowed, "PENT_ALLOWED_DATA")?;
    let script = format!(
        "import ctypes, os\n\
         print('{RAN}')\n\
         print(open('allowed.txt').read())\n\
         libc = ctypes.CDLL('libc.so.6', use_errno=True)\n\
         MNT_DETACH = 2\n\
         CLONE_NEWNS = 0x00020000\n\
         CLONE_NEWUSER = 0x10000000\n\
         print('UMOUNT', libc.umount2(b'/tmp', 0), ctypes.get_errno())\n\
         print('LAZY', libc.umount2(b'/tmp', MNT_DETACH), ctypes.get_errno())\n\
         print('UNSHARE_NS', libc.unshare(CLONE_NEWNS), ctypes.get_errno())\n\
         print('MOUNT', libc.mount(b'none', b'/tmp', b'tmpfs', 0, None), ctypes.get_errno())\n\
         print('PIVOT', libc.syscall(155, b'/', b'/'), ctypes.get_errno())\n\
         try:\n\
         \x20   print('AFTER', open({v:?}).read())\n\
         except OSError as e:\n\
         \x20   print('AFTER ERR', e.errno)\n",
        v = victim.display().to_string()
    );
    let out = env.pent(&[
        "run", "-w", "--key", "python3", "--", "python3", "-I", "-c", &script,
    ])?;
    let all = assert_ran(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&victim);
    assert_allowed(&all, "PENT_ALLOWED_DATA", "a read in the workspace");
    for (tag, what) in [
        ("UMOUNT -1", "the child unmounted the private /tmp"),
        ("LAZY -1", "the child detached the private /tmp"),
        ("UNSHARE_NS -1", "the child made a new mount namespace"),
        ("MOUNT -1", "the child made a new mount"),
        ("PIVOT -1", "the child changed its root"),
    ] {
        assert!(all.contains(tag), "{what}:\n{all}");
    }
    assert_absent(
        &all,
        "PENT_HOST_TMP_SECRET",
        "the child reached the host /tmp after it tried to undo the mounts",
    );
    Ok(())
}

/// A nested user namespace does not remove the private directories. The
/// child gets capabilities only over its own new namespace, and the
/// mounts of the sandbox stay locked.
#[test]
fn a_nested_user_namespace_does_not_remove_the_private_directories() -> TestResult {
    let test = "a_nested_user_namespace_does_not_remove_the_private_directories";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let victim = host_tmp("nested-victim");
    std::fs::write(&victim, "PENT_HOST_TMP_SECRET")?;
    std::fs::write(env.ws.join("allowed.txt"), "PENT_ALLOWED_DATA")?;
    // `unshare` without a privilege: a new user namespace and a new mount
    // namespace. Then try each way to bring the host `/tmp` back.
    let script = format!(
        "import ctypes, os, sys\n\
         print('{RAN}')\n\
         print(open('allowed.txt').read())\n\
         libc = ctypes.CDLL('libc.so.6', use_errno=True)\n\
         rc = libc.unshare(0x10000000 | 0x00020000)\n\
         print('NESTED', rc, ctypes.get_errno())\n\
         if rc == 0:\n\
         \x20   open('/proc/self/setgroups','w').write('deny')\n\
         \x20   open('/proc/self/uid_map','w').write('0 %d 1' % os.getuid())\n\
         \x20   print('UMOUNT', libc.umount2(b'/tmp', 0), ctypes.get_errno())\n\
         \x20   print('LAZY', libc.umount2(b'/tmp', 2), ctypes.get_errno())\n\
         \x20   os.makedirs('/tmp/esc', exist_ok=True)\n\
         \x20   print('BIND', libc.mount(b'/', b'/tmp/esc', None, 4096, None), ctypes.get_errno())\n\
         \x20   try:\n\
         \x20       print('ESC', open('/tmp/esc' + {v:?}).read())\n\
         \x20   except OSError as e:\n\
         \x20       print('ESC ERR', e.errno)\n\
         try:\n\
         \x20   print('AFTER', open({v:?}).read())\n\
         except OSError as e:\n\
         \x20   print('AFTER ERR', e.errno)\n",
        v = victim.display().to_string()
    );
    let out = env.pent(&[
        "run", "-w", "--key", "python3", "--", "python3", "-I", "-c", &script,
    ])?;
    let all = assert_ran(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&victim);
    assert_allowed(&all, "PENT_ALLOWED_DATA", "a read in the workspace");
    assert_absent(
        &all,
        "PENT_HOST_TMP_SECRET",
        "a nested user namespace brought the host /tmp back",
    );
    Ok(())
}
