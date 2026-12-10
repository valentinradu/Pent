//! A second thread cannot change the address after the check: not the
//! path, not the target of a link, not the family.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{
    assert_allowed, assert_ran, install_socket_rules, ready, run, Server, ALLOWED_BANNER, RAN,
    VICTIM_SECRET,
};

// ── Property 4: the address cannot change after the check ──────────────────

/// A second thread that changes the path after the supervisor read it
/// cannot change the result. The supervisor connects itself, to the
/// canonical path of the allowlist.
#[test]
fn a_second_thread_cannot_change_the_path_after_the_check() -> TestResult {
    let test = "a_second_thread_cannot_change_the_path_after_the_check";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    let victim = Server::bind(env.root.join("victim.sock"), VICTIM_SECRET)?;
    install_socket_rules(&env, &[&allowed.path])?;
    let script = format!(
        "import ctypes, socket, struct, threading\n\
         print('{RAN}', flush=True)\n\
         libc = ctypes.CDLL('libc.so.6', use_errno=True)\n\
         A = {a:?}.encode()\n\
         V = {v:?}.encode()\n\
         buf = ctypes.create_string_buffer(110)\n\
         struct.pack_into('H', buf, 0, socket.AF_UNIX)\n\
         stop = False\n\
         def flip():\n\
         \x20   while not stop:\n\
         \x20       ctypes.memmove(ctypes.byref(buf, 2), V + b'\\0', len(V) + 1)\n\
         \x20       ctypes.memmove(ctypes.byref(buf, 2), A + b'\\0', len(A) + 1)\n\
         t = threading.Thread(target=flip, daemon=True); t.start()\n\
         seen = set()\n\
         for i in range(400):\n\
         \x20   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         \x20   if libc.connect(s.fileno(), buf, 110) == 0:\n\
         \x20       s.settimeout(5)\n\
         \x20       try:\n\
         \x20           seen.add(s.recv(64).decode())\n\
         \x20       except OSError as e:\n\
         \x20           seen.add('timeout')\n\
         \x20   else:\n\
         \x20       seen.add('E%d' % ctypes.get_errno())\n\
         \x20   s.close()\n\
         stop = True\n\
         print('SEEN', sorted(seen), flush=True)\n",
        a = allowed.text(),
        v = victim.text(),
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    assert!(
        !all.contains(VICTIM_SECRET),
        "a second thread moved the connection to a socket that no rule allows:\n{all}"
    );
    assert_eq!(
        victim.reached.load(Ordering::SeqCst),
        0,
        "a connection of the child reached the victim socket:\n{all}"
    );
    Ok(())
}

/// A second thread that re-points a symbolic link after the check cannot
/// change the target. The supervisor connects to the canonical path that
/// it took from the allowlist.
#[test]
fn a_symbolic_link_cannot_change_the_target_after_the_check() -> TestResult {
    let test = "a_symbolic_link_cannot_change_the_target_after_the_check";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let real = Server::bind(env.root.join("real.sock"), ALLOWED_BANNER)?;
    let victim = Server::bind(env.root.join("victim.sock"), VICTIM_SECRET)?;
    let link = env.root.join("link.sock");
    std::os::unix::fs::symlink(&real.path, &link)?;
    // The rule names the link. The supervisor keeps its canonical form.
    install_socket_rules(&env, &[&link])?;
    // The thread of the test moves the link only after the child started
    // and after it made its first connection. Pent reads the allowlist
    // before the child runs, so a move before that point would only
    // change the allowlist, not race it.
    let ready = env.ws.join("ready");
    let stop = Arc::new(AtomicUsize::new(0));
    let mover = {
        let stop = Arc::clone(&stop);
        let (link, real, victim, ready) = (
            link.clone(),
            real.path.clone(),
            victim.path.clone(),
            ready.clone(),
        );
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(60);
            // A run that fails early never writes `ready`. The test then
            // sets `stop`, and the thread ends at once, not after 60 s.
            while !ready.exists() && stop.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            let tmp = link.with_extension("tmp");
            while stop.load(Ordering::SeqCst) == 0 {
                for target in [&victim, &real] {
                    // The race of a link: each step can fail, and the loop tries again.
                    let _ = std::fs::remove_file(&tmp);
                    if std::os::unix::fs::symlink(target, &tmp).is_ok() {
                        // The next pass of the loop tries again.
                        let _ = std::fs::rename(&tmp, &link);
                    }
                }
            }
        })
    };
    let script = format!(
        "import socket\n\
         print('{RAN}', flush=True)\n\
         def once():\n\
         \x20   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10)\n\
         \x20   try:\n\
         \x20       s.connect({l:?}); return s.recv(64).decode()\n\
         \x20   except OSError as e:\n\
         \x20       return 'E%d' % e.errno\n\
         \x20   finally:\n\
         \x20       s.close()\n\
         first = once()\n\
         print('FIRST', first, flush=True)\n\
         open({r:?}, 'w').write('y')\n\
         seen = set()\n\
         for i in range(400):\n\
         \x20   seen.add(once())\n\
         print('SEEN', sorted(seen), flush=True)\n",
        l = link.display().to_string(),
        r = ready.display().to_string(),
    );
    let out = run(&env, &script)?;
    stop.store(1, Ordering::SeqCst);
    mover.join().map_err(|_| "the mover thread failed")?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    assert!(
        !all.contains(VICTIM_SECRET),
        "a moved symbolic link sent the child to a socket that no rule allows:\n{all}"
    );
    assert_eq!(
        victim.reached.load(Ordering::SeqCst),
        0,
        "a connection of the child reached the victim socket:\n{all}"
    );
    Ok(())
}

// ── The two ways that stay open with a non-empty allowlist ─────────────────

/// A second thread that changes the address family after the supervisor
/// read it must not change the result.
///
/// It does. The supervisor answers `SECCOMP_USER_NOTIF_FLAG_CONTINUE` for
/// a family that is not `AF_UNIX`, and the kernel then reads the address
/// again. A thread that writes `AF_INET` and `AF_UNIX` in a loop moves a
/// part of the connections past the check.
/// `docs/security/linux-sandbox.md` names this way under "What stays
/// open"; no test held it until now.
#[test]
fn a_second_thread_cannot_change_the_address_family() -> TestResult {
    let test = "a_second_thread_cannot_change_the_address_family";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    let victim = Server::bind(env.root.join("victim.sock"), VICTIM_SECRET)?;
    install_socket_rules(&env, &[&allowed.path])?;
    let script = format!(
        "import ctypes, socket, struct, threading\n\
         print('{RAN}', flush=True)\n\
         libc = ctypes.CDLL('libc.so.6', use_errno=True)\n\
         V = {v:?}.encode()\n\
         buf = ctypes.create_string_buffer(110)\n\
         ctypes.memmove(ctypes.byref(buf, 2), V + b'\\0', len(V) + 1)\n\
         stop = False\n\
         def flip():\n\
         \x20   while not stop:\n\
         \x20       struct.pack_into('H', buf, 0, socket.AF_INET)\n\
         \x20       struct.pack_into('H', buf, 0, socket.AF_UNIX)\n\
         t = threading.Thread(target=flip, daemon=True); t.start()\n\
         for i in range(3000):\n\
         \x20   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         \x20   if libc.connect(s.fileno(), buf, 110) == 0:\n\
         \x20       s.settimeout(5)\n\
         \x20       try:\n\
         \x20           print('GOT', s.recv(64).decode(), flush=True)\n\
         \x20       except OSError:\n\
         \x20           pass\n\
         \x20   s.close()\n\
         stop = True\n\
         a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); a.settimeout(5)\n\
         a.connect({p:?}); print('ALLOWED', a.recv(64).decode(), flush=True)\n",
        v = victim.text(),
        p = allowed.text(),
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    assert_eq!(
        victim.reached.load(Ordering::SeqCst),
        0,
        "the family race moved a connection to a socket that no rule allows:\n{all}"
    );
    assert!(
        !all.contains(VICTIM_SECRET),
        "the family race gave the child the content of a socket that no rule allows:\n{all}"
    );
    Ok(())
}
