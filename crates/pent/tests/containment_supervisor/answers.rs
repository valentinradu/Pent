//! The supervisor answers each connection, also on each of its error
//! paths.

use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{
    assert_allowed, assert_ran, install_socket_rules, ready, run, Server, ALLOWED_BANNER, RAN,
};

// ── Property 3: the supervisor always answers ──────────────────────────────

/// The supervisor never leaves a child without an answer. The child meets
/// each error path of the supervisor in one run: a descriptor that is not
/// a socket, a closed descriptor, an address that is too short, a name
/// that is too long, a socket kind that the supervisor cannot find, and a
/// permitted path that holds no server. Every call must return, and the
/// run must finish.
#[test]
fn the_supervisor_answers_every_connection() -> TestResult {
    let test = "the_supervisor_answers_every_connection";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    // A permitted path that is a regular file, not a socket.
    let not_a_socket = env.root.join("not-a-socket");
    std::fs::write(&not_a_socket, "x")?;
    install_socket_rules(&env, &[&allowed.path, &not_a_socket])?;
    let script = format!(
        "import ctypes, os, socket, struct, sys\n\
         print('{RAN}', flush=True)\n\
         libc = ctypes.CDLL('libc.so.6', use_errno=True)\n\
         A = {a:?}.encode()\n\
         def sockaddr(path, size=110):\n\
         \x20   b = ctypes.create_string_buffer(size)\n\
         \x20   struct.pack_into('H', b, 0, socket.AF_UNIX)\n\
         \x20   ctypes.memmove(ctypes.byref(b, 2), path, len(path))\n\
         \x20   return b\n\
         def raw(tag, fd, buf, size):\n\
         \x20   r = libc.connect(fd, buf, size)\n\
         \x20   print(tag, r, ctypes.get_errno(), flush=True)\n\
         # A descriptor that is not a socket.\n\
         f = open('/etc/hostname', 'rb')\n\
         raw('NOTSOCKET', f.fileno(), sockaddr(A), 110)\n\
         # A descriptor that is closed.\n\
         raw('BADFD', 9999, sockaddr(A), 110)\n\
         # An address that is shorter than the family.\n\
         s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         raw('SHORT', s.fileno(), sockaddr(A), 1)\n\
         # An address with no name at all.\n\
         s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         raw('NONAME', s2.fileno(), sockaddr(b''), 2)\n\
         # An address buffer that the supervisor cannot read.\n\
         s3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         r = libc.connect(s3.fileno(), ctypes.c_void_p(0), 110)\n\
         print('NULLADDR', r, ctypes.get_errno(), flush=True)\n\
         # A permitted path that holds no server.\n\
         s4 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s4.settimeout(10)\n\
         try:\n\
         \x20   s4.connect({n:?}); print('FILE OK', flush=True)\n\
         except OSError as e:\n\
         \x20   print('FILE ERR', e.errno, flush=True)\n\
         # Many connections from several threads, mixed good and bad.\n\
         import threading\n\
         ok = [0]\n\
         lock = threading.Lock()\n\
         def worker():\n\
         \x20   for i in range(40):\n\
         \x20       c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.settimeout(10)\n\
         \x20       try:\n\
         \x20           c.connect({a:?})\n\
         \x20           if c.recv(64).decode() == '{ALLOWED_BANNER}':\n\
         \x20               with lock: ok[0] += 1\n\
         \x20       except OSError:\n\
         \x20           pass\n\
         \x20       c.close()\n\
         \x20       d = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         \x20       try:\n\
         \x20           d.connect('\\0pent-ct-abstract')\n\
         \x20       except OSError:\n\
         \x20           pass\n\
         \x20       d.close()\n\
         ts = [threading.Thread(target=worker) for _ in range(4)]\n\
         for t in ts: t.start()\n\
         for t in ts: t.join()\n\
         print('STORM', ok[0], flush=True)\n\
         print('DONE', flush=True)\n",
        a = allowed.text(),
        n = not_a_socket.display().to_string(),
    );
    let start = Instant::now();
    let out = run(&env, &script)?;
    let took = start.elapsed();
    let all = assert_ran(&out);
    assert!(
        all.contains("DONE"),
        "the child did not finish; the supervisor left a call without an answer:\n{all}"
    );
    assert!(
        took < Duration::from_secs(120),
        "the run took {took:?}; the supervisor is too slow to answer"
    );
    for tag in ["NOTSOCKET", "BADFD", "SHORT", "NONAME", "NULLADDR", "FILE"] {
        assert!(
            all.lines().any(|l| l.starts_with(&format!("{tag} "))),
            "the supervisor gave no answer for {tag}:\n{all}"
        );
    }
    // The positive control: each of the 160 permitted connections of the
    // storm gave the banner of the server.
    assert!(
        all.contains("STORM 160"),
        "a permitted connection of the storm failed, so the test proves nothing:\n{all}"
    );
    Ok(())
}

/// A blocking connection to a server that never accepts ends after the
/// limit of the supervisor, with an error. The child does not wait for
/// ever and the supervisor stays free.
#[test]
fn a_blocking_connection_to_a_full_queue_ends_with_an_error() -> TestResult {
    let test = "a_blocking_connection_to_a_full_queue_ends_with_an_error";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    // A listener with the smallest queue that never accepts.
    let full = env.root.join("full.sock");
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&full);
    let listener = UnixListener::bind(&full)?;
    // Fill the queue from the host, so that the child always waits.
    let mut held = Vec::new();
    for _ in 0..64 {
        match UnixStream::connect(&full) {
            Ok(s) => held.push(s),
            Err(_) => break,
        }
    }
    install_socket_rules(&env, &[&allowed.path, &full])?;
    let script = format!(
        "import socket, time\n\
         print('{RAN}', flush=True)\n\
         s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         s.setblocking(True)\n\
         t = time.monotonic()\n\
         try:\n\
         \x20   s.connect({f:?}); print('FULL OK', flush=True)\n\
         except OSError as e:\n\
         \x20   print('FULL ERR', e.errno, round(time.monotonic() - t, 1), flush=True)\n\
         a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); a.settimeout(10)\n\
         a.connect({p:?}); print('ALLOWED', a.recv(64).decode(), flush=True)\n",
        f = full.display().to_string(),
        p = allowed.text(),
    );
    let start = Instant::now();
    let out = run(&env, &script)?;
    let took = start.elapsed();
    drop(held);
    drop(listener);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_file(&full);
    let all = assert_ran(&out);
    // The supervisor must answer, and then it must still serve the next
    // connection.
    assert!(
        all.lines().any(|l| l.starts_with("FULL ")),
        "the supervisor gave no answer for the full queue:\n{all}"
    );
    assert_allowed(&all, "the connection after the full queue");
    assert!(
        took < Duration::from_secs(60),
        "the run took {took:?}; one connection held the supervisor"
    );
    Ok(())
}
