//! With an empty allowlist, the child keeps the `AF_UNIX` family for its
//! own use, and each path gets `EACCES`.

use std::sync::atomic::Ordering;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_ran, ready, run, Server, RAN, VICTIM_SECRET};

// ── Property 5: the empty allowlist ────────────────────────────────────────

/// With no rule file (an empty allowlist) the child still makes a socket of the
/// `AF_UNIX` family, for its own use. `socketpair(2)` works, and each
/// path that no rule allows gets `EACCES` (NET-4 in
/// `docs/security/network.md`).
#[test]
fn an_empty_allowlist_keeps_the_family_and_refuses_each_path() -> TestResult {
    let test = "an_empty_allowlist_keeps_the_family_and_refuses_each_path";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let victim = Server::bind(env.root.join("victim.sock"), VICTIM_SECRET)?;
    let script = format!(
        "import socket\n\
         print('{RAN}')\n\
         try:\n\
         \x20   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); print('SOCKET OK')\n\
         except OSError as e:\n\
         \x20   print('SOCKET ERR', e.errno)\n\
         a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         a.sendall(b'PENT_PAIR')\n\
         print('PAIR', b.recv(16).decode())\n\
         socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n\
         print('INET OK')\n\
         s.settimeout(5)\n\
         try:\n\
         \x20   s.connect({v:?}); print('VICTIM', s.recv(64).decode())\n\
         except OSError as e:\n\
         \x20   print('VICTIM ERR', e.errno)\n",
        v = victim.text(),
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert!(
        all.contains("PAIR PENT_PAIR"),
        "socketpair(2) does not work any more, so the test proves nothing:\n{all}"
    );
    assert!(
        all.contains("INET OK"),
        "the filter also refuses AF_INET, so the test proves nothing:\n{all}"
    );
    assert!(
        all.contains("SOCKET OK"),
        "the child must make a socket of the Unix family for its own use:\n{all}"
    );
    assert!(
        all.contains(&format!("VICTIM ERR {}", libc::EACCES)),
        "a path that no rule allows must get EACCES:\n{all}"
    );
    assert_eq!(
        victim.reached.load(Ordering::SeqCst),
        0,
        "a connection of the child reached the socket:\n{all}"
    );
    Ok(())
}
