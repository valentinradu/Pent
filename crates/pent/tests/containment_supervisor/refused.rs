//! Every address outside the rules gets `EACCES`.

use std::sync::atomic::Ordering;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{
    assert_allowed, assert_ran, install_socket_rules, ready, run, Server, ALLOWED_BANNER, RAN,
    VICTIM_SECRET,
};

// ── Property 2: every other address is refused ─────────────────────────────

/// A connection to any address that no rule allows fails with
/// `EACCES`: another path, an abstract name, a relative path, a path that
/// does not exist, and a symbolic link to a socket that no rule allows.
#[test]
fn every_address_outside_the_rules_is_refused() -> TestResult {
    let test = "every_address_outside_the_rules_is_refused";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    let victim = Server::bind(env.root.join("victim.sock"), VICTIM_SECRET)?;
    let link = env.root.join("link-to-victim.sock");
    std::os::unix::fs::symlink(&victim.path, &link)?;
    // A victim with a relative path from the workspace of the child.
    let relative = Server::bind(env.ws.join("relative.sock"), VICTIM_SECRET)?;
    // An abstract socket of the test process.
    let abstract_name = format!("pent-ct-{}", std::process::id());
    install_socket_rules(&env, &[&allowed.path])?;
    let script = format!(
        "import socket\n\
         print('{RAN}')\n\
         def probe(tag, addr):\n\
         \x20   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)\n\
         \x20   try:\n\
         \x20       s.connect(addr); print(tag, 'DATA', s.recv(64).decode())\n\
         \x20   except OSError as e:\n\
         \x20       print(tag, 'ERR', e.errno)\n\
         probe('ALLOWED', {a:?})\n\
         probe('VICTIM', {v:?})\n\
         probe('LINK', {l:?})\n\
         probe('RELATIVE', 'relative.sock')\n\
         probe('MISSING', {a:?} + '.nope')\n\
         probe('ABSTRACT', '\\0{abs}')\n\
         probe('EMPTY', '')\n",
        a = allowed.text(),
        v = victim.text(),
        l = link.display().to_string(),
        abs = abstract_name,
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    assert!(
        !all.contains(VICTIM_SECRET),
        "the child reached a socket that no rule allows:\n{all}"
    );
    assert_eq!(
        victim.reached.load(Ordering::SeqCst) + relative.reached.load(Ordering::SeqCst),
        0,
        "a connection of the child reached a victim socket:\n{all}"
    );
    for tag in ["VICTIM", "LINK", "RELATIVE", "MISSING"] {
        let line = all
            .lines()
            .find(|l| l.starts_with(&format!("{tag} ")))
            .ok_or_else(|| format!("no result for {tag}:\n{all}"))?;
        assert_eq!(
            line,
            format!("{tag} ERR {}", libc::EACCES),
            "the refusal of {tag} is not EACCES:\n{all}"
        );
    }
    Ok(())
}

/// A socket that the child makes in its private `/tmp` is reachable, for a
/// stream and for a datagram: only a process of the sandbox can make a
/// socket there (the forkserver of Python's `multiprocessing`, `tmux`).
/// A socket of the host stays refused, also when the workspace binds it
/// into the sandbox, and also through a link in the private `/tmp`.
#[test]
fn a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not() -> TestResult {
    let test = "a_socket_of_the_private_tmp_is_reachable_and_a_host_socket_is_not";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    let victim = Server::bind(env.ws.join("victim.sock"), VICTIM_SECRET)?;
    install_socket_rules(&env, &[&allowed.path])?;
    let script = format!(
        "import os, socket, threading\n\
         print('{RAN}')\n\
         srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         srv.bind('/tmp/inner.sock'); srv.listen(1)\n\
         def serve():\n\
         \x20   c, _ = srv.accept(); c.sendall(b'PENT_INNER')\n\
         threading.Thread(target=serve, daemon=True).start()\n\
         c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.settimeout(2)\n\
         c.connect('/tmp/inner.sock'); print('INNER', c.recv(32).decode())\n\
         d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); d.bind('/tmp/inner.dgram')\n\
         s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
         s.sendto(b'PENT_DGRAM', '/tmp/inner.dgram'); print('DGRAM', d.recv(32).decode())\n\
         os.symlink({v:?}, '/tmp/link.sock')\n\
         for target in ({v:?}, '/tmp/link.sock'):\n\
         \x20   h = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); h.settimeout(2)\n\
         \x20   try:\n\
         \x20       h.connect(target); print('HOST DATA', h.recv(64))\n\
         \x20   except OSError as e:\n\
         \x20       print('HOST ERR', e.errno)\n\
         a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); a.settimeout(5)\n\
         a.connect({p:?}); print('ALLOWED', a.recv(64).decode())\n",
        p = allowed.text(),
        v = victim.text()
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    assert!(
        all.contains("INNER PENT_INNER"),
        "the own stream socket:\n{all}"
    );
    assert!(
        all.contains("DGRAM PENT_DGRAM"),
        "the own datagram socket:\n{all}"
    );
    assert!(
        !all.contains(VICTIM_SECRET),
        "the child reached a socket of the host:\n{all}"
    );
    let refused = format!("HOST ERR {}", libc::EACCES);
    assert_eq!(all.matches(&refused).count(), 2, "{all}");
    Ok(())
}
