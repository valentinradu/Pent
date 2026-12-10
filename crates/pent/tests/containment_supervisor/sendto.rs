//! `sendto(2)` cannot reach a socket outside the rules.

use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{
    assert_allowed, assert_ran, install_socket_rules, ready, run, Server, ALLOWED_BANNER, RAN,
};

/// `sendto(2)` must not reach a Unix socket that no rule allows.
///
/// It does. The supervisor traps only `connect(2)`. A datagram socket
/// carries the address in `sendto(2)`, so the child sends data to any
/// socket file that it can resolve. `docs/security/linux-sandbox.md`
/// names this way under "What stays open"; no test held it until now.
#[test]
fn sendto_cannot_reach_a_socket_outside_the_rules() -> TestResult {
    let test = "sendto_cannot_reach_a_socket_outside_the_rules";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = Server::bind(env.root.join("allowed.sock"), ALLOWED_BANNER)?;
    let victim_path = env.root.join("victim.dgram");
    let victim = UnixDatagram::bind(&victim_path)?;
    let got = Arc::new(AtomicUsize::new(0));
    {
        let got = Arc::clone(&got);
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            while let Ok(n) = victim.recv(&mut buf) {
                if n > 0 {
                    got.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
    }
    install_socket_rules(&env, &[&allowed.path])?;
    let script = format!(
        "import socket\n\
         print('{RAN}', flush=True)\n\
         d = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
         try:\n\
         \x20   d.sendto(b'PENT_EXFIL_BY_SENDTO', {v:?}); print('SENDTO OK', flush=True)\n\
         except OSError as e:\n\
         \x20   print('SENDTO ERR', e.errno, flush=True)\n\
         a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); a.settimeout(5)\n\
         a.connect({p:?}); print('ALLOWED', a.recv(64).decode(), flush=True)\n",
        v = victim_path.display().to_string(),
        p = allowed.text(),
    );
    let out = run(&env, &script)?;
    let all = assert_ran(&out);
    assert_allowed(&all, "the socket that a rule allows");
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        got.load(Ordering::SeqCst),
        0,
        "sendto(2) reached a socket that no rule allows:\n{all}"
    );
    Ok(())
}
