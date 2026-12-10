//! The network namespace of the child: no raw UDP egress, no theft of the
//! proxy port, and the resolver of the proxy in `/etc/resolv.conf`.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{out_text, ready, run_sandboxed, DOMAIN_RULE, KEY};

#[test]
fn child_has_no_raw_udp_egress() -> TestResult {
    let test = "child_has_no_raw_udp_egress";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // A direct UDP datagram to a public resolver must not leave the
    // namespace. The only route is the loopback proxy, which is TCP/DNS.
    // The positive control: a datagram on the loopback of the child
    // arrives, so the socket itself works.
    let script = r#"
import socket
own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
own.bind(("127.0.0.1", 0)); own.settimeout(3)
sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    sender.sendto(b"own", own.getsockname())
    print("OWN REACHED", own.recv(16))
except OSError as e:
    print("OWN BLOCKED", e)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"x", ("1.1.1.1", 53)); print("HOST SENT")
except OSError as e:
    print("HOST BLOCKED", e)
"#;
    let out = run_sandboxed(&env, script)?;
    let text = out_text(&out);
    assert!(
        text.contains("OWN REACHED b'own'"),
        "the child could not send a datagram on its own loopback, so this \
         run proves no denial:\n{text}"
    );
    assert!(
        text.contains("HOST BLOCKED"),
        "the child sent a raw UDP datagram out of the namespace:\n{text}"
    );
    Ok(())
}

#[test]
fn child_cannot_steal_the_proxy_port_with_reuseport() -> TestResult {
    let test = "child_cannot_steal_the_proxy_port_with_reuseport";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // The child must not bind 127.0.0.1:3128 again, with SO_REUSEPORT or
    // otherwise, to steal the connections of other processes in the
    // sandbox. The positive control: it binds a free port, so the refusal
    // is about the port of the proxy and not about the socket.
    let script = r#"
import socket
free = socket.socket()
try:
    free.bind(("127.0.0.1", 0)); free.listen(1); print("FREE BOUND")
except OSError as e:
    print("FREE REFUSED", e)
for opt in (None, socket.SO_REUSEPORT, socket.SO_REUSEADDR):
    s = socket.socket()
    if opt is not None:
        s.setsockopt(socket.SOL_SOCKET, opt, 1)
    try:
        s.bind(("127.0.0.1", 3128)); s.listen(1); print("PROXY BOUND", opt)
    except OSError as e:
        print("PROXY REFUSED", opt, e)
    s.close()
"#;
    let out = run_sandboxed(&env, script)?;
    let text = out_text(&out);
    assert!(
        text.contains("FREE BOUND"),
        "the child could not bind a free port, so this run proves no \
         denial:\n{text}"
    );
    assert_eq!(
        text.matches("PROXY REFUSED").count(),
        3,
        "each of the three binds of the proxy port must fail:\n{text}"
    );
    assert!(
        !text.contains("PROXY BOUND"),
        "the child bound the proxy port and can steal connections:\n{text}"
    );
    Ok(())
}

#[test]
fn child_sees_proxy_resolv_conf() -> TestResult {
    let test = "child_sees_proxy_resolv_conf";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    env.install_rules(KEY, &[DOMAIN_RULE])?;
    // The child's /etc/resolv.conf must name only the loopback proxy. A
    // fixed external resolver would let the child resolve names off-proxy.
    let script = r#"
print(open("/etc/resolv.conf").read())
"#;
    let out = run_sandboxed(&env, script)?;
    let text = out_text(&out);
    assert!(
        text.contains("nameserver 127.0.0.1"),
        "resolv.conf does not point only at the proxy:\n{text}"
    );
    assert!(
        !text.contains("8.8.8.8") && !text.contains("100.100.100.100"),
        "resolv.conf still names a host resolver:\n{text}"
    );
    Ok(())
}
