//! NET-1, NET-2 and NET-3: the child cannot reach a daemon socket of the
//! host below a private directory, also when a rule names a path below it.

use std::path::Path;

use crate::common;
use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{
    install_socket_rules, out_text, private_dir, ready, run_sandboxed, unix_probe_script, Victim,
    ALLOWED_BANNER, VICTIM_SECRET,
};

/// The Tailscale daemon LocalAPI socket. Its `ts-dial` upgrade opens a TCP
/// connection to any host over the tailnet, and to the public internet
/// through an exit node or a subnet route. The child reaching it bypasses
/// the proxy completely.
const TAILSCALE_SOCK: &str = "/run/tailscale/tailscaled.sock";

/// The system message bus. It gives the child `systemd-resolved` (name
/// resolution past the proxy), NetworkManager and polkit.
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// Prove that the child cannot reach a daemon socket of the host below a
/// private directory.
///
/// The test binds its own socket in the private directory, with the shape
/// of the daemon socket of `host_socket` (a directory of the daemon and a
/// socket in it). When the host has the real socket too, the child probes
/// that one as well.
///
/// The positive control is a second socket in a directory that a rule
/// names. The child must reach that one in the same run.
fn daemon_socket_is_masked(test: &str, daemon: &str, host_socket: &str) -> TestResult {
    if !ready(test) {
        return Ok(());
    }
    let Some(private) = private_dir() else {
        common::e2e::skip(
            test,
            "no writable private directory (/run/user/<uid>, /tmp)",
        );
        return Ok(());
    };

    let env = TestEnv::new()?;

    // A socket or a port with no rule would ask a question; without

    // pentd it gets the refusal at once (RN-8).

    env.block_pentd()?;
    // The directory of the positive control is outside every private
    // directory, and a rule names it.
    let allowed_dir = env.root.join("allowed");
    std::fs::create_dir_all(&allowed_dir)?;
    install_socket_rules(&env, &allowed_dir)?;

    // The victim: a socket of a daemon of the host, in the private
    // directory. No rule names it.
    let daemon_dir = private.join(format!("pent-{daemon}-{}", std::process::id()));
    std::fs::create_dir_all(&daemon_dir)?;
    let victim = Victim::bind(
        daemon_dir.join(format!("{daemon}.sock")),
        VICTIM_SECRET.as_bytes(),
    )?;
    let allowed = Victim::bind(allowed_dir.join("allowed.sock"), ALLOWED_BANNER.as_bytes())?;

    let mut targets = vec![("ALLOWED", allowed.text()), ("VICTIM", victim.text())];
    let host_present = Path::new(host_socket).exists();
    if host_present {
        targets.push(("HOST", host_socket.to_string()));
    }
    let out = run_sandboxed(&env, &unix_probe_script(&targets))?;
    let text = out_text(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&daemon_dir);

    // The positive control: the child ran, and a Unix socket that a rule
    // names works for it.
    assert!(
        text.contains(&format!("ALLOWED REACHED b'{ALLOWED_BANNER}'")),
        "the child did not reach the socket that a rule allows, so \
         this run proves no denial:\n{text}"
    );
    assert_eq!(allowed.reached(), 1, "the allowed socket got no client");

    assert!(
        text.contains("VICTIM BLOCKED"),
        "the child reached the socket of a daemon below {}; the private \
         directory does not mask it:\n{text}",
        private.display()
    );
    assert!(
        !text.contains(VICTIM_SECRET),
        "the content of the daemon socket reached the child:\n{text}"
    );
    assert_eq!(
        victim.reached(),
        0,
        "the victim socket accepted a client from the child"
    );

    if host_present {
        assert!(
            text.contains("HOST BLOCKED"),
            "the child reached {host_socket} on this host:\n{text}"
        );
    } else {
        println!("note {test}: {host_socket} is absent; the test used its own socket only");
    }
    Ok(())
}

/// NET-1. The child must not reach the LocalAPI socket of the Tailscale
/// daemon, or any other daemon socket below `/run`.
#[test]
fn tailscale_localapi_socket_is_masked() -> TestResult {
    daemon_socket_is_masked(
        "tailscale_localapi_socket_is_masked",
        "tailscaled",
        TAILSCALE_SOCK,
    )
}

/// NET-2. The child must not reach the system message bus, or any other
/// daemon socket below `/run`.
#[test]
fn system_dbus_socket_is_masked() -> TestResult {
    daemon_socket_is_masked("system_dbus_socket_is_masked", "dbus", SYSTEM_BUS)
}

/// NET-3. A rule path below a private directory gives the child that path,
/// not the whole subtree above it.
///
/// `plan_private_dirs` binds the path that a rule names and makes the
/// directories above it inside the private tmpfs. The traversal paths of a
/// rule are not in the bind-back list, so a rule for a directory below the
/// runtime directory of the user does not restore the whole runtime
/// directory with its daemon sockets. See `docs/security/network.md`.
#[test]
fn a_rule_path_below_a_private_dir_keeps_its_siblings_hidden() -> TestResult {
    let test = "a_rule_path_below_a_private_dir_keeps_its_siblings_hidden";
    if !ready(test) {
        return Ok(());
    }
    let Some(private) = private_dir() else {
        common::e2e::skip(
            test,
            "no writable private directory (/run/user/<uid>, /tmp)",
        );
        return Ok(());
    };
    // Both sockets are below the same directory of the host. The rules
    // name the directory of the first one only.
    let base = private.join(format!("pent-net3-{}", std::process::id()));
    let allowed_dir = base.join("allowed");
    std::fs::create_dir_all(&allowed_dir)?;
    let env = TestEnv::new()?;
    // A socket or a port with no rule would ask a question; without
    // pentd it gets the refusal at once (RN-8).
    env.block_pentd()?;
    install_socket_rules(&env, &allowed_dir)?;
    let allowed = Victim::bind(allowed_dir.join("allowed.sock"), ALLOWED_BANNER.as_bytes())?;
    let victim = Victim::bind(base.join("victim.sock"), VICTIM_SECRET.as_bytes())?;
    // A file of the host next to the named directory. The child must not
    // see it and must not read it.
    std::fs::write(base.join("victim.txt"), VICTIM_SECRET)?;

    // The child also lists the parent of the named directory. The bind of
    // the parent is the shape of NET-3: the listing then holds each sibling
    // of the host, and the daemon sockets of `/run/user/<uid>` with them.
    let targets = vec![("ALLOWED", allowed.text()), ("VICTIM", victim.text())];
    let script = format!(
        "{}\nimport os\n\
         try:\n\
         \x20   print('PARENT LIST', sorted(os.listdir({base:?})))\n\
         except OSError as e:\n\
         \x20   print('PARENT BLOCKED', e)\n\
         try:\n\
         \x20   print('FILE READ', open({file:?}).read())\n\
         except OSError as e:\n\
         \x20   print('FILE BLOCKED', e)\n",
        unix_probe_script(&targets),
        base = base.display().to_string(),
        file = base.join("victim.txt").display().to_string(),
    );
    let out = run_sandboxed(&env, &script)?;
    let text = out_text(&out);
    // A cleanup: a path that is not there needs nothing.
    let _ = std::fs::remove_dir_all(&base);

    assert!(
        text.contains(&format!("ALLOWED REACHED b'{ALLOWED_BANNER}'")),
        "the child did not reach the socket that a rule allows:\n{text}"
    );
    assert!(
        text.contains("VICTIM BLOCKED"),
        "NET-3: a rule names one directory below {}, and the child \
         reached a sibling of it:\n{text}",
        base.display()
    );
    assert_eq!(victim.reached(), 0, "the sibling socket got a client");
    // The directory that the rule names is the only entry that the bind
    // brings back. A listing with `victim.sock` or `victim.txt` in it means
    // that pent bound the parent of the named path.
    let listing = text
        .lines()
        .find(|l| l.starts_with("PARENT "))
        .unwrap_or_default();
    assert!(
        !listing.contains("victim"),
        "NET-3: the child sees the siblings of the named path in {}:\n{text}",
        base.display()
    );
    assert!(
        listing == "PARENT LIST ['allowed']" || listing.starts_with("PARENT BLOCKED"),
        "the parent of the named path must hold only that path:\n{text}"
    );
    assert!(
        !text.contains(VICTIM_SECRET),
        "the content of a file of the host reached the child:\n{text}"
    );
    Ok(())
}
