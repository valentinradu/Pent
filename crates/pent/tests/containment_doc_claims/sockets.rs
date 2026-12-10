//! A socket of the mask list that a rule or the configuration names
//! still works.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{agent_socket, assert_ran, kind_of, ready, RAN};

// ── README: a socket of the mask list that the configuration names ─────────

/// `pent run --unix-socket PATH` works for a socket that the mask list
/// covers. The supervisor connects from the host, so the mask does not
/// stop it.
#[test]
fn a_named_agent_socket_still_works_behind_the_mask() -> TestResult {
    let test = "a_named_agent_socket_still_works_behind_the_mask";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let agent = agent_socket(&env)?;
    let script = format!(
        "import socket\n\
         print('{RAN}')\n\
         s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(10)\n\
         try:\n\
         \x20   s.connect({a:?}); print('DATA', s.recv(32).decode())\n\
         except OSError as e:\n\
         \x20   print('ERR', e.errno)\n",
        a = agent.display().to_string()
    );
    let out = env.pent(&[
        "run",
        "-w",
        "--key",
        "python3",
        "--unix-socket",
        agent.to_str().ok_or("the socket path is not UTF-8")?,
        "--",
        "python3",
        "-I",
        "-c",
        &script,
    ])?;
    let all = assert_ran(&out);
    assert!(
        all.contains("PENT_AGENT_OK"),
        "pent did not connect to the agent socket that the run names:\n{all}"
    );
    Ok(())
}

/// "If your configuration names one of these paths, Pent does not hide
/// it." (README, about the sockets that pent covers with `/dev/null`)
///
/// A path rule keeps the claim, and so does a `unix-socket` rule or
/// `pent run --unix-socket PATH`:
/// `configured_paths` in `crates/pent-sandbox/src/linux/masks.rs` holds the
/// Unix socket list, so pent does not bind `/dev/null` over the socket.
/// A program that reads the kind of the file before it connects then
/// finds a socket (CT-4).
#[test]
fn a_socket_that_the_configuration_names_is_not_hidden() -> TestResult {
    let test = "a_socket_that_the_configuration_names_is_not_hidden";
    if !ready(test) {
        return Ok(());
    }
    // A path rule: the claim holds.
    let env = TestEnv::new()?;
    let agent = agent_socket(&env)?;
    env.install_rules("python3", &[&format!("read {}", agent.display())])?;
    let all = assert_ran(&kind_of(&env, &agent, &[])?);
    assert!(
        all.contains("KIND True"),
        "a path rule did not stop the mask, so the test proves nothing:\n{all}"
    );

    // A unix-socket rule: the claim must hold too.
    let env = TestEnv::new()?;
    let agent = agent_socket(&env)?;
    env.install_rules("python3", &[&format!("unix-socket {}", agent.display())])?;
    let all = assert_ran(&kind_of(&env, &agent, &[])?);
    assert!(
        all.contains("KIND True"),
        "pent covered a socket that a unix-socket rule names:\n{all}"
    );

    // The flag of one run: the claim must hold too.
    let env = TestEnv::new()?;
    let agent = agent_socket(&env)?;
    let flag = agent.to_str().ok_or("the socket path is not UTF-8")?;
    let all = assert_ran(&kind_of(&env, &agent, &["--unix-socket", flag])?);
    assert!(
        all.contains("KIND True"),
        "pent covered a socket that `--unix-socket` names:\n{all}"
    );
    Ok(())
}
