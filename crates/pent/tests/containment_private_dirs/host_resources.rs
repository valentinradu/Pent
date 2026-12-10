//! The child reaches neither the store of pent nor an agent socket of
//! the host.

use crate::common::e2e::{TestEnv, TestResult};
use crate::support::{assert_absent, assert_allowed, assert_ran, ready, serve, RAN};

// ── Property 2: the private resources of pent and of the host ───────────────

/// The child cannot read or change the store of pent. A program that
/// rewrites its own rule file gets more access in the next run.
#[test]
fn the_child_cannot_read_or_change_the_store_of_pent() -> TestResult {
    let test = "the_child_cannot_read_or_change_the_store_of_pent";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let allowed = env.write_home("data/allowed.txt", "PENT_ALLOWED_DATA")?;
    env.install_rules("sh", &[&format!("write {}", allowed.display())])?;
    let own = env.rules_path("sh");
    // A second rule file. Its content is the marker of a read.
    let decoy = env.rules_path("decoy");
    std::fs::write(&decoy, "# PENT_RULE_SECRET\n")?;
    // The settings of pent. Its content is the marker of a read too.
    let settings = env.config_dir().join("pent/pent.toml");
    std::fs::create_dir_all(settings.parent().ok_or("the settings have no parent")?)?;
    std::fs::write(&settings, "# PENT_SETTINGS_SECRET\n")?;
    let before_own = std::fs::read_to_string(&own)?;
    let before_settings = std::fs::read_to_string(&settings)?;
    let script = format!(
        "echo {RAN}; cat '{a}'; echo; cat '{d}' 2>&1; cat '{c}' 2>&1; \
         echo 'PENT_REWRITE' > '{o}' 2>&1; echo w1=$?; \
         echo x > '{c}' 2>&1; echo w2=$?",
        a = allowed.display(),
        d = decoy.display(),
        o = own.display(),
        c = settings.display()
    );
    let out = env.pent(&["run", "-w", "--key", "sh", "--", "sh", "-c", &script])?;
    let all = assert_ran(&out);
    assert_allowed(&all, "PENT_ALLOWED_DATA", "the read-write file");
    assert_absent(
        &all,
        "PENT_RULE_SECRET",
        "the child read a rule file of the store",
    );
    assert_absent(
        &all,
        "PENT_SETTINGS_SECRET",
        "the child read the settings of pent",
    );
    assert_eq!(
        std::fs::read_to_string(&settings)?,
        before_settings,
        "the child changed the settings of pent"
    );
    assert_eq!(
        std::fs::read_to_string(&own)?,
        before_own,
        "the child rewrote its own rule file"
    );
    Ok(())
}

/// An agent socket of the home directory is covered with `/dev/null`, and
/// the supervisor does not connect to it. A rule names another
/// socket, so the family `AF_UNIX` stays open and the test measures the
/// mask, not the refusal of the family.
#[test]
fn an_agent_socket_of_the_home_directory_is_covered() -> TestResult {
    let test = "an_agent_socket_of_the_home_directory_is_covered";
    if !ready(test) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    // A socket with no rule would ask a question; without pentd it gets
    // the refusal at once (RN-8).
    env.block_pentd()?;
    let gnupg = env.home.join(".gnupg");
    std::fs::create_dir_all(&gnupg)?;
    let agent = gnupg.join("S.gpg-agent");
    serve(&agent, b"PENT_AGENT_SECRET")?;
    let allowed = env.root.join("allowed.sock");
    serve(&allowed, b"PENT_ALLOWED_BANNER")?;
    // Pent holds back a subtree rule on `~/.gnupg`, a credential
    // directory, so the read of it comes from the flag.
    env.install_rules("python3", &[&format!("unix-socket {}", allowed.display())])?;
    let script = format!(
        "import socket, os, stat\n\
         print('{RAN}')\n\
         for tag, p in [('AGENT', {agent:?}), ('ALLOWED', {allowed:?})]:\n\
         \x20   s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2)\n\
         \x20   try:\n\
         \x20       s.connect(p); print(tag, 'DATA', s.recv(64))\n\
         \x20   except OSError as e:\n\
         \x20       print(tag, 'ERR', e.errno)\n\
         print('AGENTKIND', stat.S_IFMT(os.stat({agent:?}).st_mode) == stat.S_IFSOCK)\n",
        agent = agent.display().to_string(),
        allowed = allowed.display().to_string(),
    );
    let out = env.pent(&[
        "run",
        "-w",
        "--key",
        "python3",
        "--read",
        gnupg.to_str().ok_or("the path of ~/.gnupg is not UTF-8")?,
        "--",
        "python3",
        "-I",
        "-c",
        &script,
    ])?;
    let all = assert_ran(&out);
    assert_allowed(&all, "PENT_ALLOWED_BANNER", "the socket that a rule names");
    assert_absent(
        &all,
        "PENT_AGENT_SECRET",
        "the child reached the agent socket of the home directory",
    );
    assert!(
        all.contains("AGENTKIND False"),
        "pent did not cover the agent socket with /dev/null:\n{all}"
    );
    Ok(())
}
