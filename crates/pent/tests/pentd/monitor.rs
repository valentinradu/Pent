//! `pent monitor`: the terminal client of pentd.

use std::process::Stdio;

use pent_rules::{Decision, FileKind, Message, PathWidth, RulePath, Target};

use crate::common::e2e::{Pty, TestResult};
use crate::support::{pentd, Runtime, WAIT};
use crate::wire::{read_ask, Client};

/// The size of the terminal of the monitor.
const SIZE: (u16, u16) = (110, 30);

#[test]
fn pent_monitor_answers_with_a_width_and_shows_the_new_rule() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut session = Client::session(&rt, "cargo")?;
    let id = session.ask(read_ask("/home/u/reg/a", "/home/u/reg")?)?;

    let mut cmd = rt.pent(&["monitor"]);
    cmd.env("XDG_STATE_HOME", state.path())
        .env("HOME", state.path())
        .env("TERM", "xterm");
    let mut screen = Pty::spawn(cmd, Some(SIZE))?;
    screen.expect_screen(SIZE, "Requests (1)", WAIT)?;
    screen.expect_screen(SIZE, &format!("▸ {id}  read   /home/u/reg/a"), WAIT)?;
    screen.expect_screen(SIZE, "(•) 0 read /home/u/reg/a", WAIT)?;
    // The monitor selected the request by itself: Enter confirms it
    // (MO-9). Then the wider place of the menu, the scope `remember`,
    // then allow.
    screen.send("\r")?;
    screen.send("ls")?;
    screen.expect_screen(SIZE, "(•) 1 read /home/u/reg/**", WAIT)?;
    screen.expect_screen(SIZE, "scope   this run  [remember]", WAIT)?;
    screen.send("a")?;
    match session.recv()? {
        Message::Verdict(v) => {
            assert_eq!(v.id, id);
            assert_eq!(v.decision, Decision::Allow);
            assert_eq!(
                v.target,
                Target::File {
                    kind: FileKind::Read,
                    width: PathWidth::Subtree(RulePath::new("/home/u/reg")?),
                }
            );
        }
        other => return Err(format!("{other:?}").into()),
    }
    screen.expect_screen(SIZE, "allow read /home/u/reg/** (remembered)", WAIT)?;
    screen.expect_screen(SIZE, "Requests (0)", WAIT)?;
    // The rules tab shows the new rule.
    // The tabs: requests, events, rules.
    screen.send("\t\t")?;
    screen.expect_screen(SIZE, "cargo            1 rule", WAIT)?;
    screen.expect_screen(SIZE, "  1  allow  read /home/u/reg/**", WAIT)?;
    screen.send("q")?;
    let (status, text) = screen.wait(WAIT)?;
    assert!(status.success(), "{status:?}\n{text}");
    Ok(())
}

#[test]
fn pent_monitor_needs_a_terminal_and_a_running_pentd() -> TestResult {
    let rt = Runtime::new()?;
    let output = rt.pent(&["monitor"]).stderr(Stdio::piped()).output()?;
    assert!(!output.status.success());
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("pent monitor needs a terminal"), "{err}");

    let screen = Pty::spawn(rt.pent(&["monitor"]), Some((80, 24)))?;
    let (status, text) = screen.wait(WAIT)?;
    assert!(!status.success(), "{text}");
    assert!(text.contains("pentd does not run"), "{text}");
    assert!(!rt.socket().exists(), "pent monitor started pentd");
    Ok(())
}

/// A run waits for a project policy with no signature. `pent monitor`
/// shows the policy, and `S` signs it with the key of the user: the run
/// gets the answer `signed`, and `pent policy verify` accepts the file.
#[test]
fn pent_monitor_signs_a_project_policy() -> TestResult {
    use pent_rules::{PolicyAsk, PolicyChoice};
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let folder = state.path().join("app");
    std::fs::create_dir_all(&folder)?;
    let text = "version = 2\n[files]\ndeny.read = [\"./.env\"]\n";
    std::fs::write(folder.join(".pent.toml"), text)?;
    let user = |cmd: &mut std::process::Command| {
        cmd.env("XDG_STATE_HOME", state.path().join("state"))
            .env("XDG_CONFIG_HOME", state.path().join("config"))
            .env("HOME", state.path());
    };
    let mut init = rt.pent(&["key", "init"]);
    user(&mut init);
    assert!(init.status()?.success());
    std::fs::write(
        state.path().join("config/pent/policy.toml"),
        "version = 2\n[default.network]\ndefault = \"deny\"\n",
    )?;
    let _pentd = pentd(&rt, state.path(), &["daemon"])?;
    assert!(rt.wait_for_socket());
    let mut session = Client::session_in(&rt, "cargo", folder.to_str())?;
    session.send(Message::PolicyAsk(PolicyAsk {
        folder: RulePath::new(folder.clone())?,
        text: text.to_string(),
        verified: None,
        problem: "the signature is missing".to_string(),
    }))?;
    let id = match session.recv()? {
        Message::PolicyQuestion(q) => q.id,
        other => return Err(format!("{other:?}").into()),
    };

    let mut cmd = rt.pent(&["monitor"]);
    user(&mut cmd);
    cmd.env("TERM", "xterm");
    let mut screen = Pty::spawn(cmd, Some(SIZE))?;
    screen.expect_screen(SIZE, &format!("Project policy {id}"), WAIT)?;
    screen.expect_screen(SIZE, "refuse reads of", WAIT)?;
    screen.expect_screen(SIZE, "No signed copy: a new policy.", WAIT)?;
    // After the settle time of SEC-1, one key signs.
    std::thread::sleep(std::time::Duration::from_secs(2));
    screen.send("S")?;
    match session.recv()? {
        Message::PolicyAnswer(answer) => {
            assert_eq!(answer.id, id);
            assert_eq!(answer.choice, PolicyChoice::Signed);
        }
        other => return Err(format!("{other:?}").into()),
    }
    screen.expect_screen(SIZE, "signed; the run goes on", WAIT)?;
    // The rules tab shows the global policy and the project policy of the
    // workspace of the run, with its trust.
    screen.send("\t\t")?;
    screen.expect_screen(SIZE, "global policy", WAIT)?;
    screen.expect_screen(SIZE, "refuse each network access that no line names", WAIT)?;
    screen.send("j")?;
    screen.expect_screen(SIZE, "(signed by me)", WAIT)?;
    screen.expect_screen(SIZE, "refuse reads of", WAIT)?;
    screen.send("q")?;
    let (status, text) = screen.wait(WAIT)?;
    assert!(status.success(), "{status:?}\n{text}");
    let mut verify = rt.pent(&["policy", "verify"]);
    user(&mut verify);
    verify.arg(&folder);
    assert!(verify.status()?.success());
    Ok(())
}
