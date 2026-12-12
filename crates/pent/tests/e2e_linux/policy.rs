//! `pent run` and the global policy (`~/.config/pent/policy.toml`): its
//! sections for each program and for one program, and a deny that wins
//! over an allow.

use std::fs;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::time::{Duration, Instant};

use pent_rules::{Message, PolicyAnswer, PolicyChoice, QuestionId};

use crate::common::e2e::{stderr, stdout, wait_timeout, BoxError, TestEnv, TestResult};
use crate::support::ready;

/// A section of the program allows a file, and a deny of the section for
/// each program wins over it. A policy that is not valid stops the run, and
/// the message names the file.
#[test]
fn the_global_policy_applies_and_a_deny_wins() -> TestResult {
    if !ready("the_global_policy_applies_and_a_deny_wins", &["sh", "cat"]) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    env.write_home(".foorc", "foo\n")?;
    let policy = env.config_dir().join("pent/policy.toml");
    fs::create_dir_all(policy.parent().ok_or("no parent")?)?;
    let script = "cat ~/.foorc 2>/dev/null || echo HIDDEN";
    let run = || env.pent(&["run", "-w", "--key", "m", "--", "sh", "-c", script]);

    fs::write(
        &policy,
        "version = 2\n[program.m.files]\nallow.read = [\"~/.foorc\"]\n",
    )?;
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "foo\n", "{}", stderr(&out));

    fs::write(
        &policy,
        "version = 2\n[program.m.files]\nallow.read = [\"~/.foorc\"]\n\
         [default.files]\ndeny.read = [\"~/.foorc\"]\n",
    )?;
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "HIDDEN\n", "{}", stderr(&out));

    fs::write(&policy, "version = 2\n[nothing]\n")?;
    let out = run()?;
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(err.contains(&policy.display().to_string()), "{err}");
    Ok(())
}

/// A signed project file in the workspace refuses a file of the
/// workspace, also with `-w`, and also a file that a global rule allows.
/// The rest of the workspace stays readable and writable. Without a
/// signature the run ignores the file. A change with no signature, also a
/// file that allows, keeps the signed copy, and the run does not stop.
#[test]
fn a_signed_project_file_narrows_the_workspace() -> TestResult {
    if !ready(
        "a_signed_project_file_narrows_the_workspace",
        &["sh", "cat"],
    ) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    env.write_home(".foorc", "foo\n")?;
    fs::write(env.ws.join("secret.txt"), "secret\n")?;
    fs::write(env.ws.join("open.txt"), "open\n")?;
    env.install_rules("m", &["read ~/.foorc"])?;
    let project = env.ws.join(".pent.toml");
    fs::write(
        &project,
        "version = 2\n[files]\ndeny.read = [\"./secret.txt\", \"~/.foorc\"]\n",
    )?;
    let script = "cat secret.txt 2>/dev/null || echo DENIED; cat open.txt; \
                  echo new > new.txt && cat new.txt; cat ~/.foorc 2>/dev/null || echo HIDDEN";
    // `--policy=verified`: the run asks nothing about a file with no valid
    // signature (see the next test for the question).
    let run = || {
        env.pent(&[
            "run",
            "-w",
            "--policy=verified",
            "--key",
            "m",
            "--",
            "sh",
            "-c",
            script,
        ])
    };
    let ws = env.ws.to_str().ok_or("the path is not UTF-8")?;

    // No signature: the run ignores the file.
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "secret\nopen\nnew\nfoo\n", "{}", stderr(&out));
    assert!(stderr(&out).contains("pent ignores"), "{}", stderr(&out));
    // A file that is not valid and has no signed copy: the run ignores it
    // and says so (SG-3).
    let good = fs::read_to_string(&project)?;
    fs::write(&project, "version = 2\n[files]\nallow.read = [\"~/**\"]\n")?;
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("pent ignores"), "{}", stderr(&out));
    fs::write(&project, good)?;

    assert!(env.pent(&["key", "init"])?.status.success());
    let signed = env.pent(&["policy", "sign", "--yes", ws])?;
    assert!(signed.status.success(), "{}", stderr(&signed));
    let narrowed = "DENIED\nopen\nnew\nHIDDEN\n";
    let out = run()?;
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), narrowed, "{}", stderr(&out));
    assert!(stderr(&out).contains("a project policy narrows the workspace"));

    // A program removes the deny, or writes a file that allows: the run
    // keeps the signed copy.
    for text in [
        "version = 2\n",
        "version = 2\n[files]\nallow.read = [\"~/**\"]\n",
    ] {
        fs::write(&project, text)?;
        let out = run()?;
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(stdout(&out), narrowed, "{}", stderr(&out));
        assert!(
            stderr(&out).contains("last signed copy"),
            "{}",
            stderr(&out)
        );
        assert!(!env.pent(&["policy", "verify", ws])?.status.success());
    }
    fs::remove_file(&project)?;
    let out = run()?;
    assert_eq!(stdout(&out), narrowed, "{}", stderr(&out));
    // The user forgets the copy on purpose.
    assert!(env.pent(&["policy", "forget", ws])?.status.success());
    let out = run()?;
    assert_eq!(stdout(&out), "secret\nopen\nnew\nfoo\n", "{}", stderr(&out));
    Ok(())
}

/// The longest wait of a step of the test below.
const WAIT: Duration = Duration::from_secs(20);

/// A watcher of pentd: its write half and its reader.
type Watcher = (UnixStream, BufReader<UnixStream>);

/// The layers of the first session that pentd names with its layers.
fn session_layers(
    read: &mut BufReader<UnixStream>,
) -> Result<Vec<pent_rules::LayerInfo>, BoxError> {
    loop {
        let mut line = String::new();
        if read.read_line(&mut line)? == 0 {
            return Err("pentd closed the connection".into());
        }
        if let Message::Session(info) = Message::decode_line(&line)? {
            if !info.layers.is_empty() {
                return Ok(info.layers);
            }
        }
    }
}

/// Watch pentd in the runtime directory of `env`, and return the number of
/// the first question about a project policy.
fn policy_question(env: &TestEnv) -> Result<(Watcher, QuestionId), BoxError> {
    let socket = env.runtime.join("pent/pentd.sock");
    let start = Instant::now();
    let stream = loop {
        match UnixStream::connect(&socket) {
            Ok(stream) => break stream,
            Err(_) if start.elapsed() < WAIT => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.into()),
        }
    };
    stream.set_read_timeout(Some(WAIT))?;
    let mut write = stream.try_clone()?;
    write.write_all(Message::Watch.encode_line()?.as_bytes())?;
    let mut read = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if read.read_line(&mut line)? == 0 {
            return Err("pentd closed the connection".into());
        }
        if let Message::PolicyQuestion(q) = Message::decode_line(&line)? {
            return Ok(((write, read), q.id));
        }
    }
}

/// A file with no valid signature makes the run wait at its start, until
/// a client of pentd answers. After `signed`, the run uses the new file.
/// After `verified`, it uses the last signed copy.
#[test]
fn a_run_waits_for_the_answer_about_a_project_file() -> TestResult {
    if !ready(
        "a_run_waits_for_the_answer_about_a_project_file",
        &["sh", "cat"],
    ) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    fs::write(env.ws.join("secret.txt"), "secret\n")?;
    fs::write(env.ws.join("open.txt"), "open\n")?;
    let project = env.ws.join(".pent.toml");
    fs::write(
        &project,
        "version = 2\n[files]\ndeny.read = [\"./secret.txt\"]\n",
    )?;
    assert!(env.pent(&["key", "init"])?.status.success());
    let ws = env.ws.to_str().ok_or("the path is not UTF-8")?;
    let script = "cat secret.txt 2>/dev/null || echo DENIED; cat open.txt 2>/dev/null || echo SHUT";
    let answer_with = |choice: PolicyChoice, sign: bool| -> Result<String, BoxError> {
        let mut child = env
            .command(&["run", "-w", "--key", "m", "--", "sh", "-c", script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let ((mut write, mut read), id) = policy_question(&env)?;
        if sign {
            assert!(env.pent(&["policy", "sign", "--yes", ws])?.status.success());
        }
        write.write_all(
            Message::PolicyAnswer(PolicyAnswer { id, choice })
                .encode_line()?
                .as_bytes(),
        )?;
        // The run names its layers for `pent monitor`.
        let layers = session_layers(&mut read)?;
        let signed = layers.iter().any(|l| l.signed.is_some());
        assert_eq!(signed, choice == PolicyChoice::Signed && sign, "{layers:?}");
        let status = wait_timeout(&mut child, WAIT)?;
        let mut out = String::new();
        child
            .stdout
            .take()
            .ok_or("no stdout")?
            .read_to_string(&mut out)?;
        let mut err = String::new();
        child
            .stderr
            .take()
            .ok_or("no stderr")?
            .read_to_string(&mut err)?;
        assert!(status.success(), "{err}");
        assert!(err.contains("pent monitor"), "{err}");
        Ok(out)
    };
    // The human signs.
    assert_eq!(answer_with(PolicyChoice::Signed, true)?, "DENIED\nopen\n");
    // An agent adds a line; the human declines: the signed copy applies.
    fs::write(
        &project,
        "version = 2\n[files]\ndeny.read = [\"./secret.txt\", \"./open.txt\"]\n",
    )?;
    assert_eq!(
        answer_with(PolicyChoice::Verified, false)?,
        "DENIED\nopen\n"
    );
    // A client says `signed` with no signature: the run checks it and
    // uses the signed copy.
    assert_eq!(answer_with(PolicyChoice::Signed, false)?, "DENIED\nopen\n");
    Ok(())
}

/// A `--localhost` port outside the `only` list of a signed project stays
/// out of the static list of the supervisor: the run cannot reach it. The
/// same flag reaches the port when no project narrows it.
#[test]
fn a_project_only_list_closes_a_localhost_flag() -> TestResult {
    if !ready("a_project_only_list_closes_a_localhost_flag", &["python3"]) {
        return Ok(());
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            // A fake peer: the test checks what the client reads.
            let _ = s.write_all(b"HOST");
        }
    });
    let env = TestEnv::new()?;
    // A question gets the refusal at once (RN-8).
    env.block_pentd()?;
    let script = format!(
        "import socket\nh = socket.socket(); h.settimeout(3)\n\
         try:\n    h.connect(('127.0.0.1', {port})); print('REACHED', h.recv(16))\n\
         except OSError as e:\n    print('BLOCKED')\n"
    );
    let flag = port.to_string();
    let run = || {
        env.pent(&[
            "run",
            "-w",
            "--policy=verified",
            "--localhost",
            &flag,
            "--key",
            "m",
            "--",
            "python3",
            "-c",
            &script,
        ])
    };
    let out = run()?;
    assert!(stdout(&out).contains("REACHED"), "{}", stderr(&out));

    fs::write(
        env.ws.join(".pent.toml"),
        "version = 2\n[localhost]\nonly = [1]\n",
    )?;
    assert!(env.pent(&["key", "init"])?.status.success());
    let ws = env.ws.to_str().ok_or("the path is not UTF-8")?;
    assert!(env.pent(&["policy", "sign", "--yes", ws])?.status.success());
    let out = run()?;
    assert!(stdout(&out).contains("BLOCKED"), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("narrows --localhost"),
        "{}",
        stderr(&out)
    );
    Ok(())
}
