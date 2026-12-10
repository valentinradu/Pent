//! The questions of the proxy and of the DNS server in a real run. The
//! answer of the test decides the connection or the name.

use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

use crate::common;
use crate::common::e2e::{have_tools, internet, sandbox_ready, stdout, TestEnv, TestResult};
use crate::support::{question_for, Reap, Runtime};

/// A run with the proxy and no rule for a name: the program waits, `pent
/// questions` shows the question, and the answer decides the connection.
/// Returns the output of the run and the code of the question.
fn answer_a_proxy_question(
    rt: &Runtime,
    env: &TestEnv,
    url: &str,
    verb: &str,
) -> Result<(std::process::Output, String), common::e2e::BoxError> {
    let host = url
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string();
    let run = env
        .command(&[
            "run",
            "-w",
            "--key",
            "fetch",
            "--",
            "curl",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "CODE=%{http_code}\n",
            url,
        ])
        .env("XDG_RUNTIME_DIR", rt.xdg())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let code = match question_code(rt, &host) {
        Ok(code) => code,
        Err(e) => {
            let mut run = run;
            // The test fails anyway; the kill only cleans up.
            let _ = run.kill();
            let _ = run.wait();
            return Err(e);
        }
    };
    let answer = rt.pent(&[verb, &code]).output()?;
    assert!(answer.status.success(), "{answer:?}");
    // The run ends at the deadline of the proxy at the latest.
    Ok((run.wait_with_output()?, code))
}

/// The code of the open question for the domain `host`, as soon as pentd
/// has it.
fn question_code(rt: &Runtime, host: &str) -> Result<String, common::e2e::BoxError> {
    question_for(rt, &format!("domain {host}"))
}

/// A real question through the proxy: a "deny" refuses the connection at
/// once, long before the deadline of 20 s, and `pent denials` names the
/// answer. The test needs no network: the refused name never resolves.
#[test]
fn a_proxy_question_waits_for_a_deny() -> TestResult {
    let test = "a_proxy_question_waits_for_a_deny";
    if !have_tools(test, &["curl"]) || !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let _pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    let env = TestEnv::new()?;
    let begin = Instant::now();
    let (out, code) = answer_a_proxy_question(&rt, &env, "https://asked.example/", "deny")?;
    let took = begin.elapsed();
    assert!(
        took < pent_rules::PROXY_DEADLINE,
        "the run waited for the deadline: {took:?}"
    );
    assert!(stdout(&out).contains("CODE=000"), "{out:?}");
    let denials = rt.pent(&["denials"]).stdout(Stdio::piped()).output()?;
    let text = stdout(&denials);
    assert!(
        text.lines().any(|l| l.contains("domain asked.example")
            && l.ends_with(&format!("(the answer to question {code})"))),
        "{text}"
    );
    Ok(())
}

/// A real question through the proxy: an "allow" lets the connection go
/// through, and the program gets its page.
#[test]
fn a_proxy_question_waits_for_an_allow() -> TestResult {
    let test = "a_proxy_question_waits_for_an_allow";
    if !have_tools(test, &["curl"]) || !sandbox_ready(test) || !internet(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let _pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    let env = TestEnv::new()?;
    let (out, _code) = answer_a_proxy_question(&rt, &env, "https://example.com/", "allow")?;
    assert!(stdout(&out).contains("CODE=200"), "{out:?}");
    // An answer with the scope "run" writes no rule.
    assert!(!env.rules_path("fetch").exists());
    Ok(())
}

/// Start a run of `script` with no rule for the key `dns`, and give it the
/// runtime directory of `rt`.
fn spawn_dns_run(rt: &Runtime, env: &TestEnv, script: &str) -> std::io::Result<Child> {
    env.command(&["run", "-w", "--key", "dns", "--", "sh", "-c", script])
        .env("XDG_RUNTIME_DIR", rt.xdg())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// A DNS query with no rule waits for the question. A "deny" gives
/// `REFUSED` at once, so the program learns that the name is refused, not
/// that it does not exist, and `pent denials` names the answer. The test
/// needs no network: the refused name never goes upstream.
#[test]
fn a_dns_question_waits_for_a_deny() -> TestResult {
    let test = "a_dns_question_waits_for_a_deny";
    if !have_tools(test, &["sh", "getent"]) || !sandbox_ready(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let _pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    let env = TestEnv::new()?;
    let begin = Instant::now();
    let run = spawn_dns_run(&rt, &env, "getent hosts asked.example; echo RC=$?")?;
    let code = question_code(&rt, "asked.example")?;
    let answer = rt.pent(&["deny", &code]).output()?;
    assert!(answer.status.success(), "{answer:?}");
    let out = run.wait_with_output()?;
    let took = begin.elapsed();
    // getent exits with 2 when the name has no address.
    assert!(stdout(&out).contains("RC=2"), "{out:?}");
    // A deny ends the wait; the deadline of DNS is 4 s for each try.
    assert!(took < Duration::from_secs(4), "the run took {took:?}");
    let denials = rt.pent(&["denials"]).stdout(Stdio::piped()).output()?;
    let text = stdout(&denials);
    assert!(
        text.lines().any(|l| l.contains("domain asked.example")
            && l.ends_with(&format!("(the answer to question {code})"))),
        "{text}"
    );
    Ok(())
}

/// The human answers after the deadline of DNS. The program got SERVFAIL
/// and tries again, and the next try gets the answer with no new question:
/// the question that stayed open got the answer.
#[test]
fn a_late_dns_answer_applies_to_the_next_try() -> TestResult {
    let test = "a_late_dns_answer_applies_to_the_next_try";
    if !have_tools(test, &["sh", "getent"]) || !sandbox_ready(test) || !internet(test) {
        return Ok(());
    }
    let rt = Runtime::new()?;
    let _pentd = Reap(rt.pent(&["daemon"]).spawn()?);
    assert!(rt.wait_for_socket());
    let env = TestEnv::new()?;
    let script = "i=0; while [ $i -lt 30 ]; do \
                  if getent hosts example.com > /dev/null; then echo RESOLVED=$i; exit 0; fi; \
                  i=$((i+1)); sleep 1; done; echo NEVER";
    let run = spawn_dns_run(&rt, &env, script)?;
    let code = question_code(&rt, "example.com")?;
    // Wait past the deadline of DNS, so the first try ends with SERVFAIL.
    std::thread::sleep(pent_rules::DNS_DEADLINE + Duration::from_secs(1));
    let answer = rt.pent(&["allow", &code]).output()?;
    assert!(answer.status.success(), "{answer:?}");
    let out = run.wait_with_output()?;
    assert!(stdout(&out).contains("RESOLVED="), "{out:?}");
    // A try before the answer got SERVFAIL at the deadline: the refusal
    // names the deadline of the same question. (glibc tries again after
    // SERVFAIL, so the answer can reach the first call of getent.)
    let denials = rt.pent(&["denials"]).stdout(Stdio::piped()).output()?;
    let text = stdout(&denials);
    assert!(
        text.lines().any(|l| l.contains("domain example.com")
            && l.ends_with(&format!("(the deadline of question {code})"))),
        "{text}"
    );
    let left = rt
        .pent(&["questions", "--json"])
        .stdout(Stdio::piped())
        .output()?;
    assert_eq!(stdout(&left), "", "a new question stayed open");
    Ok(())
}
