//! The rules of the coding agents: each agent keeps its files and its
//! API domain, and nothing more.

use std::fs;
use std::path::Path;

use crate::common::agent_profile;
use crate::common::e2e::{internet, rules, stderr, stdout, BoxError, TestEnv, TestResult};
use crate::support::{assert_all_rules_apply, ready};

// ── the rules of the agents ──────────────────────────────────────────────

/// The paths of `agent_profile` that name one file. Each other path is
/// a directory.
const AGENT_FILES: &[&str] = &[
    "~/.bashrc",
    "~/.bash_profile",
    "~/.profile",
    "~/.npmrc",
    "~/.ssh/known_hosts",
    "~/.ssh/config",
    "~/.ssh/config.d",
    "~/.gitconfig",
    "~/.claude.json",
    "~/.claude.lock",
];

/// The directories of `agent_profile` that hold a location of the
/// guard list. A subtree rule cannot give them (pent holds such a rule
/// back), thus they go to the run as flags.
const AGENT_FLAG_DIRS: &[&str] = &["~/.local/bin", "~/.config/git"];

/// The access of an agent: the rules for its rule file, and the flags
/// for each run.
struct AgentAccess {
    targets: Vec<String>,
    flags: Vec<String>,
}

/// The access of the agent `agent`: the paths and the domains of
/// `agent_profile`, with `~` replaced by `home`. A file gets an exact
/// rule, a directory gets a subtree rule, and a directory of
/// `AGENT_FLAG_DIRS` gets a flag.
fn agent_access(home: &Path, agent: &str) -> Result<AgentAccess, BoxError> {
    let profile = agent_profile(agent);
    let mut access = AgentAccess {
        targets: Vec::new(),
        flags: Vec::new(),
    };
    for (table, list, kind, flag) in [
        ("filesystem", "read", "read", "--read"),
        ("filesystem", "read_write", "write", "--write"),
        ("filesystem", "execute", "exec", "--execute"),
    ] {
        for value in rules(&profile, table, list)? {
            let rel = value
                .strip_prefix("~/")
                .ok_or_else(|| format!("the path {value:?} is not in the home directory"))?;
            let path = home.join(rel);
            let path = path.to_str().ok_or("the path is not UTF-8")?;
            if AGENT_FILES.contains(&value.as_str()) {
                access.targets.push(format!("{kind} {path}"));
            } else if AGENT_FLAG_DIRS.contains(&value.as_str()) {
                access.flags.extend([flag.to_string(), path.to_string()]);
            } else {
                access.targets.push(format!("{kind} {path}/**"));
            }
        }
    }
    for domain in rules(&profile, "network", "domains")? {
        access.targets.push(format!("domain {domain}"));
    }
    Ok(access)
}

/// Write the rules of the agent `agent` as the rule file of the key
/// `agent`, and return the flags for each run.
fn install_agent_rules(env: &TestEnv, agent: &str) -> Result<Vec<String>, BoxError> {
    let access = agent_access(&env.home, agent)?;
    let mut targets: Vec<&str> = access.targets.iter().map(String::as_str).collect();
    // A name with no rule asks a question. The network tests
    // refuse this name with a rule, so they do not wait for the
    // deadline.
    targets.push("deny domain blocked-domain.invalid");
    env.install_rules(agent, &targets)?;
    Ok(access.flags)
}

/// The rules of an agent keep the workspace read-write and deny a
/// write outside the workspace.
fn agent_filesystem(agent: &str) -> TestResult {
    if !ready(agent, &["sh"]) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let flags = install_agent_rules(&env, agent)?;
    let run = |script: &str| {
        let mut args = vec!["run", "-w", "--key", agent, "--network", "unrestricted"];
        args.extend(flags.iter().map(String::as_str));
        args.extend(["--", "sh", "-c", script]);
        env.pent(&args)
    };

    let out = run("echo ok > sentinel.txt")?;
    assert!(out.status.success(), "{agent}: {}", stderr(&out));
    assert_all_rules_apply(agent, &stderr(&out));
    assert_eq!(fs::read_to_string(env.ws.join("sentinel.txt"))?, "ok\n");

    let out = run("cat sentinel.txt")?;
    assert!(out.status.success(), "{agent}: {}", stderr(&out));
    assert_eq!(stdout(&out), "ok\n");

    let outside = env.root.join(format!("outside-{agent}"));
    let out = run(&format!("echo x > '{}'", outside.display()))?;
    assert!(!out.status.success(), "{agent}: the write must fail");
    assert!(
        !outside.exists(),
        "{agent}: the write outside the workspace was not denied"
    );
    Ok(())
}

#[test]
fn filesystem_claude() -> TestResult {
    agent_filesystem("claude")
}

#[test]
fn filesystem_codex() -> TestResult {
    agent_filesystem("codex")
}

#[test]
fn filesystem_gemini() -> TestResult {
    agent_filesystem("gemini")
}

/// The rules of an agent allow its API domain and deny other domains.
fn agent_network(agent: &str, allowed: &str) -> TestResult {
    if !ready(agent, &["curl"]) || !internet(agent) {
        return Ok(());
    }
    let env = TestEnv::new()?;
    let flags = install_agent_rules(&env, agent)?;
    let curl = |url: &str| {
        let mut args = vec!["run", "-w", "--key", agent];
        args.extend(flags.iter().map(String::as_str));
        args.extend([
            "--",
            "curl",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "20",
            url,
        ]);
        env.pent(&args)
    };

    // Any HTTP answer (also 404) proves that the proxy forwarded the
    // connection.
    let out = curl(&format!("https://{allowed}"))?;
    assert_all_rules_apply(agent, &stderr(&out));
    let code = stdout(&out);
    assert!(
        code.len() == 3 && code != "000",
        "{agent}: {allowed} is not reachable (http code {code:?})\nstderr: {}",
        stderr(&out)
    );

    let out = curl("https://blocked-domain.invalid")?;
    assert!(!out.status.success(), "{agent}: the domain was not denied");
    assert_eq!(stdout(&out), "000", "{agent}: {}", stderr(&out));
    Ok(())
}

#[test]
fn network_claude() -> TestResult {
    agent_network("claude", "api.anthropic.com")
}

#[test]
fn network_codex() -> TestResult {
    agent_network("codex", "api.openai.com")
}

#[test]
fn network_gemini() -> TestResult {
    agent_network("gemini", "generativelanguage.googleapis.com")
}
