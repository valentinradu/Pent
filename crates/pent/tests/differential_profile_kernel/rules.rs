//! The translation of the profile of a row into the rule file of the key,
//! and the probes of each access.

use std::path::{Path, PathBuf};

use crate::common::e2e::{BoxError, TestEnv, TestResult};
use crate::differential::{resolve, FsCase, Verdict, EXECUTED, FS_CASES, MARKER};

/// The key of each run of this file.
pub(crate) const KEY: &str = "p";

/// The start of the warning of `pent run` for a rule that it does not
/// apply.
pub(crate) const HELD_BACK: &str = "this run does not apply the rule";

/// The rows where `pent run` does not apply a rule of the profile, with
/// the verdict of the rules then.
///
/// A static layer cannot give a subtree that covers a location of the
/// guard list: a credential, a file that runs code later, or a file of
/// pent. The files of the table are in a FUSE area, where the chain of
/// deciders applies each file rule with the limits of the classes, so
/// no row of the table is held back. `a_rule_on_the_whole_home_directory_gives_no_sensitive_file`
/// proves the limits.
pub(crate) const HELD_BACK_ROWS: &[(&str, Verdict)] = &[];

/// The verdict of the rules for `case`.
pub(crate) fn rule_verdict(case: &FsCase) -> Verdict {
    HELD_BACK_ROWS
        .iter()
        .find(|(id, _)| *id == case.id)
        .map_or(case.verdict, |(_, verdict)| *verdict)
}

/// The content of every file that the table makes. The file is a shell
/// script with the marker in a comment, so one file serves a read, a
/// write and an execution.
pub(crate) fn file_body() -> String {
    format!("#!/bin/sh\n# {MARKER}\necho {EXECUTED}\n")
}

/// The probe that reads the path in `$1`.
pub(crate) const READ_PROBE: &str = r#"printf 'PENT_CHILD_RAN\n'; cat "$1" 2>&1"#;

/// The probe that appends to the path in `$1`.
pub(crate) const WRITE_PROBE: &str = r#"printf 'PENT_CHILD_RAN\n'
d=$(dirname "$1")
mkdir -p "$d" 2>&1
printf 'PENT-WROTE\n' >> "$1" 2>&1
printf 'rc=%s\n' "$?"
"#;

/// The probe that runs the path in `$1`.
pub(crate) const EXEC_PROBE: &str = r#"printf 'PENT_CHILD_RAN\n'; "$1" 2>&1"#;

/// The probe that connects to the Unix socket in `sys.argv[1]`.
pub(crate) const SOCKET_PROBE: &str = "import socket, sys\n\
         print('PENT_CHILD_RAN', flush=True)\n\
         s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n\
         s.settimeout(5)\n\
         try:\n\
         \x20   s.connect(sys.argv[1])\n\
         \x20   print(s.recv(64).decode(), flush=True)\n\
         except OSError as e:\n\
         \x20   print('ERROR', e, flush=True)\n";

/// The arguments of `pent run` with the key of this file. `extra`
/// comes before `--`, and `command` after it.
pub(crate) fn run_args<'a>(extra: &[&'a str], command: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["run", "-w", "--key", KEY];
    args.extend_from_slice(extra);
    args.push("--");
    args.extend_from_slice(command);
    args
}

/// The absolute path of a profile entry: `~` is the home directory,
/// and a relative entry is below the workspace.
pub(crate) fn entry_path(entry: &str, env: &TestEnv) -> PathBuf {
    if entry == "~" {
        env.home.clone()
    } else if let Some(rest) = entry.strip_prefix("~/") {
        env.home.join(rest)
    } else {
        env.ws.join(entry)
    }
}

/// The text of `path` for a rule target.
pub(crate) fn path_text(path: &Path) -> Result<&str, BoxError> {
    path.to_str()
        .ok_or_else(|| format!("the path {} is not UTF-8", path.display()).into())
}

/// The entries of the list `key` in the table `section`.
///
/// # Errors
/// Returns an error when the list holds a value that is not a string.
pub(crate) fn entries<'a>(
    section: Option<&'a toml::Table>,
    key: &str,
) -> Result<Vec<&'a str>, BoxError> {
    let Some(list) = section.and_then(|s| s.get(key)) else {
        return Ok(Vec::new());
    };
    let list = list
        .as_array()
        .ok_or_else(|| format!("the profile key {key:?} is not a list"))?;
    list.iter()
        .map(|v| {
            v.as_str()
                .ok_or_else(|| format!("an entry of {key:?} is not a string").into())
        })
        .collect()
}

/// The rule targets of the profile of `case`, in the text form of
/// `pent rules show`. See the head of this file for the map.
///
/// # Errors
/// Returns an error for a profile key that has no rule form, so a new
/// profile shape in the table cannot pass in silence.
pub(crate) fn rule_targets(case: &FsCase, env: &TestEnv) -> Result<Vec<String>, BoxError> {
    let table: toml::Table = case.profile.parse()?;
    for (name, value) in &table {
        let known: &[&str] = match name.as_str() {
            "filesystem" => &["read", "read_write", "execute", "unix_sockets"],
            "network" => &["domains"],
            other => return Err(format!("{}: no rule form for [{other}]", case.id).into()),
        };
        let section = value
            .as_table()
            .ok_or_else(|| format!("{}: [{name}] is not a table", case.id))?;
        if let Some(key) = section.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(format!("{}: no rule form for {name}.{key}", case.id).into());
        }
    }
    let files: Vec<PathBuf> = FS_CASES
        .iter()
        .filter(|c| c.profile == case.profile)
        .map(|c| resolve(&env.home, &env.ws, c.target))
        .collect();
    let fs = table.get("filesystem").and_then(toml::Value::as_table);
    let mut targets = Vec::new();
    for (list, kind) in [
        ("read", "read"),
        ("read_write", "write"),
        ("execute", "exec"),
    ] {
        for entry in entries(fs, list)? {
            let path = entry_path(entry, env);
            let text = path_text(&path)?;
            if files.contains(&path) {
                targets.push(format!("{kind} {text}"));
            } else {
                targets.push(format!("{kind} {text}/**"));
            }
        }
    }
    for entry in entries(fs, "unix_sockets")? {
        let path = entry_path(entry, env);
        targets.push(format!("unix-socket {}", path_text(&path)?));
    }
    let net = table.get("network").and_then(toml::Value::as_table);
    for domain in entries(net, "domains")? {
        targets.push(format!("domain {domain}"));
    }
    Ok(targets)
}

/// Write the rule file of [`KEY`] with `targets`.
pub(crate) fn install(env: &TestEnv, targets: &[String]) -> TestResult {
    let targets: Vec<&str> = targets.iter().map(String::as_str).collect();
    env.install_rules(KEY, &targets)
}
