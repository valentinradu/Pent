//! `pent key init` and `pent policy sign|verify|explain`: the key of the
//! user and the signatures of the project policies (`docs/design/pent.md`,
//! section 12.1).

use std::io::{BufRead as _, IsTerminal as _};
use std::path::{Path, PathBuf};

use pent_rules::policy::explain::{changes, describe};
use pent_rules::{project_policy, safe, PolicyBody, PROJECT_FILE};
use pent_settings::sign::{self, SignDirs, Trust};
use pent_settings::{load_project_policy, PentDirs};

use crate::cli::{KeyArgs, KeySubcommand, PolicyArgs, PolicySubcommand};
use crate::error::CliError;
use crate::ui;

/// The directories of pent, or an error when they are not known.
fn pent_dirs() -> Result<PentDirs, CliError> {
    PentDirs::from_env().ok_or(CliError::Store(pent_settings::StoreError::NoHome))
}

/// `pent key`.
pub(crate) fn key(args: &KeyArgs) -> Result<(), CliError> {
    match args.subcommand {
        KeySubcommand::Init => {
            let dirs = pent_dirs()?;
            let public = sign::init_key(&dirs.config)?;
            ui::ok(format!(
                "made {}",
                dirs.config.join(sign::KEY_FILE).display()
            ));
            ui::status("trusted", dirs.config.join(sign::SIGNERS_FILE).display());
            println!("{}", public.to_openssh().unwrap_or_default());
            Ok(())
        }
    }
}

/// `pent policy`.
pub(crate) fn policy(args: &PolicyArgs, cwd: &Path) -> Result<(), CliError> {
    let folder = |dir: &Option<PathBuf>| -> Result<PathBuf, CliError> {
        let dir = dir.clone().unwrap_or_else(|| cwd.to_path_buf());
        std::fs::canonicalize(&dir).map_err(|source| CliError::Workspace { path: dir, source })
    };
    match &args.subcommand {
        PolicySubcommand::Sign { dir, yes } => sign_folder(&folder(dir)?, *yes),
        PolicySubcommand::Verify { dir } => verify(&folder(dir)?),
        PolicySubcommand::Explain { dir } => explain(&folder(dir)?),
        PolicySubcommand::Forget { dir } => {
            let dir = folder(dir)?;
            let dirs = SignDirs::new(&pent_dirs()?);
            if dirs.state.forget(&dir)? {
                ui::ok(format!("forgot the signed copy of {}", dir.display()));
            } else {
                ui::status("policy", "no signed copy");
            }
            Ok(())
        }
    }
}

/// The project policy of `dir`, or an error when the folder has none.
fn read_policy(dir: &Path) -> Result<pent_settings::ProjectPolicy, CliError> {
    load_project_policy(dir, dirs::home_dir().as_deref())?.ok_or_else(|| {
        CliError::Other(format!(
            "{} has no {PROJECT_FILE}",
            safe(&dir.display().to_string())
        ))
    })
}

/// Print the lines of a policy, each with a mark.
fn print_lines(lines: &[String]) {
    for line in lines {
        println!("  {}", safe(line));
    }
}

/// The verified copy of `dir` as a policy, or `None` when pent has none or
/// cannot read it any more.
fn verified_body(dirs: &SignDirs, dir: &Path) -> Result<Option<PolicyBody>, CliError> {
    let Some(verified) = dirs.state.load(dir)? else {
        return Ok(None);
    };
    Ok(project_policy(&verified.text, dir, dirs::home_dir().as_deref()).ok())
}

/// Show the changes from the verified copy of `dir` to `body`. A change
/// that removes a restriction is marked. Returns the number of such
/// changes.
pub(crate) fn show_changes(old: Option<&PolicyBody>, body: &PolicyBody) -> usize {
    let Some(old) = old else {
        println!("A new policy:");
        print_lines(&describe(body));
        return 0;
    };
    let list = changes(old, body);
    if list.is_empty() {
        println!("No change since the last signature.");
    }
    let mut removed = 0usize;
    for change in &list {
        if change.removes {
            removed = removed.saturating_add(1);
            println!(
                "  {} {}",
                console::style("REMOVES a restriction:").red().bold(),
                safe(&change.text)
            );
        } else {
            println!("  adds: {}", safe(&change.text));
        }
    }
    removed
}

/// `pent policy sign`.
fn sign_folder(dir: &Path, yes: bool) -> Result<(), CliError> {
    let policy = read_policy(dir)?;
    let dirs = SignDirs::new(&pent_dirs()?);
    if let Trust::Signed { signer, .. } = sign::check_project(&dirs, dir, &policy.text)? {
        ui::ok(format!("the policy is signed already (key {signer})"));
        return Ok(());
    }
    let old = verified_body(&dirs, dir)?;
    println!("{}:", safe(&dir.join(PROJECT_FILE).display().to_string()));
    print_lines(&describe(&policy.body));
    show_changes(old.as_ref(), &policy.body);
    if !yes && !confirm()? {
        ui::warn("not signed");
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    sign::sign_project(&dirs, dir, &policy.text, now)?;
    ui::ok(format!("signed {}", dir.join(sign::SIG_FILE).display()));
    Ok(())
}

/// Ask for a confirmation on the terminal.
fn confirm() -> Result<bool, CliError> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        return Err(CliError::Other(
            "pent asks for a confirmation on a terminal; use --yes".to_string(),
        ));
    }
    eprint!("Sign this policy? [y/N] ");
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// `pent policy verify`.
fn verify(dir: &Path) -> Result<(), CliError> {
    let policy = read_policy(dir)?;
    let dirs = SignDirs::new(&pent_dirs()?);
    let path = dir.join(PROJECT_FILE);
    match sign::check_project(&dirs, dir, &policy.text)? {
        Trust::Signed { signer, time } => {
            ui::ok(format!("signed by {signer} at {time}"));
            Ok(())
        }
        Trust::Copy { problem, .. } | Trust::Unsigned { problem } => {
            Err(CliError::NotSigned { path, problem })
        }
    }
}

/// `pent policy explain`: each project policy of `dir` in plain words, with
/// its trust.
fn explain(dir: &Path) -> Result<(), CliError> {
    let home = dirs::home_dir();
    let dirs = SignDirs::new(&pent_dirs()?);
    let mut any = false;
    for folder in pent_settings::project_dirs(dir, home.as_deref()) {
        let Some(policy) = load_project_policy(&folder, home.as_deref())? else {
            continue;
        };
        any = true;
        let trust = match sign::check_project(&dirs, &folder, &policy.text)? {
            Trust::Signed { signer, .. } => format!("signed by {signer}"),
            Trust::Copy { problem, .. } => {
                format!("not signed ({problem}); a run uses the last signed copy")
            }
            Trust::Unsigned { problem } => format!("not signed ({problem}); a run ignores it"),
        };
        println!(
            "{} — {}",
            safe(&folder.join(PROJECT_FILE).display().to_string()),
            safe(&trust)
        );
        print_lines(&describe(&policy.body));
    }
    if !any {
        ui::status("policy", "no project policy");
    }
    Ok(())
}
