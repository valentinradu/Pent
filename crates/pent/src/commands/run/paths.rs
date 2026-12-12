//! The paths of the static layers of `pent run`: the grants of the rules,
//! the paths of the flags and the Unix sockets.

use std::path::{Path, PathBuf};

use pent_settings::SandboxPaths;

use crate::cli::RunArgs;
use crate::commands::decide::{Grants, HeldBack};
use crate::error::CliError;
use crate::ui;

/// Warn about each rule that this run does not apply. In a FUSE area of
/// `areas` the chain of deciders applies each file rule, also one that the
/// static layers cannot hold, so such a rule needs no warning.
pub(super) fn warn_held_back(held_back: &[(pent_rules::Target, HeldBack)], areas: &[PathBuf]) {
    let in_area = |target: &pent_rules::Target| match target {
        pent_rules::Target::File { width, .. } => {
            let (pent_rules::PathWidth::Exact(base) | pent_rules::PathWidth::Subtree(base)) = width;
            areas.iter().any(|a| base.as_path().starts_with(a))
        }
        _ => false,
    };
    // A missing path needs no warning outside an area: Landlock skips it,
    // as it did before such a rule was held back.
    let warned =
        |(t, why): &&(pent_rules::Target, HeldBack)| !in_area(t) && *why != HeldBack::Missing;
    for (target, why) in held_back.iter().filter(warned) {
        ui::warn(format!(
            "this run does not apply the rule \"{}\": {}",
            pent_rules::safe(&target.to_string()),
            why.text()
        ));
    }
}

/// The paths of the static layers: the grants of the rules, the paths of
/// the flags, and this binary when the run has an agent (`has_agent`).
///
/// # Errors
/// Returns an error when a read-write path has a glob pattern.
pub(super) fn static_paths(
    grants: &Grants,
    args: &RunArgs,
    has_agent: bool,
    cwd: &Path,
) -> Result<SandboxPaths, CliError> {
    let mut paths = grants.paths.clone();
    add_cli_paths(&mut paths, args);
    // The agent runs `pent denials`, `pent deny` and `pent justify` with this
    // binary, and its first run must not ask.
    if has_agent {
        if let Ok(exe) = std::env::current_exe() {
            paths.execute.push(exe.to_string_lossy().into_owned());
        }
    }
    paths.resolve_relative(cwd);
    // The read_write paths must be exact filenames: pent does not support a
    // glob ('*') pattern there.
    paths.validate_no_rw_globs()?;
    Ok(paths)
}

/// Add the paths of the CLI flags to the paths of the rules.
fn add_cli_paths(paths: &mut pent_settings::SandboxPaths, args: &RunArgs) {
    let strings = |list: &[PathBuf]| -> Vec<String> {
        list.iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    };
    paths.read.extend(strings(&args.read));
    paths.read_write.extend(strings(&args.write));
    paths.execute.extend(strings(&args.execute));
}

/// The Unix sockets of the rules (or of a profile) and of `--unix-socket`,
/// without duplicates.
///
/// A leading `~` expands to the home directory, as it does for the other
/// path lists. A relative path resolves against the workspace.
pub(super) fn unix_socket_paths(
    granted: &[impl AsRef<Path>],
    flags: &[PathBuf],
    workspace: &Path,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |entry: &Path| {
        let path = pent_settings::expand_and_join(entry, workspace);
        if !out.contains(&path) {
            out.push(path);
        }
    };
    for entry in granted {
        add(entry.as_ref());
    }
    for entry in flags {
        add(entry);
    }
    out
}
