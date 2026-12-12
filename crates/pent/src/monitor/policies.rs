//! The policy files of the rules tab: the global policy, and the project
//! policies of the workspace of each live session, in plain words, with
//! their trust.

use std::path::{Path, PathBuf};

use pent_rules::policy::explain::describe;
use pent_rules::{PolicyBody, PROJECT_FILE};
use pent_settings::sign::{self, SignDirs, Trust};
use pent_settings::PentDirs;

use super::model::PolicyFile;

/// The lines of a section `title` with the policy `body`.
fn section(lines: &mut Vec<String>, title: &str, body: &PolicyBody) {
    let words = describe(body);
    if words.is_empty() {
        return;
    }
    lines.push(title.to_string());
    lines.extend(words.into_iter().map(|w| format!("  {w}")));
}

/// The global policy, or `None` when the file is missing.
fn global(dirs: &PentDirs, home: Option<&Path>) -> Option<PolicyFile> {
    let path = dirs.global_policy();
    if !path.exists() {
        return None;
    }
    let lines = pent_settings::load_global_policy(&path, home)
        .map(|policy| {
            let mut lines = Vec::new();
            section(&mut lines, "[default]", &policy.default);
            for (key, body) in &policy.programs {
                section(&mut lines, &format!("[program.{key}]"), body);
            }
            lines
        })
        .map_err(|e| e.to_string());
    Some(PolicyFile {
        name: "global policy".to_string(),
        lines,
    })
}

/// The project policy of `dir`, with its trust, or `None` when the folder
/// has no file.
fn project(sign_dirs: &SignDirs, dir: &Path, home: Option<&Path>) -> Option<PolicyFile> {
    let file = dir.join(PROJECT_FILE).display().to_string();
    let policy = match pent_settings::load_project_policy(dir, home) {
        Ok(Some(policy)) => policy,
        Ok(None) => return None,
        Err(e) => {
            return Some(PolicyFile {
                name: format!("{file} (not valid)"),
                lines: Err(e.to_string()),
            })
        }
    };
    let trust = match sign::check_project(sign_dirs, dir, &policy.text) {
        Ok(Trust::Signed { signer, .. }) => format!("signed by {signer}"),
        Ok(Trust::Copy { .. }) => "not signed; runs use the last signed copy".to_string(),
        Ok(Trust::Unsigned { .. }) => "not signed".to_string(),
        Err(e) => format!("not checked: {e}"),
    };
    Some(PolicyFile {
        name: format!("{file} ({trust})"),
        lines: Ok(describe(&policy.body)),
    })
}

/// The global policy, then the project policies of each workspace in
/// `workspaces` and of its parent folders, one time each.
pub(super) fn load(workspaces: &[PathBuf], home: Option<&Path>) -> Vec<PolicyFile> {
    let Some(dirs) = PentDirs::from_env() else {
        return Vec::new();
    };
    let mut files: Vec<PolicyFile> = global(&dirs, home).into_iter().collect();
    let sign_dirs = SignDirs::new(&dirs);
    let mut seen: Vec<PathBuf> = Vec::new();
    for workspace in workspaces {
        for dir in pent_settings::project_dirs(workspace, home) {
            if seen.contains(&dir) {
                continue;
            }
            files.extend(project(&sign_dirs, &dir, home));
            seen.push(dir);
        }
    }
    files
}
