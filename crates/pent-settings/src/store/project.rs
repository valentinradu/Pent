//! The project policies of a workspace: `.pent.toml` in the workspace and
//! in each parent folder below the home directory.

use std::path::{Path, PathBuf};

use pent_rules::{project_policy, PolicyBody, PROJECT_FILE};

use super::file::read_store_text;
use super::StoreError;

/// One project policy: its folder and its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectPolicy {
    /// The folder of the file.
    pub dir: PathBuf,
    /// The text of the file, as pent read it.
    pub text: String,
    /// The content.
    pub body: PolicyBody,
}

/// The folders where pent looks for a project policy: `workspace`, then
/// each parent folder that is below `home`. A workspace that is not below
/// `home` gets only its own folder. The workspace of a run is canonical, so
/// pent compares it with `home` as it is and with its canonical form: a
/// home directory can be a link (`/home` to `/var/home`).
#[must_use]
pub fn project_dirs(workspace: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    let real = home.and_then(|h| std::fs::canonicalize(h).ok());
    let homes: Vec<&Path> = home.into_iter().chain(real.as_deref()).collect();
    let below_home = |dir: &Path| homes.iter().any(|h| dir.starts_with(h) && dir != *h);
    let mut dirs = vec![workspace.to_path_buf()];
    if below_home(workspace) {
        dirs.extend(
            workspace
                .ancestors()
                .skip(1)
                .take_while(|dir| below_home(dir))
                .map(Path::to_path_buf),
        );
    }
    dirs
}

/// Read the project policy in `dir`, or `None` when the folder has none.
/// Pent reads the file as a rule file: with no link, only a regular file,
/// and with the size limit.
///
/// # Errors
/// Returns `StoreError::Rules` for a file that is not valid, and the errors
/// of a read.
pub fn load_project_policy(
    dir: &Path,
    home: Option<&Path>,
) -> Result<Option<ProjectPolicy>, StoreError> {
    let path = dir.join(PROJECT_FILE);
    let Some(text) = read_store_text(&path)? else {
        return Ok(None);
    };
    let body = project_policy(&text, dir, home).map_err(|source| StoreError::Rules {
        path: path.clone(),
        source: Box::new(source),
    })?;
    Ok(Some(ProjectPolicy {
        dir: dir.to_path_buf(),
        text,
        body,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
