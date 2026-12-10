//! A rule path in its normal form, and the paths that a file rule covers.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::RuleError;

/// An absolute path with no `.` and no `..` component and no NUL byte, in one
/// normal form: `//a//b/` becomes `/a/b`. Thus one path has one text, in a
/// question and in a rule file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "PathBuf", into = "PathBuf")]
pub struct RulePath(PathBuf);

impl TryFrom<PathBuf> for RulePath {
    type Error = RuleError;

    fn try_from(path: PathBuf) -> Result<Self, Self::Error> {
        Self::new(path)
    }
}

impl From<RulePath> for PathBuf {
    fn from(path: RulePath) -> Self {
        path.0
    }
}

impl RulePath {
    /// Check `path` and give it the normal form.
    ///
    /// # Errors
    /// Returns an error if the path is relative, if it has a `..`
    /// component, or if it has a NUL byte. A `.` component in the middle
    /// is not an error: the normal form drops it, as the kernel does.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, RuleError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(RuleError::RelativePath(path));
        }
        if path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(RuleError::PathHasNul(path));
        }
        if path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        {
            return Err(RuleError::PathNotNormal(path));
        }
        // `components` drops a repeated `/`, a `.` in the middle and a final
        // `/`, so the collected path is the normal form.
        Ok(Self(path.components().collect()))
    }

    /// The path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// The number of normal components, used to rank two subtrees.
    pub(super) fn depth(&self) -> usize {
        self.0
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .count()
    }
}

/// The paths that a file rule covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathWidth {
    /// The path itself. For a listing, the names of this directory only.
    Exact(RulePath),
    /// The directory and everything below it.
    Subtree(RulePath),
}
