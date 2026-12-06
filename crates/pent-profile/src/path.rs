//! Two helpers for paths:
//!
//! - [`PathForms`]: a path as written and its canonical form (the links
//!   resolved), with no duplicate.
//! - [`lexical_normal`]: an absolute path without `.` and `..`, made with
//!   no look at the file system.
//!
//! [`crate::RulePath::new`] has a third semantic on purpose: it refuses a
//! `..` component, because a rule must name its place directly.

use std::path::{Component, Path, PathBuf};

/// A path as written and its canonical form.
///
/// Landlock binds a rule to an inode and a check of pent compares canonical
/// paths, but a request can arrive in either form (a link such as `/home`
/// to `/var/home`). A list that must match both forms takes each path of
/// [`PathForms::iter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathForms {
    written: PathBuf,
    real: Option<PathBuf>,
}

impl PathForms {
    /// Resolve the links of `path` now (`std::fs::canonicalize`). A path
    /// that does not exist, or that pent cannot resolve, has no canonical
    /// form.
    #[must_use]
    pub fn of(path: impl Into<PathBuf>) -> Self {
        let written = path.into();
        let real = std::fs::canonicalize(&written).ok();
        Self { written, real }
    }

    /// The path as written.
    #[must_use]
    pub fn written(&self) -> &Path {
        &self.written
    }

    /// The canonical form, also when it is equal to the written form.
    /// `None` when the path does not resolve.
    #[must_use]
    pub fn real(&self) -> Option<&Path> {
        self.real.as_deref()
    }

    /// The written form, then the canonical form when it is different.
    pub fn iter(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(self.written.as_path()).chain(
            self.real
                .as_deref()
                .filter(|real| *real != self.written.as_path()),
        )
    }

    /// The paths of [`PathForms::iter`], owned.
    #[must_use]
    pub fn into_paths(self) -> Vec<PathBuf> {
        let Self { written, real } = self;
        let real = real.filter(|real| *real != written);
        std::iter::once(written).chain(real).collect()
    }
}

/// Remove each `.` and `..` component and each repeated `/` from `path`,
/// and make the result absolute. The function reads nothing from the file
/// system.
///
/// A `..` at the root stays at the root, as the kernel also does. A
/// relative `path` starts at the root. The result can differ from the place
/// that the kernel finds when a component before a `..` is a symbolic link.
#[must_use]
pub fn lexical_normal(path: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::Normal(name) => out.push(name),
            Component::ParentDir => {
                // At the root `pop` changes nothing.
                out.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_link_gives_both_forms_and_a_real_path_gives_one() -> TestResult {
        let temp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(temp.path())?;
        let dir = root.join("dir");
        std::fs::create_dir(&dir)?;
        let link = root.join("link");
        std::os::unix::fs::symlink(&dir, &link)?;

        let forms = PathForms::of(&link);
        assert_eq!(forms.written(), link.as_path());
        assert_eq!(forms.real(), Some(dir.as_path()));
        assert_eq!(forms.iter().collect::<Vec<_>>(), [&link, &dir]);
        assert_eq!(forms.into_paths(), [link, dir.clone()]);

        let forms = PathForms::of(&dir);
        assert_eq!(forms.real(), Some(dir.as_path()), "the real form stays");
        assert_eq!(
            forms.iter().collect::<Vec<_>>(),
            [&dir],
            "no duplicate when both forms are equal"
        );
        assert_eq!(forms.into_paths(), [dir]);
        Ok(())
    }

    #[test]
    fn a_missing_path_keeps_only_its_written_form() -> TestResult {
        let temp = tempfile::tempdir()?;
        let missing = temp.path().join("none");
        let forms = PathForms::of(&missing);
        assert_eq!(forms.real(), None);
        assert_eq!(forms.iter().collect::<Vec<_>>(), [&missing]);
        assert_eq!(forms.into_paths(), [missing]);
        Ok(())
    }

    #[test]
    fn a_link_resolves_where_it_points_at_the_time_of_the_call() -> TestResult {
        let temp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(temp.path())?;
        let (a, b) = (root.join("a"), root.join("b"));
        std::fs::create_dir(&a)?;
        std::fs::create_dir(&b)?;
        let link = root.join("link");
        std::os::unix::fs::symlink(&a, &link)?;
        let before = PathForms::of(&link);
        std::fs::remove_file(&link)?;
        std::os::unix::fs::symlink(&b, &link)?;
        assert_eq!(
            before.real(),
            Some(a.as_path()),
            "the value does not change"
        );
        assert_eq!(PathForms::of(&link).real(), Some(b.as_path()));
        Ok(())
    }

    #[test]
    fn lexical_normal_removes_dots() {
        let normal = |p: &str| lexical_normal(Path::new(p));
        assert_eq!(normal("/a/./b//c/../d"), PathBuf::from("/a/b/d"));
        assert_eq!(normal("/a/b/"), PathBuf::from("/a/b"));
        assert_eq!(normal("/"), PathBuf::from("/"));
    }

    #[test]
    fn lexical_normal_never_goes_above_the_root() {
        let normal = |p: &str| lexical_normal(Path::new(p));
        assert_eq!(normal("/../.."), PathBuf::from("/"));
        assert_eq!(normal("/a/../../b"), PathBuf::from("/b"));
        assert_eq!(normal("a/../../b"), PathBuf::from("/b"));
        assert_eq!(normal(""), PathBuf::from("/"));
    }
}
