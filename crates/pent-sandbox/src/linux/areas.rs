//! The FUSE areas of [`crate::FuseAreas::OutsideBase`]: each directory
//! outside the base and the private directories.

use super::base::{PROC_PATHS, SYSTEM_PATHS, TEMP_PATHS};
use super::private::{private_roots, PRIVATE_DIRS, PRIVATE_KEEP};
use std::path::{Path, PathBuf};

/// The directories of the base, the private directories and the kernel
/// filesystems: no FUSE area is in them. Each path comes as written and in
/// its canonical form.
fn base_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = SYSTEM_PATHS
        .iter()
        .chain(TEMP_PATHS)
        .chain(PROC_PATHS)
        .chain(PRIVATE_KEEP)
        .chain(&["/sys", "/dev"])
        .map(PathBuf::from)
        .collect();
    roots.extend(PRIVATE_DIRS.iter().map(|d| PathBuf::from(d.path)));
    let real: Vec<PathBuf> = roots
        .iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    roots.extend(real);
    roots.sort();
    roots.dedup();
    roots
}

/// The FUSE areas of [`crate::FuseAreas::OutsideBase`] below `root`.
///
/// The walk starts at `root` and goes down through each directory that
/// holds a path of `base`. Each other directory that it meets is an area.
/// A file and a symbolic link get no area; Landlock refuses them, as
/// before. The walk never enters a path of `base` or a private directory:
/// the tmpfs of the child hides the content of the host there.
///
/// `home` becomes an area too when no area holds it and it is not in the
/// base, or when it is below a private directory (the tests put it in
/// `/tmp`); the child then binds it back before FUSE covers it.
pub(super) fn fuse_areas_in(
    root: &Path,
    base: &[PathBuf],
    private: &[PathBuf],
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let in_base = |p: &Path| base.iter().any(|b| p.starts_with(b));
    let mut walk: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    walk.insert(root.to_path_buf());
    for b in base {
        for a in b.ancestors().skip(1) {
            if a.starts_with(root) && !in_base(a) {
                walk.insert(a.to_path_buf());
            }
        }
    }
    let mut areas = Vec::new();
    for dir in &walk {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if walk.contains(&path) || in_base(&path) {
                continue;
            }
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                areas.push(path);
            }
        }
    }
    if let Some(home) = home.and_then(|h| std::fs::canonicalize(h).ok()) {
        let covered = areas.iter().any(|a| home.starts_with(a)) || walk.contains(&home);
        let private_child = private
            .iter()
            .any(|p| home.starts_with(p) && home.as_path() != p.as_path());
        if !covered && (private_child || !in_base(&home)) {
            areas.push(home);
        }
    }
    areas.sort();
    areas
}

/// The FUSE areas of [`crate::FuseAreas::OutsideBase`] on this host.
pub(crate) fn default_fuse_areas(home: Option<&Path>) -> Vec<PathBuf> {
    fuse_areas_in(Path::new("/"), &base_roots(), &private_roots(), home)
}
