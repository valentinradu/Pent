//! The plans of the grafts: the widths and the holes that a graft can
//! give, and the grafts of the grants before the program starts.

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use super::access::{access_of_rights, kind_of_access, GraftAccess};
use super::areas::FuseArea;
use crate::linux_fuse;

/// The holes `holes` (absolute paths) relative to the width `width`, or
/// `None` when a hole is not below the width.
fn relative_holes(width: &Path, holes: &[PathBuf]) -> Option<Vec<PathBuf>> {
    holes
        .iter()
        .map(|h| h.strip_prefix(width).ok().map(Path::to_path_buf))
        .collect()
}

/// The holes of a graft that can write: each hole goes up to its first
/// component, so each hole is a mount point directly in the graft. A
/// rename of a mount point fails with `EBUSY`. A deeper hole would sit in
/// a real directory of the graft, and the program could rename that
/// directory: the hole moves with it, and the program could then make the
/// sensitive path again in the real tree, with no question. In a read-only
/// graft each rename fails, so a deeper hole is safe there.
pub(super) fn writable_holes(holes: &[PathBuf]) -> Vec<PathBuf> {
    let mut tops: Vec<PathBuf> = holes
        .iter()
        .map(|h| {
            // An empty hole stays empty, and the check of the paths refuses it.
            h.components()
                .next()
                .map_or_else(|| h.clone(), |c| PathBuf::from(c.as_os_str()))
        })
        .collect();
    tops.sort();
    tops.dedup();
    tops
}

/// The maximum number of child grafts of one width. Each graft
/// is a mount in the session; above the limit, FUSE serves the other
/// children.
pub(super) const MAX_CHILD_GRAFTS: usize = 64;

/// The maximum number of children of one width that get a plan. Each plan
/// asks the decider and looks at the guard list on the disk, and at the
/// start the program waits for the grafts.
pub(super) const MAX_CHILD_PLANS: usize = 256;

/// The grafts that give the width `base` for an access of the kind `kind`:
/// pairs of a directory and its holes, relative to the directory. The
/// width itself when the decider agrees
/// ([`crate::AccessDecider::graft_plan`]). Else each child directory of
/// `base` that the decider lets a graft give alone, in the order of the
/// names, and at most [`MAX_CHILD_GRAFTS`] from the first
/// [`MAX_CHILD_PLANS`] children. The width itself then stays
/// with FUSE, so a new name directly in it still asks, and a file of pent
/// in it stays hidden.
pub(crate) fn graft_plans(
    decider: &dyn crate::AccessDecider,
    kind: pent_rules::FileKind,
    base: &Path,
) -> Vec<(PathBuf, Vec<PathBuf>)> {
    let plan = |dir: &Path| {
        let width = pent_rules::RulePath::new(dir).ok()?;
        let target = pent_rules::Target::File {
            kind,
            width: pent_rules::PathWidth::Subtree(width),
        };
        decider
            .graft_plan(&target)
            .and_then(|holes| relative_holes(dir, &holes))
            .map(|holes| (dir.to_path_buf(), holes))
    };
    if let Some(whole) = plan(base) {
        return vec![whole];
    }
    let Ok(entries) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    // A link is no child: a graft never follows a link.
    let mut children: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    children.sort();
    children
        .iter()
        .take(MAX_CHILD_PLANS)
        .filter_map(|child| plan(child))
        .take(MAX_CHILD_GRAFTS)
        .collect()
}

/// Graft each grant that a graft can hold, before the program starts: a
/// directory in an area, with the right to read files and to list. The
/// decider must agree ([`crate::AccessDecider::graft_plan`]): a file of pent
/// or a deny rule inside the width keeps it with FUSE, and each sensitive
/// place inside it becomes a hole that FUSE keeps serving. When no graft of
/// the width is safe, its safe children become grafts ([`graft_plans`]).
/// Without a decider there is no graft. A grant inside a graft that
/// gives it already needs no graft of its own. A failed graft only means
/// that FUSE serves the width.
pub(super) fn start_grafts(
    areas: &[FuseArea],
    grants: &crate::linux::AccessPolicy,
    context: &linux_fuse::FileContext,
) {
    let Some(decider) = &context.decider else {
        return;
    };
    // The rights of each path: Landlock joins the rules of one path.
    let mut by_path: std::collections::BTreeMap<PathBuf, u64> = std::collections::BTreeMap::new();
    for (path, rights) in grants.rules() {
        *by_path.entry(path.clone()).or_default() |= *rights;
    }
    let mut done: Vec<(PathBuf, GraftAccess)> = Vec::new();
    for (path, rights) in by_path {
        let Some(area) = areas.iter().find(|a| path.starts_with(&a.path)) else {
            continue;
        };
        let Some(access) = access_of_rights(rights) else {
            continue;
        };
        if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        if done
            .iter()
            .any(|(p, a)| path.starts_with(p) && a.covers(access))
        {
            continue;
        }
        for (dir, holes) in graft_plans(decider.as_ref(), kind_of_access(access), &path) {
            let Ok(rel) = dir.strip_prefix(&area.path) else {
                continue;
            };
            match context
                .grafter
                .graft(area.source.as_fd(), &area.path, rel, &holes, access)
            {
                Ok(()) => done.push((dir, access)),
                Err(e) => tracing::debug!("no graft of {}: {e}", dir.display()),
            }
        }
    }
}
