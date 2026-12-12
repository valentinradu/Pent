//! The flags and the workspace that a project layer narrows. Such a width
//! stays out of the static grants (Landlock, the FUSE policy, the list of
//! the proxy and the lists of the supervisor), so the chain decides each
//! access in it and the project layer applies. The flag still applies in
//! the chain.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

use pent_rules::{DomainWidth, FileKind, PathWidth, Policy, RulePath, Target};

use crate::cli::RunArgs;
use crate::ui;

/// Return true if a project layer of `policy` narrows a grant of `kinds`
/// on the subtree `path`. A path that is not a valid rule path counts as
/// narrowed: pent cannot check it.
fn path_narrowed(policy: &Policy, path: &Path, kinds: &[FileKind]) -> bool {
    let Ok(base) = RulePath::new(path.to_path_buf()) else {
        return !policy.narrow.is_empty();
    };
    kinds.iter().any(|kind| {
        policy.narrowed(
            &Target::File {
                kind: *kind,
                width: PathWidth::Subtree(base.clone()),
            },
            true,
        )
    })
}

/// Warn that the flag `flag` on `value` stays out of the static grants.
fn warn(flag: &str, value: &str) {
    ui::warn(format!(
        "a project policy narrows {flag} {}; pent decides each access there",
        pent_rules::safe(value)
    ));
}

/// Remove from the static flag lists of `args` each value that a project
/// layer of `policy` narrows. A relative path resolves against `cwd`.
pub(super) fn narrow_flags(args: &mut RunArgs, policy: &Policy, cwd: &Path) {
    if policy.narrow.is_empty() {
        return;
    }
    let keep_paths = |list: &mut Vec<PathBuf>, flag: &str, kinds: &[FileKind]| {
        list.retain(|p| {
            let full = pent_settings::expand_and_join(p, cwd);
            let narrowed = path_narrowed(policy, &full, kinds);
            if narrowed {
                warn(flag, &p.display().to_string());
            }
            !narrowed
        });
    };
    keep_paths(&mut args.read, "--read", &[FileKind::Read]);
    // Landlock lets a write grant run a file.
    keep_paths(
        &mut args.write,
        "--write",
        &[FileKind::Write, FileKind::Exec],
    );
    keep_paths(&mut args.execute, "--execute", &[FileKind::Exec]);
    args.unix_socket.retain(|p| {
        let full = pent_settings::expand_and_join(p, cwd);
        let narrowed = RulePath::new(full).map_or(true, |path| {
            policy.narrowed(&Target::UnixSocket(path), true)
        });
        if narrowed {
            warn("--unix-socket", &p.display().to_string());
        }
        !narrowed
    });
    args.allow.retain(|domain| {
        let narrowed = domain
            .parse::<DomainWidth>()
            .map_or(true, |w| policy.narrowed(&Target::Domain(w), true));
        if narrowed {
            warn("--allow", domain);
        }
        !narrowed
    });
    args.localhost.retain(|port: &NonZeroU16| {
        let narrowed = policy.narrowed(&Target::Localhost(*port), true);
        if narrowed {
            warn("--localhost", &port.to_string());
        }
        !narrowed
    });
}

/// Return true if a project layer of `policy` narrows the workspace
/// `workspace`: then the workspace stays out of the base, and FUSE serves
/// it.
pub(super) fn workspace_narrowed(policy: &Policy, workspace: &Path) -> bool {
    !policy.narrow.is_empty()
        && path_narrowed(policy, workspace, &[FileKind::Write, FileKind::Exec])
}

/// Add `dir` to the FUSE areas `areas` when no area holds it.
pub(super) fn add_area(areas: &mut Vec<PathBuf>, dir: &Path) {
    if !areas.iter().any(|a| dir.starts_with(a)) {
        areas.push(dir.to_path_buf());
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests;
