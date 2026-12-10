//! The masks of the child: the runtime directories and the sockets of the
//! host that it must not reach, and the directories of pent.

use super::machine_id::plan_machine_id;
use super::mounts::{to_cstring, MountPlan};
use super::private::PrivatePlan;
use crate::{NetworkMode, SandboxConfig};
use pent_rules::{ESCAPE_SOCKETS, HOME_AGENT_SOCKETS, RESOLVER_SOCKETS};
use std::path::{Path, PathBuf};

// The sockets that the child hides are data in one place, in
// `pent_rules::class`: `ESCAPE_SOCKETS` (unless the configuration names
// the socket), `RESOLVER_SOCKETS` (when the network is not `Unrestricted`;
// then the C library uses `/etc/resolv.conf`) and `HOME_AGENT_SOCKETS`
// (unless the configuration names the socket). The sockets under
// `/run/user/<uid>` need no entry: [`PRIVATE_DIRS`] hides all of `/run`.

/// Return true if the configuration names `mask` or a path inside it.
///
/// A grant on an ancestor (for example the traversal grant on `/`) does not
/// count: the user must name the hidden path itself.
#[must_use]
pub(crate) fn is_explicitly_allowed(mask: &Path, configured: &[PathBuf]) -> bool {
    configured.iter().any(|p| p.starts_with(mask))
}

/// Return all paths that the configuration names explicitly.
///
/// The Unix socket list is in the result: a socket that the profile names
/// must not get a mask of `/dev/null`, because a program reads the kind
/// of the file before it connects (finding CT-4 in
/// `docs/security/containment.md`).
fn configured_paths(config: &SandboxConfig) -> Vec<PathBuf> {
    let (traversal, read, execute, rw) = config.paths.expand_paths();
    let mut v: Vec<PathBuf> = traversal
        .into_iter()
        .chain(read)
        .chain(execute)
        .chain(rw)
        .map(|(p, _)| p)
        .collect();
    v.extend(config.mounts.iter().map(|m| m.path.clone()));
    v.extend(config.unix_sockets.iter().cloned());
    v.extend(config.workspace.iter().cloned());
    v.push(config.cwd.clone());
    v
}

/// Compute the directories and socket files to hide.
pub(super) fn mask_targets(
    config: &SandboxConfig,
    uid: libc::uid_t,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use std::os::unix::fs::FileTypeExt;
    let configured = configured_paths(config);
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut runtime_dirs = vec![PathBuf::from(format!("/run/user/{uid}"))];
    if let Some(xdg) = config.env.get("XDG_RUNTIME_DIR") {
        runtime_dirs.push(PathBuf::from(xdg));
    }
    for d in runtime_dirs {
        let Ok(real) = std::fs::canonicalize(&d) else {
            continue;
        };
        if real != Path::new("/")
            && real.is_dir()
            && !is_explicitly_allowed(&d, &configured)
            && !is_explicitly_allowed(&real, &configured)
            && !dirs.contains(&real)
        {
            dirs.push(real);
        }
    }
    let mut files: Vec<PathBuf> = Vec::new();
    let resolvers: &[&str] = if config.network == NetworkMode::Unrestricted {
        &[]
    } else {
        RESOLVER_SOCKETS
    };
    let candidates: Vec<PathBuf> = ESCAPE_SOCKETS
        .iter()
        .chain(resolvers)
        .map(PathBuf::from)
        .chain(home_agent_sockets(config))
        .collect();
    for p in &candidates {
        let Ok(real) = std::fs::canonicalize(p) else {
            continue;
        };
        let is_socket = std::fs::symlink_metadata(&real).is_ok_and(|m| m.file_type().is_socket());
        if is_socket
            && !is_explicitly_allowed(p, &configured)
            && !is_explicitly_allowed(&real, &configured)
            && !dirs.iter().any(|d| real.starts_with(d))
            && !files.contains(&real)
        {
            files.push(real);
        }
    }
    (dirs, files)
}

/// Return the config and the state directory of pent that exist, in their
/// canonical form.
fn pent_file_dirs() -> Vec<PathBuf> {
    pent_settings::PentDirs::from_env().map_or_else(Vec::new, |dirs| {
        [dirs.config, dirs.state]
            .into_iter()
            .filter_map(|p| std::fs::canonicalize(p).ok())
            .filter(|p| p.is_dir())
            .collect()
    })
}

/// Return the home directory of the child (see
/// [`pent_settings::child_home`]).
pub(super) fn child_home(config: &SandboxConfig) -> Option<PathBuf> {
    pent_settings::child_home(config.env.get("HOME").map(String::as_str), &config.cwd)
}

/// Return the agent sockets of [`HOME_AGENT_SOCKETS`] that exist in the home
/// directory of the child.
pub(super) fn home_agent_sockets(config: &SandboxConfig) -> Vec<PathBuf> {
    let Some(home) = child_home(config) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for (dir, prefix) in HOME_AGENT_SOCKETS {
        let Ok(entries) = std::fs::read_dir(home.join(dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(prefix) {
                found.push(entry.path());
            }
        }
    }
    found
}

/// Add the masks of a spawn to `mounts`: the runtime directories and the
/// sockets of the host, the runtime directory of pent, `.pent`, the config
/// and the state directory of pent, and `/etc/machine-id`. Only a spawn
/// with enforcement gets a mask.
///
/// Returns the runtime directory of pent in its canonical form. The
/// supervisor of the Unix sockets refuses each socket in it.
pub(super) fn plan_masks(
    mounts: &mut MountPlan,
    config: &SandboxConfig,
    uid: libc::uid_t,
    private: &PrivatePlan,
    enforce: bool,
) -> Option<PathBuf> {
    // A path that a private tmpfs already hides needs no mask, and a mask
    // on a path that the tmpfs removed would fail.
    let (mask_dirs, mask_files) = mask_targets(config, uid);
    // The runtime directory of pent holds `pentd.sock`. A profile that names
    // a parent of it (for example `/run/user/<uid>`) binds it back, and the
    // program has the same user ID, so `SO_PEERCRED` would let it answer
    // its own questions. The mask hides the directory always, also when a
    // profile names it: no answer opens the files of pent. Pent makes the
    // directory first, because a pentd that starts after the sandbox would
    // put its socket in a directory with no mask. A directory that `ensure`
    // refuses gets no mask, but pentd refuses it too, so no socket appears
    // there.
    let runtime_dir = pent_settings::RuntimeDir::from_env();
    if let Err(e) = runtime_dir.ensure() {
        tracing::debug!("the runtime directory of pent is not usable: {e}");
    }
    let runtime_mask: Option<PathBuf> = std::fs::canonicalize(runtime_dir.path()).ok();
    let mask_dirs: Vec<PathBuf> = mask_dirs
        .into_iter()
        .filter(|p| !private.hides(p))
        .collect();
    let mask_files: Vec<PathBuf> = mask_files
        .into_iter()
        .filter(|p| !private.hides(p))
        .collect();
    if let Some(runtime) = &runtime_mask {
        // A mask of a parent hides it already; a second mask inside it
        // would fail.
        let covered = mask_dirs.iter().any(|d| runtime.starts_with(d));
        if enforce && !covered && !private.hides(runtime) {
            mounts.mask_dirs.extend(to_cstring(runtime));
        }
    }
    if enforce {
        // `.pent` of the working directory and of the workspace is
        // read-only, also when a flag or a rule gives write access to its
        // parent.
        let mut dot_pents: Vec<PathBuf> = std::iter::once(&config.cwd)
            .chain(&config.workspace)
            .map(|dir| dir.join(".pent"))
            .filter(|p| p.exists())
            .collect();
        dot_pents.dedup();
        mounts
            .readonly
            .extend(dot_pents.iter().filter_map(|p| to_cstring(p)));
        mounts
            .mask_dirs
            .extend(mask_dirs.iter().filter_map(|p| to_cstring(p)));
        mounts
            .mask_files
            .extend(mask_files.iter().filter_map(|p| to_cstring(p)));
        // The config and the state directory of pent (the rules,
        // `pent.toml`) are the pent class: no flag and no rule opens them,
        // also when a flag gives a parent (`-w=~`). A mask hides each one.
        // A directory that a private tmpfs hides already is not there for
        // the child, and a mount on it would fail.
        for dir in pent_file_dirs() {
            let covered = mask_dirs.iter().any(|d| dir.starts_with(d))
                || runtime_mask.as_ref().is_some_and(|r| dir.starts_with(r));
            if !covered && !private.hides(&dir) {
                mounts.guard_dirs.extend(to_cstring(&dir));
            }
        }
        match plan_machine_id(private) {
            Some(Ok(mask)) => mounts.machine_id = Some(mask),
            Some(Err(paths)) => mounts
                .mask_files
                .extend(paths.iter().filter_map(|p| to_cstring(p))),
            None => {}
        }
    }
    runtime_mask
}
