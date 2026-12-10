//! The Landlock rules of a sandbox: the real ruleset, and the same rules as
//! a policy for the FUSE server.

#[cfg(test)]
use super::base::base_read_files;
use super::base::{DEV_READ_PATHS, DEV_RW_PATHS, PROC_PATHS, SYSTEM_PATHS, TEMP_PATHS};
use crate::linux_landlock::{access, PreparedRuleset};
use crate::{SandboxConfig, SandboxError};
use std::path::{Path, PathBuf};

/// A destination for Landlock rules: the real ruleset, or the policy of the
/// FUSE server. Both get the same rules from `add_ruleset_rules`.
pub(super) trait RuleSink {
    /// Grant `access` beneath `path`.
    fn add_rule(&mut self, path: &Path, access: u64);
}

impl RuleSink for PreparedRuleset {
    fn add_rule(&mut self, path: &Path, access: u64) {
        self.add(path, access);
    }
}

/// The Landlock policy of a sandbox as a list of path prefixes.
///
/// The FUSE server applies the grants of this policy in its areas. The
/// policy has the same rules as the real ruleset (see `add_ruleset_rules`).
/// Landlock binds a rule to an inode, so the policy keeps the canonical
/// path of each rule and also the path as written.
#[derive(Debug, Clone, Default)]
pub(crate) struct AccessPolicy {
    rules: Vec<(PathBuf, u64)>,
    /// The paths of the rules that were not a directory at the start: a
    /// regular file, or another file that is not a directory. Landlock binds
    /// such a rule to the inode of the file, so it gives nothing below the
    /// path, also when the program puts a directory in its place. The FUSE
    /// server checks paths, so it gives such a rule only to its own path
    /// (SEC-3).
    leaves: Vec<PathBuf>,
    /// Keep a rule for a path that does not exist. Landlock skips such a
    /// rule, but the FUSE server applies it to the path (see
    /// [`AccessPolicy::for_fuse`]).
    keep_missing: bool,
}

impl RuleSink for AccessPolicy {
    fn add_rule(&mut self, path: &Path, access: u64) {
        let forms = pent_rules::PathForms::of(path);
        // Landlock skips a rule for a path that does not exist.
        if forms.real().is_none() && !self.keep_missing {
            return;
        }
        let leaf = forms
            .real()
            .is_some_and(|real| std::fs::metadata(real).is_ok_and(|m| !m.is_dir()));
        for form in forms.into_paths() {
            if leaf && !self.leaves.contains(&form) {
                self.leaves.push(form.clone());
            }
            self.rules.push((form, access));
        }
    }
}

impl AccessPolicy {
    /// An empty policy for the FUSE server. It keeps the rules of the
    /// paths that do not exist yet: the server checks paths, not inodes,
    /// so a rule `write ~/made/**` lets the program make `~/made`.
    pub(crate) fn for_fuse() -> Self {
        Self {
            keep_missing: true,
            ..Self::default()
        }
    }

    /// The policy with one more rule: `access` beneath `path`.
    #[cfg(test)]
    pub(crate) fn with_rule(mut self, path: &Path, access: u64) -> Self {
        self.add_rule(path, access);
        self
    }

    /// The rules: each path with its rights.
    pub(crate) fn rules(&self) -> &[(PathBuf, u64)] {
        &self.rules
    }

    /// Return the Landlock rights that the policy grants for `path`. Landlock
    /// adds the rights of all rules on the path and on its ancestors.
    #[cfg(test)]
    pub(crate) fn rights(&self, path: &Path) -> u64 {
        self.rules
            .iter()
            .filter(|(p, _)| path.starts_with(p))
            .fold(0, |acc, (_, a)| acc | a)
    }

    /// The rights at `path` in a FUSE area: without the rules on
    /// the paths of `skip`, and without a rule that only lists
    /// ([`access::TRAVERSAL`]). The default paths list each directory from
    /// `/`, and a rule on a path lists each of its parents (the area root
    /// and each directory between it and the path) only so that Landlock
    /// lets the program walk to it. Landlock gives a right beneath its
    /// path, so such a right would list each directory below
    /// (`~/.ssh`, `~/.local/share/keyrings`, `~/.config/gh`). In an area a
    /// lookup needs no right: a listing asks instead, and an explicit
    /// `list` rule still decides through the rules of the chain, with no
    /// question.
    ///
    /// A rule on a path that was not a directory at the start gives only
    /// that path, as Landlock gives only the inode of the file (SEC-3).
    pub(crate) fn rights_in_area(&self, path: &Path, skip: &[PathBuf]) -> u64 {
        self.rules
            .iter()
            .filter(|(p, _)| path.starts_with(p) && !skip.contains(p))
            .filter(|(p, _)| path == p.as_path() || !self.leaves.contains(p))
            .filter(|(_, a)| *a != access::TRAVERSAL)
            .fold(0, |acc, (_, a)| acc | a)
    }
}

/// Check that Landlock is enabled and supports the minimum ABI.
///
/// # Errors
/// Returns `SandboxUnavailable` with a remediation if Landlock is absent,
/// disabled at boot, or too old.
pub fn check_available() -> Result<(), SandboxError> {
    crate::linux_landlock::abi_version().map(|_| ())
}

/// Add all filesystem rules for `config` to `ruleset`.
///
/// * `read_files` - the files below `/sys` that the base reads (see
///   [`base_read_files`](super::base::base_read_files)).
pub(super) fn add_ruleset_rules(
    ruleset: &mut impl RuleSink,
    config: &SandboxConfig,
    path_dirs: &[PathBuf],
    read_files: &[PathBuf],
    resolv_target: Option<&Path>,
) {
    // The workspace of `pent run -w`: each right, also exec, for this run.
    // Without the flag it is not in the base.
    if let Some(workspace) = &config.workspace {
        ruleset.add_rule(workspace, access::ALL);
    }
    for mount in &config.mounts {
        let a = if mount.readonly {
            access::READ
        } else {
            access::ALL
        };
        ruleset.add_rule(&mount.path, a);
    }

    // Configured SandboxPaths (from profiles and TOML config).
    // traversal = ReadDir only (stat/list, no file reads or exec).
    // read = ReadFile | ReadDir (config files, libraries, data; no exec).
    // execute = ReadDir | Execute (binary directories, installed tools; no ReadFile).
    // read_write = all access rights.
    let (traversal, read, execute, rw) = config.paths.expand_paths();
    for (path, _) in &traversal {
        ruleset.add_rule(path, access::TRAVERSAL);
    }
    for (path, _) in &read {
        ruleset.add_rule(path, access::READ);
    }
    for (path, _) in &execute {
        ruleset.add_rule(path, access::EXECUTE_ONLY);
    }
    for (path, _) in &rw {
        ruleset.add_rule(path, access::ALL);
    }
    // PATH directories and system libraries: the dynamic linker must open()
    // binaries and shared libraries, so these get ReadFile too.
    for path_dir in path_dirs {
        ruleset.add_rule(path_dir, access::READ_EXECUTE);
    }
    for p in SYSTEM_PATHS {
        ruleset.add_rule(Path::new(p), access::READ_EXECUTE);
    }
    for p in TEMP_PATHS.iter().chain(DEV_RW_PATHS) {
        ruleset.add_rule(Path::new(p), access::ALL);
    }
    for p in DEV_READ_PATHS.iter().chain(PROC_PATHS) {
        ruleset.add_rule(Path::new(p), access::READ);
    }
    for p in read_files {
        ruleset.add_rule(p, access::READ);
    }
    // The `resolv.conf` of the proxy. On a host with `systemd-resolved`,
    // `/etc/resolv.conf` is a symbolic link into `/run`, and the target is
    // inside the private tmpfs of `/run`. No rule above covers that path,
    // and Landlock then refuses the read with `EACCES`. The child adds the
    // rule after the mounts, so the rule binds to the inode of the file of
    // pent (see `resolv_bind` and `PreparedRuleset::apply_in_child`).
    if let Some(path) = resolv_target {
        ruleset.add_rule(path, access::READ);
    }
}

/// Build the Landlock ruleset for `config` (test helper).
///
/// # Errors
/// Returns `SandboxUnavailable` if Landlock is not usable.
#[cfg(test)]
pub fn build_landlock_ruleset(
    config: &SandboxConfig,
    path_dirs: &[PathBuf],
) -> Result<PreparedRuleset, SandboxError> {
    let mut ruleset = PreparedRuleset::create()?;
    add_ruleset_rules(&mut ruleset, config, path_dirs, &base_read_files(), None);
    Ok(ruleset)
}
