//! The base of each sandbox: the system paths, the temporary paths, the
//! device nodes, `/proc` and the files below `/sys` that each program can
//! read.

use std::path::{Path, PathBuf};

/// System paths to allow read and execute access (programs, libraries,
/// config, etc.).
///
/// On NixOS, all binaries and libraries live in the immutable, world-readable
/// `/nix/store`. `/run/current-system` points into it. The setuid wrappers of
/// `/run/wrappers/bin` have no power: the child runs with `NO_NEW_PRIVS`. A
/// missing path is skipped.
///
/// A directory of `PATH` is in the base only when its canonical target is
/// inside one of these paths (see [`base_path_dirs`]).
pub(super) const SYSTEM_PATHS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/lib",
    "/lib64",
    "/usr/share",
    "/etc",
    "/nix/store",
    "/run/current-system",
    "/run/wrappers/bin",
];

/// Temp paths to allow read/write access. Each one is an empty private tmpfs
/// (see [`PRIVATE_DIRS`](super::private::PRIVATE_DIRS)).
pub(super) const TEMP_PATHS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

/// Device nodes with read/write access. `/dev/shm` is a temp path (see
/// [`TEMP_PATHS`]). `/dev/mqueue` is not in the list: add it to the
/// configuration if a tool needs it.
pub(crate) const DEV_RW_PATHS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/tty",
    "/dev/pts",
    "/dev/ptmx",
];

/// Device nodes with read-only access.
///
/// `/dev/fd` and `/dev/std*` are not in the list: they are symbolic links
/// into `/proc/self/fd`. The `/proc` rule covers the link, and Landlock does
/// not control pipes and sockets that a process opens through it.
pub(crate) const DEV_READ_PATHS: &[&str] = &["/dev/random", "/dev/urandom"];

/// Proc paths to allow read access.
pub(super) const PROC_PATHS: &[&str] = &["/proc"];

/// Sysfs paths to allow read access. A runtime sizes its thread pool from
/// the CPU files (`online`, `possible`, `cpu<N>/topology`). The limits of the
/// own cgroup come from [`cgroup_limit_files`].
const SYS_READ_PATHS: &[&str] = &["/sys/devices/system/cpu"];

/// The mount point of the unified cgroup hierarchy (cgroup v2).
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The files of a cgroup that hold its limits. A runtime reads them from
/// the own cgroup and from each parent (Go, the JVM, .NET), and takes the
/// smallest limit. `cgroup.procs` and the other lists of processes are not
/// here: they name the processes of the host in the same cgroup.
const CGROUP_LIMIT_FILES: &[&str] = &[
    "cgroup.controllers",
    "cpu.max",
    "cpu.weight",
    "cpuset.cpus.effective",
    "cpuset.mems.effective",
    "memory.high",
    "memory.low",
    "memory.max",
    "memory.min",
    "memory.swap.max",
    "pids.max",
];

/// Return the paths below `/sys` that the base gives for read: the CPU
/// files and the limit files of the own cgroup. The function reads
/// `/proc/self/cgroup` and the cgroup tree, so a spawn calls it one time.
pub(super) fn base_read_files() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = SYS_READ_PATHS.iter().map(PathBuf::from).collect();
    paths.extend(cgroup_limit_files());
    paths
}

/// Return the path of the own cgroup in the unified hierarchy, relative to
/// its root, from `proc_cgroup` (the text of `/proc/self/cgroup`).
///
/// Only the line of cgroup v2 (`0::/path`) counts. A path that is not
/// absolute, or that has a `.` or a `..` component, gives `None`.
pub(super) fn unified_cgroup(proc_cgroup: &str) -> Option<PathBuf> {
    use std::path::Component;
    let path = Path::new(proc_cgroup.lines().find_map(|l| l.strip_prefix("0::"))?);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return None;
    }
    path.strip_prefix("/").ok().map(Path::to_path_buf)
}

/// Return each file of [`CGROUP_LIMIT_FILES`] that exists in the cgroup
/// `cgroup` below `root`, or in a parent of it up to `root`.
pub(super) fn cgroup_limit_files_in(root: &Path, cgroup: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in cgroup.ancestors() {
        for name in CGROUP_LIMIT_FILES {
            let file = root.join(dir).join(name);
            if file.is_file() {
                files.push(file);
            }
        }
    }
    files
}

/// Return the limit files of the own cgroup and of its parents.
///
/// The child stays in the cgroup of pent, so the parent reads its own
/// `/proc/self/cgroup`. A host without the unified hierarchy at
/// [`CGROUP_ROOT`] (cgroup v1) gives no file.
fn cgroup_limit_files() -> Vec<PathBuf> {
    let root = Path::new(CGROUP_ROOT);
    if !root.join("cgroup.controllers").is_file() {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string("/proc/self/cgroup") else {
        return Vec::new();
    };
    unified_cgroup(&text).map_or_else(Vec::new, |cgroup| cgroup_limit_files_in(root, &cgroup))
}

/// Return the directories of `path_env` (a `PATH` value) that the base
/// holds, each with its canonical target.
///
/// A directory is in the base only when its canonical target is inside a
/// system path of [`SYSTEM_PATHS`]. A link such as `~/.nix-profile/bin`
/// reaches `/nix/store` and stays. A directory such as `~/.local/bin`,
/// `~/.cargo/bin` or `/usr/local/bin` is not in the base: an access there
/// needs a rule or a flag.
pub(crate) fn base_path_dirs(path_env: &str) -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = SYSTEM_PATHS
        .iter()
        .map(PathBuf::from)
        .flat_map(|p| pent_rules::PathForms::of(p).into_paths())
        .collect();
    let mut dirs: Vec<PathBuf> = Vec::new();
    for dir in crate::env::resolve_path_dirs_from(path_env) {
        let forms = pent_rules::PathForms::of(dir);
        let Some(real) = forms.real() else {
            continue;
        };
        if !roots.iter().any(|root| real.starts_with(root)) {
            continue;
        }
        for path in forms.into_paths() {
            if !dirs.contains(&path) {
                dirs.push(path);
            }
        }
    }
    dirs
}
