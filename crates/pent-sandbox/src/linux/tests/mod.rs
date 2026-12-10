//! The tests of the Linux sandbox, with their shared helpers: the test
//! directories, the test configurations and the programs of `PATH`.

mod masks;
mod orphans;
mod private_dirs;
mod proc;
mod resolv;
mod rules;
mod spawn;
mod stub;

use super::*;
use super::{
    areas::*, base::*, binds::*, machine_id::*, masks::*, orphans::*, private::*, probe::*,
    procfs::*, raw::*, resolv::*, ruleset::*, spawn::*,
};
use crate::linux_landlock::access;
use crate::{NetworkMode, SandboxConfig, SandboxError, SandboxPaths};
use pent_rules::{ESCAPE_SOCKETS, RESOLVER_SOCKETS};
use serial_test::serial;
use std::ffi::CString;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TestDirs {
    workspace: PathBuf,
    _temp: TempDir,
}

fn make_test_dirs() -> TestDirs {
    #[allow(clippy::unwrap_used)] // infra-only helper, no meaningful error recovery
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).ok();
    TestDirs {
        workspace,
        _temp: temp,
    }
}

fn make_test_config() -> SandboxConfig {
    SandboxConfig::new(
        PathBuf::from("/tmp/test-workspace"),
        SandboxPaths::default(),
        PathBuf::from("/tmp/test-workspace"),
    )
}

/// A configuration with the workspace under `/tmp`.
fn private_test_config(workspace: &Path) -> SandboxConfig {
    SandboxConfig::new(
        workspace.to_path_buf(),
        SandboxPaths::default(),
        workspace.to_path_buf(),
    )
}

/// Find `name` in PATH (like `which`). Returns `None` if it is absent.
fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    })
}

/// PATH-like directories for a test binary: its directory and the
/// directory of its canonical target.
fn test_path_dirs(bin: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = bin.parent().map(Path::to_path_buf).into_iter().collect();
    if let Some(real) = std::fs::canonicalize(bin)
        .ok()
        .and_then(|r| r.parent().map(Path::to_path_buf))
    {
        v.push(real);
    }
    v.push(PathBuf::from("/usr/bin"));
    v.push(PathBuf::from("/bin"));
    v
}
