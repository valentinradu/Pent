//! The directories of one test and the `pent` command in them.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

use super::super::PENT;
use super::process::{clean_env, detach_from_terminal};
use super::TestResult;

/// The directories of one test.
pub struct TestEnv {
    _dir: TempDir,
    _runtime: TempDir,
    /// The root of the test. It contains `home` and `ws`. The sandbox does
    /// not give access to other paths in it.
    pub root: PathBuf,
    /// The value of `XDG_RUNTIME_DIR`: a short directory in `/tmp`, because
    /// the path of the socket of pentd has at most 107 bytes. Thus the
    /// pentd of a test never touches the pentd of the user.
    pub runtime: PathBuf,
    /// The value of `HOME`.
    pub home: PathBuf,
    /// The workspace: the current directory of pent.
    pub ws: PathBuf,
}

impl TestEnv {
    /// Make new empty directories for one test.
    ///
    /// # Errors
    /// Returns an error if a directory cannot be made.
    pub fn new() -> std::io::Result<Self> {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join("e2e");
        std::fs::create_dir_all(&base)?;
        let dir = tempfile::Builder::new().prefix("t-").tempdir_in(&base)?;
        // The sandbox resolves symbolic links, thus the tests use the
        // canonical paths.
        let root = dir.path().canonicalize()?;
        let home = root.join("home");
        let ws = root.join("ws");
        std::fs::create_dir_all(&home)?;
        std::fs::create_dir_all(&ws)?;
        let runtime_dir = super::super::runtime_dir()?;
        let runtime = runtime_dir.path().to_path_buf();
        Ok(Self {
            _dir: dir,
            _runtime: runtime_dir,
            runtime,
            root,
            home,
            ws,
        })
    }

    /// The value of `XDG_CONFIG_HOME`.
    pub fn config_dir(&self) -> PathBuf {
        self.home.join(".config")
    }

    /// The value of `XDG_STATE_HOME`.
    pub fn state_dir(&self) -> PathBuf {
        self.home.join(".local/state")
    }

    /// The path of `rel` in the home directory.
    pub fn home_path(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }

    /// Write `content` to `rel` in the home directory. Make the parent
    /// directories.
    ///
    /// # Errors
    /// Returns an error if the write fails.
    pub fn write_home(&self, rel: &str, content: &str) -> std::io::Result<PathBuf> {
        let path = self.home_path(rel);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&path, content)?;
        Ok(path)
    }

    /// A `pent` command with the environment of the test, without a
    /// terminal. The current directory is the workspace and stdin is empty.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = self.raw_command(args);
        cmd.stdin(Stdio::null());
        detach_from_terminal(&mut cmd);
        cmd
    }

    /// A `pent` command with the environment of the test. The caller sets
    /// the standard streams and the session.
    fn raw_command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(PENT);
        clean_env(&mut cmd)
            .args(args)
            .current_dir(&self.ws)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.config_dir())
            .env("XDG_STATE_HOME", self.state_dir())
            .env("XDG_RUNTIME_DIR", &self.runtime)
            // `pent run` starts pentd when no pentd runs. A short linger
            // makes that pentd stop soon after the test.
            .env("PENTD_LINGER_MS", "200")
            // A refused file asks. Nobody answers in most
            // tests, so the question ends soon with a refusal.
            .env("PENT_QUESTION_LIMIT_MS", "300");
        cmd
    }

    /// Run `pent` with `args` and return its output.
    ///
    /// # Errors
    /// Returns an error if pent cannot start.
    pub fn pent(&self, args: &[&str]) -> std::io::Result<Output> {
        self.command(args).output()
    }

    /// Keep pentd from starting for the runs of this test. See
    /// [`super::super::block_pentd`].
    ///
    /// # Errors
    /// Returns an error if the directory or the file cannot be made.
    pub fn block_pentd(&self) -> std::io::Result<()> {
        super::super::block_pentd(&self.runtime)
    }

    /// The rule file of `key`.
    pub fn rules_path(&self, key: &str) -> PathBuf {
        self.state_dir().join(format!("pent/rules/{key}.toml"))
    }

    /// Write the allow rules `targets` as the rule file of `key`. See
    /// [`super::super::rule_file_text`] for the form of a target.
    ///
    /// # Errors
    /// Returns an error if a target is not valid or the file cannot be
    /// written.
    pub fn install_rules(&self, key: &str, targets: &[&str]) -> TestResult {
        super::super::write_rule_file(
            &self.state_dir(),
            key,
            &super::super::rule_file_text(targets)?,
        )?;
        Ok(())
    }
}
