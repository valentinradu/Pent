//! The guard list: the dangerous locations (credentials, files that run code
//! later, the files of pent, the tools of privilege escalation).
//!
//! The classes of [`crate::class`] read it: an access to such a location is
//! sensitive, so only the human answers it, and only with its exact target,
//! and no width of a menu covers it. An access to a file of pent is in the
//! pent class: nobody answers it.
//!
//! Each rule carries its [`Class`] directly. Only the classes use the list,
//! so the module is internal to the crate.

use std::path::{Path, PathBuf};

use crate::class::{Class, Sensitive};

/// The class of a credential rule.
pub(crate) const CREDENTIAL: Class = Class::Sensitive(Sensitive::Credential);

/// The class of a persistence rule.
pub(crate) const PERSISTENCE: Class = Class::Sensitive(Sensitive::Persistence);

/// The class of a rule for a tool of privilege escalation.
pub(crate) const PRIVILEGE_ESCALATION: Class = Class::Sensitive(Sensitive::PrivilegeEscalation);

/// The access that a guard rule puts in its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardAccess {
    /// A read of the content.
    Read,
    /// A write, a creation or a deletion.
    Write,
    /// An exec of a binary with this file name, wherever it is. The
    /// `NO_NEW_PRIVS` flag already makes a setuid binary fail.
    ExecName,
}

/// The paths that a guard rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuardTarget {
    /// One file or directory (only the path itself).
    Exact(PathBuf),
    /// A directory and all paths below it.
    Subtree(PathBuf),
    /// The files below `dir` whose name matches `prefix` and does not end
    /// with `exclude_suffix` (for example SSH private keys: prefix `id_`,
    /// exclude `.pub`).
    ///
    /// `prefix` is a file name prefix. A `prefix` that starts with `*` is a
    /// file name suffix instead: `*_rsa` matches `github_rsa`. See
    /// [`name_matches`].
    ///
    /// The rule matches a file at any depth below `dir`, also a file that
    /// the program makes during the run. The classes use the full rule, so
    /// a matched access is always sensitive. See `docs/security/rules.md`.
    FilesInDir {
        /// The directory.
        dir: PathBuf,
        /// The file name prefix, or `*` and a file name suffix.
        prefix: String,
        /// A file name suffix that the rule does not match.
        exclude_suffix: Option<String>,
    },
    /// A binary with this file name (for [`GuardAccess::ExecName`]).
    BinaryName(String),
}

/// One guard rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuardRule {
    /// The class of a matched access: [`Class::Sensitive`] or
    /// [`Class::Pent`], never [`Class::Normal`].
    pub(crate) class: Class,
    /// The access that the rule matches.
    pub(crate) access: GuardAccess,
    /// The matched paths.
    pub(crate) target: GuardTarget,
}

impl GuardRule {
    /// Return true if the rule matches `path` for an access of kind `access`.
    #[must_use]
    pub(crate) fn matches(&self, path: &Path, access: GuardAccess) -> bool {
        if access != self.access {
            return false;
        }
        match &self.target {
            GuardTarget::Exact(p) => path == p,
            GuardTarget::Subtree(p) => path.starts_with(p),
            GuardTarget::FilesInDir {
                dir,
                prefix,
                exclude_suffix,
            } => {
                path.starts_with(dir)
                    && path != dir
                    && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        name_matches(prefix, n)
                            && !exclude_suffix
                                .as_deref()
                                .is_some_and(|suffix| n.ends_with(suffix))
                    })
            }
            GuardTarget::BinaryName(name) => path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == name),
        }
    }
}

/// Return true if the file name `name` matches the pattern `pattern` of
/// [`GuardTarget::FilesInDir`].
///
/// A pattern without a leading `*` is a file name prefix: `id_` matches
/// `id_ed25519`. A pattern with a leading `*` is a file name suffix:
/// `*_rsa` matches `github_rsa`, and `*.pem` matches `work.pem`.
#[must_use]
pub(crate) fn name_matches(pattern: &str, name: &str) -> bool {
    pattern.strip_prefix('*').map_or_else(
        || name.starts_with(pattern),
        |suffix| name.ends_with(suffix),
    )
}

/// Return the class of `path` for `access`, if a rule matches.
#[must_use]
pub(crate) fn classify(rules: &[GuardRule], path: &Path, access: GuardAccess) -> Option<Class> {
    rules
        .iter()
        .find(|r| r.matches(path, access))
        .map(|r| r.class)
}

/// The file name patterns of an SSH private key. A key file has no fixed
/// name: `ssh-keygen -f github_rsa` and a downloaded `work.pem` are private
/// keys too. The public key has the suffix `.pub`, which the rule excludes.
const SSH_KEY_PATTERNS: &[&str] = &[
    "id_",
    "*_rsa",
    "*_dsa",
    "*_ecdsa",
    "*_ed25519",
    "*_key",
    "*.pem",
    "*.key",
];

/// The directories of the Python user site. A `.pth` file and
/// `usercustomize.py` run at the start of each Python process.
const PYTHON_USER_SITE_DIRS: &[&str] = &[".local/lib"];

/// The file name patterns that run code at the start of a Python process.
const PYTHON_STARTUP_PATTERNS: &[&str] = &["*.pth", "usercustomize.py", "sitecustomize.py"];

/// Return the guard rules for the home directory `home`.
///
/// The rules use the default locations (`~/.config/pent`,
/// `~/.local/state/pent`) for the files of pent. A caller that knows the
/// real directories must use [`guard_rules_with`]: with `$XDG_CONFIG_HOME`
/// or `$XDG_STATE_HOME`, the files of pent are in another place.
///
/// A path that does not exist on the host has no effect.
#[must_use]
pub(crate) fn guard_rules(home: &Path) -> Vec<GuardRule> {
    guard_rules_with(home, &[])
}

/// Return the guard rules for the home directory `home`, with one
/// pent rule ([`Class::Pent`]) for each directory in `pent_dirs`.
///
/// Give the real pent directories (`PentDirs::config` and
/// `PentDirs::state` of `pent-settings`). The default locations stay in the
/// list, so a duplicate directory is not a problem.
///
/// The other rules below `~/.config` (fish, autostart, systemd, git) still
/// use the default location. `$XDG_CONFIG_HOME` does not move them.
#[must_use]
pub(crate) fn guard_rules_with(home: &Path, pent_dirs: &[PathBuf]) -> Vec<GuardRule> {
    let roots = GuardRoots::new(home, pent_dirs);
    let mut rules = Vec::new();
    ssh_key_rules(&mut rules, &roots);
    credential_file_rules(&mut rules, &roots);
    credential_dir_rules(&mut rules, &roots);
    persistence_file_rules(&mut rules, &roots);
    persistence_dir_rules(&mut rules, &roots);
    python_startup_rules(&mut rules, &roots);
    scheduler_rules(&mut rules);
    pent_file_rules(&mut rules, &roots, pent_dirs);
    privilege_escalation_rules(&mut rules);
    rules
}

/// The roots of the paths of the guard rules: the home directory, and each
/// root that the user chose with the XDG variables.
struct GuardRoots<'a> {
    /// The home directory.
    home: &'a Path,
    /// The roots of `.config` and `.local/state` that the user chose.
    extra_config: Vec<PathBuf>,
}

impl<'a> GuardRoots<'a> {
    /// The roots for the home directory `home` and the pent directories
    /// `pent_dirs`.
    fn new(home: &'a Path, pent_dirs: &[PathBuf]) -> Self {
        // The rules below `.config` and `.local/state` must follow the XDG
        // variables: a user who sets `XDG_CONFIG_HOME` keeps the same files in
        // another place, and a guard that looks only below the home directory
        // then protects nothing. `pent_dirs` holds the directories of pent
        // itself (`<config>/pent` and `<state>/pent`), so their parents are the
        // roots that the user chose.
        let extra_config: Vec<PathBuf> = pent_dirs
            .iter()
            .filter(|d| d.file_name().is_some_and(|n| n == "pent"))
            .filter_map(|d| d.parent().map(Path::to_path_buf))
            .filter(|root| *root != home.join(".config") && *root != home.join(".local/state"))
            .collect();
        Self { home, extra_config }
    }

    /// Each path of a rule, below the home directory and below each root
    /// that the user chose.
    fn paths(&self, rel: &str) -> Vec<PathBuf> {
        let mut out = vec![self.home.join(rel)];
        for prefix in [".config/", ".local/state/"] {
            if let Some(rest) = rel.strip_prefix(prefix) {
                out.extend(self.extra_config.iter().map(|root| root.join(rest)));
            }
        }
        out
    }

    /// The path `rel` below the home directory only.
    fn in_home(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }
}

/// Add one guard rule to `rules`.
fn add(rules: &mut Vec<GuardRule>, class: Class, access: GuardAccess, target: GuardTarget) {
    rules.push(GuardRule {
        class,
        access,
        target,
    });
}

/// The credential reads: the SSH private keys.
fn ssh_key_rules(rules: &mut Vec<GuardRule>, roots: &GuardRoots<'_>) {
    use GuardAccess::Read;

    for pattern in SSH_KEY_PATTERNS {
        add(
            rules,
            CREDENTIAL,
            Read,
            GuardTarget::FilesInDir {
                dir: roots.in_home(".ssh"),
                prefix: (*pattern).to_string(),
                exclude_suffix: Some(".pub".to_string()),
            },
        );
    }
}

/// The credential reads: the files that hold a credential.
fn credential_file_rules(rules: &mut Vec<GuardRule>, roots: &GuardRoots<'_>) {
    use GuardAccess::Read;

    for exact in [
        ".aws/credentials",
        ".netrc",
        ".git-credentials",
        ".config/git/credentials",
        ".config/gh/hosts.yml",
        ".config/hub",
        ".config/glab-cli/config.yml",
        ".kube/config",
        ".docker/config.json",
        ".config/containers/auth.json",
        ".config/rclone/rclone.conf",
        ".config/sops/age/keys.txt",
        ".npmrc",
        ".pypirc",
        ".cargo/credentials.toml",
        ".cargo/credentials",
        ".gem/credentials",
        ".terraform.d/credentials.tfrc.json",
        ".vault-token",
        ".oci/config",
        ".pgpass",
        ".my.cnf",
        ".s3cfg",
        // The shell history often holds a token that the user typed. A
        // program that reads it gets the token without a prompt. The guard
        // makes it sensitive, so a shell asks before it reads its history.
        ".bash_history",
        ".zsh_history",
        ".python_history",
        ".psql_history",
        ".local/share/fish/fish_history",
    ] {
        for path in roots.paths(exact) {
            add(rules, CREDENTIAL, Read, GuardTarget::Exact(path));
        }
    }
}

/// The credential reads: the directories that hold credentials.
fn credential_dir_rules(rules: &mut Vec<GuardRule>, roots: &GuardRoots<'_>) {
    use GuardAccess::Read;

    for subtree in [
        ".aws/sso/cache",
        ".config/gcloud",
        ".config/op",
        ".azure",
        ".gnupg",
        ".password-store",
        ".local/share/keyrings",
        ".local/share/kwalletd",
        ".mozilla",
        ".config/google-chrome",
        ".config/chromium",
        ".config/BraveSoftware",
    ] {
        for path in roots.paths(subtree) {
            add(rules, CREDENTIAL, Read, GuardTarget::Subtree(path));
        }
    }
}

/// The persistence writes: the files that run code later.
fn persistence_file_rules(rules: &mut Vec<GuardRule>, roots: &GuardRoots<'_>) {
    use GuardAccess::Write;

    for exact in [
        // Shell start files.
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".bash_logout",
        ".bash_aliases",
        ".profile",
        ".zshrc",
        ".zprofile",
        ".zshenv",
        ".zlogin",
        ".zlogout",
        ".kshrc",
        ".mkshrc",
        ".tcshrc",
        ".cshrc",
        ".xonshrc",
        // Session start files.
        ".pam_environment",
        ".xprofile",
        ".xinitrc",
        ".xsession",
        ".xsessionrc",
        ".ssh/environment",
        ".ssh/authorized_keys",
        ".ssh/config",
        ".ssh/rc",
        // Files that run code at the next start of a tool.
        ".gitconfig",
        ".config/git/config",
        ".vimrc",
        ".cargo/config.toml",
        ".cargo/config",
        ".npmrc",
        ".direnvrc",
        ".config/direnv/direnvrc",
    ] {
        for path in roots.paths(exact) {
            add(rules, PERSISTENCE, Write, GuardTarget::Exact(path));
        }
    }
}

/// The persistence writes: the directories that hold code that runs later.
fn persistence_dir_rules(rules: &mut Vec<GuardRule>, roots: &GuardRoots<'_>) {
    use GuardAccess::Write;

    for subtree in [
        // Shell and session configuration.
        ".config/fish",
        ".config/nushell",
        // The common `$ZDOTDIR`. Another `$ZDOTDIR` is not in the list.
        ".config/zsh",
        ".config/autostart",
        ".config/systemd/user",
        ".config/environment.d",
        ".config/cron",
        // Directories of the `PATH`. A binary here (for example `git`) runs
        // later outside of the sandbox.
        "bin",
        ".local/bin",
        ".cargo/bin",
        "go/bin",
        ".npm-global/bin",
        ".yarn/bin",
        // Editor and tool configuration that runs code.
        ".config/nvim",
        ".emacs.d",
        ".git-templates",
        ".config/git/hooks",
    ] {
        for path in roots.paths(subtree) {
            add(rules, PERSISTENCE, Write, GuardTarget::Subtree(path));
        }
    }
}

/// The persistence writes: the files that run code at the start of a
/// Python process.
fn python_startup_rules(rules: &mut Vec<GuardRule>, roots: &GuardRoots<'_>) {
    use GuardAccess::Write;

    for dir in PYTHON_USER_SITE_DIRS {
        for pattern in PYTHON_STARTUP_PATTERNS {
            add(
                rules,
                PERSISTENCE,
                Write,
                GuardTarget::FilesInDir {
                    dir: roots.in_home(dir),
                    prefix: (*pattern).to_string(),
                    exclude_suffix: None,
                },
            );
        }
    }
}

/// The persistence execs: the schedulers.
fn scheduler_rules(rules: &mut Vec<GuardRule>) {
    use GuardAccess::ExecName;

    // Schedulers that keep their state outside of the home directory.
    for name in ["crontab", "at", "batch", "systemd-run"] {
        add(
            rules,
            PERSISTENCE,
            ExecName,
            GuardTarget::BinaryName(name.to_string()),
        );
    }
}

/// The files of pent: the pent class.
fn pent_file_rules(rules: &mut Vec<GuardRule>, roots: &GuardRoots<'_>, pent_dirs: &[PathBuf]) {
    use GuardAccess::Write;

    // The same list as the pent class (`class::PENT_HOME_DIRS`), so a menu
    // never offers a subtree that holds one of them.
    for subtree in crate::class::PENT_HOME_DIRS {
        add(
            rules,
            Class::Pent,
            Write,
            GuardTarget::Subtree(roots.in_home(subtree)),
        );
    }
    for dir in pent_dirs {
        add(rules, Class::Pent, Write, GuardTarget::Subtree(dir.clone()));
    }
}

/// The execs of the tools of privilege escalation.
fn privilege_escalation_rules(rules: &mut Vec<GuardRule>) {
    use GuardAccess::ExecName;

    for name in ["sudo", "su", "pkexec", "doas", "run0"] {
        add(
            rules,
            PRIVILEGE_ESCALATION,
            ExecName,
            GuardTarget::BinaryName(name.to_string()),
        );
    }
}

#[cfg(test)]
mod tests;
