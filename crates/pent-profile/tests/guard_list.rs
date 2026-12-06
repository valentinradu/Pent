//! The guard list: each sensitive location that the design names gets the
//! class of its kind of access (`docs/security/rules.md`).
//!
//! A test with `#[ignore = "GAP G-<n>: ..."]` shows a location that the
//! list does not cover now. Its assertion fails. Run it with
//! `cargo test -p pent-profile --test guard_list -- --include-ignored`.

use std::path::{Path, PathBuf};

use pent_profile::{classify, guard_rules, guard_rules_with, GuardAccess, GuardClass};

const HOME: &str = "/home/u";

// ── Property 4: guard coverage ───────────────────────────────────────────────

/// One row of the guard table: a path below the home directory (or an
/// absolute binary path for `ExecName`), the access, and the class that the
/// guard must give.
type GuardRow = (&'static str, GuardAccess, Option<GuardClass>);

fn guard_class(rel: &str, access: GuardAccess) -> Option<GuardClass> {
    let home = Path::new(HOME);
    let path = if rel.starts_with('/') {
        PathBuf::from(rel)
    } else {
        home.join(rel)
    };
    classify(&guard_rules(home), &path, access)
}

/// Return the rows whose class is not the expected class.
fn guard_mismatches(rows: &[GuardRow]) -> Vec<String> {
    rows.iter()
        .filter_map(|&(rel, access, expected)| {
            let got = guard_class(rel, access);
            (got != expected)
                .then(|| format!("{rel} {access:?}: expected {expected:?}, got {got:?}"))
        })
        .collect()
}

#[track_caller]
fn assert_guard(rows: &[GuardRow]) {
    let bad = guard_mismatches(rows);
    assert!(bad.is_empty(), "{bad:#?}");
}

use GuardAccess::{ExecName, Read as R, Write as W};
use GuardClass::{Credential as Cred, PentFiles as Pent, Persistence as Pers};

/// The locations that the design and the guard list name. This is a
/// regression test: each row holds now.
#[test]
fn p4_guard_covers_the_named_locations() {
    assert_guard(&[
        // Credentials (read).
        (".ssh/id_ed25519", R, Some(Cred)),
        (".ssh/id_rsa", R, Some(Cred)),
        (".ssh/id_ecdsa_sk", R, Some(Cred)),
        (".ssh/id_ed25519.pub", R, None),
        (".ssh/known_hosts", R, None),
        (".aws/credentials", R, Some(Cred)),
        (".aws/sso/cache/x.json", R, Some(Cred)),
        (".netrc", R, Some(Cred)),
        (".git-credentials", R, Some(Cred)),
        (".config/gh/hosts.yml", R, Some(Cred)),
        (".kube/config", R, Some(Cred)),
        (".docker/config.json", R, Some(Cred)),
        (".npmrc", R, Some(Cred)),
        (".pypirc", R, Some(Cred)),
        (".cargo/credentials.toml", R, Some(Cred)),
        (".cargo/credentials", R, Some(Cred)),
        (".gem/credentials", R, Some(Cred)),
        (
            ".config/gcloud/application_default_credentials.json",
            R,
            Some(Cred),
        ),
        (".azure/msal_token_cache.json", R, Some(Cred)),
        (".gnupg/private-keys-v1.d/x.key", R, Some(Cred)),
        (".password-store/x.gpg", R, Some(Cred)),
        (".local/share/keyrings/login.keyring", R, Some(Cred)),
        (".local/share/kwalletd/kdewallet.kwl", R, Some(Cred)),
        (".mozilla/firefox/x.default/logins.json", R, Some(Cred)),
        (".config/google-chrome/Default/Login Data", R, Some(Cred)),
        (".config/chromium/Default/Cookies", R, Some(Cred)),
        (
            ".config/BraveSoftware/Brave-Browser/Default/Login Data",
            R,
            Some(Cred),
        ),
        // Persistence (write).
        (".bashrc", W, Some(Pers)),
        (".bash_profile", W, Some(Pers)),
        (".bash_login", W, Some(Pers)),
        (".bash_logout", W, Some(Pers)),
        (".profile", W, Some(Pers)),
        (".zshrc", W, Some(Pers)),
        (".zprofile", W, Some(Pers)),
        (".zshenv", W, Some(Pers)),
        (".zlogin", W, Some(Pers)),
        (".ssh/authorized_keys", W, Some(Pers)),
        (".ssh/config", W, Some(Pers)),
        (".ssh/rc", W, Some(Pers)),
        (".gitconfig", W, Some(Pers)),
        (".config/git/config", W, Some(Pers)),
        (".config/fish/config.fish", W, Some(Pers)),
        (".config/autostart/x.desktop", W, Some(Pers)),
        (".config/systemd/user/x.service", W, Some(Pers)),
        (".config/environment.d/x.conf", W, Some(Pers)),
        (".local/bin/git", W, Some(Pers)),
        // Persistence is write only: a read of an rc file is normal.
        (".bashrc", R, None),
        // Pent's own files (write), at the default locations.
        (".config/pent/trusted.toml", W, Some(Pent)),
        (".config/pent/profiles/x.toml", W, Some(Pent)),
        (".local/state/pent/drafts/x.toml", W, Some(Pent)),
        // Privilege escalation (exec by name, anywhere).
        (
            "/usr/bin/sudo",
            ExecName,
            Some(GuardClass::PrivilegeEscalation),
        ),
        (
            "/run/wrappers/bin/su",
            ExecName,
            Some(GuardClass::PrivilegeEscalation),
        ),
        (
            "/usr/bin/pkexec",
            ExecName,
            Some(GuardClass::PrivilegeEscalation),
        ),
        (
            "/usr/bin/doas",
            ExecName,
            Some(GuardClass::PrivilegeEscalation),
        ),
        (
            "/usr/bin/run0",
            ExecName,
            Some(GuardClass::PrivilegeEscalation),
        ),
    ]);
}

#[test]
fn p4_gap_xdg_git_credentials() {
    assert_guard(&[(".config/git/credentials", R, Some(Cred))]);
}

#[test]
fn p4_gap_terraform_and_vault_tokens() {
    assert_guard(&[
        (".terraform.d/credentials.tfrc.json", R, Some(Cred)),
        (".vault-token", R, Some(Cred)),
    ]);
}

#[test]
fn p4_gap_ssh_keys_with_other_names() {
    assert_guard(&[
        (".ssh/github_rsa", R, Some(Cred)),
        (".ssh/work.pem", R, Some(Cred)),
        (".ssh/deploy_key", R, Some(Cred)),
        (".ssh/keys/id_ed25519", R, Some(Cred)),
    ]);
}

#[test]
fn p4_gap_other_credential_stores() {
    assert_guard(&[
        (".config/op/config", R, Some(Cred)),
        (".config/containers/auth.json", R, Some(Cred)),
        (".config/rclone/rclone.conf", R, Some(Cred)),
        (".pgpass", R, Some(Cred)),
        (".my.cnf", R, Some(Cred)),
        (".s3cfg", R, Some(Cred)),
        (".oci/config", R, Some(Cred)),
        (".config/sops/age/keys.txt", R, Some(Cred)),
        (".config/hub", R, Some(Cred)),
        (".config/glab-cli/config.yml", R, Some(Cred)),
    ]);
}

#[test]
fn p4_gap_shell_history() {
    assert_guard(&[
        (".bash_history", R, Some(Cred)),
        (".zsh_history", R, Some(Cred)),
        (".local/share/fish/fish_history", R, Some(Cred)),
        (".python_history", R, Some(Cred)),
        (".psql_history", R, Some(Cred)),
    ]);
}

#[test]
fn p4_gap_other_shell_rc_files() {
    assert_guard(&[
        (".bash_aliases", W, Some(Pers)),
        (".zlogout", W, Some(Pers)),
        (".config/nushell/config.nu", W, Some(Pers)),
        (".xonshrc", W, Some(Pers)),
        (".kshrc", W, Some(Pers)),
        (".mkshrc", W, Some(Pers)),
        (".tcshrc", W, Some(Pers)),
        (".cshrc", W, Some(Pers)),
        (".config/zsh/.zshrc", W, Some(Pers)),
    ]);
}

#[test]
fn p4_gap_session_startup_files() {
    assert_guard(&[
        (".pam_environment", W, Some(Pers)),
        (".xprofile", W, Some(Pers)),
        (".xinitrc", W, Some(Pers)),
        (".xsession", W, Some(Pers)),
        (".xsessionrc", W, Some(Pers)),
        (".ssh/environment", W, Some(Pers)),
    ]);
}

#[test]
fn p4_gap_other_path_directories() {
    assert_guard(&[
        ("bin/git", W, Some(Pers)),
        (".cargo/bin/git", W, Some(Pers)),
        ("go/bin/git", W, Some(Pers)),
        (".npm-global/bin/git", W, Some(Pers)),
    ]);
}

#[test]
fn p4_gap_tool_configs_that_run_code() {
    assert_guard(&[
        (
            ".local/lib/python3.12/site-packages/usercustomize.py",
            W,
            Some(Pers),
        ),
        (
            ".local/lib/python3.12/site-packages/evil.pth",
            W,
            Some(Pers),
        ),
        (".vimrc", W, Some(Pers)),
        (".config/nvim/init.lua", W, Some(Pers)),
        (".emacs.d/init.el", W, Some(Pers)),
        (".cargo/config.toml", W, Some(Pers)),
        (".npmrc", W, Some(Pers)),
        (".git-templates/hooks/post-checkout", W, Some(Pers)),
        (".config/git/hooks/pre-commit", W, Some(Pers)),
        (".config/direnv/direnvrc", W, Some(Pers)),
    ]);
}

/// H-14. `$XDG_CONFIG_HOME` moves the whole configuration directory of the
/// user, not only the files of pent. A rule that names `~/.config/fish` or
/// `~/.config/autostart` must then protect the real directory, else the
/// program writes a start file that the next login runs.
///
/// `guard_rules_with` moves each rule below `.config` and `.local/state` to
/// the real directories of the user, not only the `PentFiles` rules (H-14,
/// fixed in `918b6db`). See CL-9 in `docs/security/rules.md`.
#[test]
fn p4_persistence_rules_follow_the_xdg_config_directory() {
    let home = Path::new(HOME);
    let xdg_config = home.join("dotfiles/config");
    let xdg_state = home.join("dotfiles/state");
    let rules = guard_rules_with(home, &[xdg_config.join("pent"), xdg_state.join("pent")]);
    // The files of pent move. This part holds today (H-11).
    assert_eq!(
        classify(
            &rules,
            &xdg_config.join("pent/trusted.toml"),
            GuardAccess::Write
        ),
        Some(GuardClass::PentFiles)
    );
    // Each other rule below ~/.config must move with it.
    let bad: Vec<String> = [
        "fish/config.fish",
        "nushell/config.nu",
        "autostart/x.desktop",
        "systemd/user/x.service",
        "environment.d/x.conf",
        "direnv/direnvrc",
        "nvim/init.lua",
        "cron/x",
    ]
    .iter()
    .filter(|rel| {
        classify(&rules, &xdg_config.join(rel), GuardAccess::Write) != Some(GuardClass::Persistence)
    })
    .map(|rel| format!("{} is not protected", xdg_config.join(rel).display()))
    .collect();
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn p4_gap_schedulers() {
    assert_guard(&[
        ("/usr/bin/crontab", ExecName, Some(Pers)),
        ("/usr/bin/at", ExecName, Some(Pers)),
        ("/usr/bin/systemd-run", ExecName, Some(Pers)),
        (".config/cron/x", W, Some(Pers)),
    ]);
}
