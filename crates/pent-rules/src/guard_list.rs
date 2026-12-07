//! The guard list: each sensitive location that the design names gets the
//! class of its kind of access (`docs/security/rules.md`).
//!
//! These tests were the integration test `tests/guard_list.rs`. The guard
//! list is internal to the crate since step 9.2, so they are unit tests now.
//! Run them with `cargo test -p pent-rules --lib guard_list::`.
//!
//! A test with `#[ignore = "GAP G-<n>: ..."]` shows a location that the
//! list does not cover now. Its assertion fails. Run it with
//! `cargo test -p pent-rules --lib guard_list:: -- --include-ignored`.

use std::path::{Path, PathBuf};

use crate::class::Class;
use crate::guard::{
    classify, guard_rules, guard_rules_with, GuardAccess, CREDENTIAL, PERSISTENCE,
    PRIVILEGE_ESCALATION,
};

const HOME: &str = "/home/u";

// ── Property 4: guard coverage ───────────────────────────────────────────────

/// One row of the guard table: a path below the home directory (or an
/// absolute binary path for `ExecName`), the access, and the class that the
/// guard must give.
type GuardRow = (&'static str, GuardAccess, Option<Class>);

fn guard_class(rel: &str, access: GuardAccess) -> Option<Class> {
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
const CRED: Option<Class> = Some(CREDENTIAL);
const PERS: Option<Class> = Some(PERSISTENCE);
const PENT: Option<Class> = Some(Class::Pent);
const ESCALATION: Option<Class> = Some(PRIVILEGE_ESCALATION);

/// The locations that the design and the guard list name. This is a
/// regression test: each row holds now.
#[test]
fn p4_guard_covers_the_named_locations() {
    assert_guard(&[
        // Credentials (read).
        (".ssh/id_ed25519", R, CRED),
        (".ssh/id_rsa", R, CRED),
        (".ssh/id_ecdsa_sk", R, CRED),
        (".ssh/id_ed25519.pub", R, None),
        (".ssh/known_hosts", R, None),
        (".aws/credentials", R, CRED),
        (".aws/sso/cache/x.json", R, CRED),
        (".netrc", R, CRED),
        (".git-credentials", R, CRED),
        (".config/gh/hosts.yml", R, CRED),
        (".kube/config", R, CRED),
        (".docker/config.json", R, CRED),
        (".npmrc", R, CRED),
        (".pypirc", R, CRED),
        (".cargo/credentials.toml", R, CRED),
        (".cargo/credentials", R, CRED),
        (".gem/credentials", R, CRED),
        (
            ".config/gcloud/application_default_credentials.json",
            R,
            CRED,
        ),
        (".azure/msal_token_cache.json", R, CRED),
        (".gnupg/private-keys-v1.d/x.key", R, CRED),
        (".password-store/x.gpg", R, CRED),
        (".local/share/keyrings/login.keyring", R, CRED),
        (".local/share/kwalletd/kdewallet.kwl", R, CRED),
        (".mozilla/firefox/x.default/logins.json", R, CRED),
        (".config/google-chrome/Default/Login Data", R, CRED),
        (".config/chromium/Default/Cookies", R, CRED),
        (
            ".config/BraveSoftware/Brave-Browser/Default/Login Data",
            R,
            CRED,
        ),
        // Persistence (write).
        (".bashrc", W, PERS),
        (".bash_profile", W, PERS),
        (".bash_login", W, PERS),
        (".bash_logout", W, PERS),
        (".profile", W, PERS),
        (".zshrc", W, PERS),
        (".zprofile", W, PERS),
        (".zshenv", W, PERS),
        (".zlogin", W, PERS),
        (".ssh/authorized_keys", W, PERS),
        (".ssh/config", W, PERS),
        (".ssh/rc", W, PERS),
        (".gitconfig", W, PERS),
        (".config/git/config", W, PERS),
        (".config/fish/config.fish", W, PERS),
        (".config/autostart/x.desktop", W, PERS),
        (".config/systemd/user/x.service", W, PERS),
        (".config/environment.d/x.conf", W, PERS),
        (".local/bin/git", W, PERS),
        // Persistence is write only: a read of an rc file is normal.
        (".bashrc", R, None),
        // Pent's own files (write), at the default locations.
        (".config/pent/trusted.toml", W, PENT),
        (".config/pent/profiles/x.toml", W, PENT),
        (".local/state/pent/drafts/x.toml", W, PENT),
        // Privilege escalation (exec by name, anywhere).
        ("/usr/bin/sudo", ExecName, ESCALATION),
        ("/run/wrappers/bin/su", ExecName, ESCALATION),
        ("/usr/bin/pkexec", ExecName, ESCALATION),
        ("/usr/bin/doas", ExecName, ESCALATION),
        ("/usr/bin/run0", ExecName, ESCALATION),
    ]);
}

#[test]
fn p4_gap_xdg_git_credentials() {
    assert_guard(&[(".config/git/credentials", R, CRED)]);
}

#[test]
fn p4_gap_terraform_and_vault_tokens() {
    assert_guard(&[
        (".terraform.d/credentials.tfrc.json", R, CRED),
        (".vault-token", R, CRED),
    ]);
}

#[test]
fn p4_gap_ssh_keys_with_other_names() {
    assert_guard(&[
        (".ssh/github_rsa", R, CRED),
        (".ssh/work.pem", R, CRED),
        (".ssh/deploy_key", R, CRED),
        (".ssh/keys/id_ed25519", R, CRED),
    ]);
}

#[test]
fn p4_gap_other_credential_stores() {
    assert_guard(&[
        (".config/op/config", R, CRED),
        (".config/containers/auth.json", R, CRED),
        (".config/rclone/rclone.conf", R, CRED),
        (".pgpass", R, CRED),
        (".my.cnf", R, CRED),
        (".s3cfg", R, CRED),
        (".oci/config", R, CRED),
        (".config/sops/age/keys.txt", R, CRED),
        (".config/hub", R, CRED),
        (".config/glab-cli/config.yml", R, CRED),
    ]);
}

#[test]
fn p4_gap_shell_history() {
    assert_guard(&[
        (".bash_history", R, CRED),
        (".zsh_history", R, CRED),
        (".local/share/fish/fish_history", R, CRED),
        (".python_history", R, CRED),
        (".psql_history", R, CRED),
    ]);
}

#[test]
fn p4_gap_other_shell_rc_files() {
    assert_guard(&[
        (".bash_aliases", W, PERS),
        (".zlogout", W, PERS),
        (".config/nushell/config.nu", W, PERS),
        (".xonshrc", W, PERS),
        (".kshrc", W, PERS),
        (".mkshrc", W, PERS),
        (".tcshrc", W, PERS),
        (".cshrc", W, PERS),
        (".config/zsh/.zshrc", W, PERS),
    ]);
}

#[test]
fn p4_gap_session_startup_files() {
    assert_guard(&[
        (".pam_environment", W, PERS),
        (".xprofile", W, PERS),
        (".xinitrc", W, PERS),
        (".xsession", W, PERS),
        (".xsessionrc", W, PERS),
        (".ssh/environment", W, PERS),
    ]);
}

#[test]
fn p4_gap_other_path_directories() {
    assert_guard(&[
        ("bin/git", W, PERS),
        (".cargo/bin/git", W, PERS),
        ("go/bin/git", W, PERS),
        (".npm-global/bin/git", W, PERS),
    ]);
}

#[test]
fn p4_gap_tool_configs_that_run_code() {
    assert_guard(&[
        (
            ".local/lib/python3.12/site-packages/usercustomize.py",
            W,
            PERS,
        ),
        (".local/lib/python3.12/site-packages/evil.pth", W, PERS),
        (".vimrc", W, PERS),
        (".config/nvim/init.lua", W, PERS),
        (".emacs.d/init.el", W, PERS),
        (".cargo/config.toml", W, PERS),
        (".npmrc", W, PERS),
        (".git-templates/hooks/post-checkout", W, PERS),
        (".config/git/hooks/pre-commit", W, PERS),
        (".config/direnv/direnvrc", W, PERS),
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
        Some(Class::Pent)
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
    .filter(|rel| classify(&rules, &xdg_config.join(rel), GuardAccess::Write) != Some(PERSISTENCE))
    .map(|rel| format!("{} is not protected", xdg_config.join(rel).display()))
    .collect();
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn p4_gap_schedulers() {
    assert_guard(&[
        ("/usr/bin/crontab", ExecName, PERS),
        ("/usr/bin/at", ExecName, PERS),
        ("/usr/bin/systemd-run", ExecName, PERS),
        (".config/cron/x", W, PERS),
    ]);
}
