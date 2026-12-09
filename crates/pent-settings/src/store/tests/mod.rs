use super::*;
use std::path::Path;

#[test]
fn dirs_use_xdg_variables_and_defaults() {
    let home = Some(PathBuf::from("/home/u"));
    let d = PentDirs::from_vars(None, None, home.clone()).unwrap();
    assert_eq!(d.config, PathBuf::from("/home/u/.config/pent"));
    assert_eq!(d.state, PathBuf::from("/home/u/.local/state/pent"));
    assert_eq!(
        d.global_config(),
        PathBuf::from("/home/u/.config/pent/pent.toml")
    );

    let d = PentDirs::from_vars(Some("/c".into()), Some("/s".into()), home.clone()).unwrap();
    assert_eq!(d.config, PathBuf::from("/c/pent"));
    assert_eq!(d.state, PathBuf::from("/s/pent"));

    // A relative or empty value is ignored.
    let d = PentDirs::from_vars(Some("rel".into()), Some("".into()), home).unwrap();
    assert_eq!(d.config, PathBuf::from("/home/u/.config/pent"));
    assert_eq!(d.state, PathBuf::from("/home/u/.local/state/pent"));

    assert!(PentDirs::from_vars(None, Some("/s".into()), None).is_none());
    assert!(PentDirs::from_vars(Some("/c".into()), Some("/s".into()), None).is_some());
}

/// The one list of the directories of pent: the runtime directory, and
/// the config and the state directory when they are known.
#[test]
fn the_list_of_pent_dirs_holds_the_runtime_config_and_state() {
    let runtime = crate::RuntimeDir::from_var(Some("/run/user/1000".into()), 1000);
    let d = PentDirs::from_vars(Some("/c".into()), Some("/s".into()), None).unwrap();
    assert_eq!(
        PentDirs::all_of(Some(&d), &runtime),
        [
            runtime.path().to_path_buf(),
            PathBuf::from("/c/pent"),
            PathBuf::from("/s/pent")
        ]
    );
    assert_eq!(
        PentDirs::all_of(None, &runtime),
        [runtime.path().to_path_buf()]
    );
}

/// Only a missing file gives no rules. Another I/O error is an error,
/// so a rule file that pent cannot read never looks absent.
#[test]
fn a_file_that_pent_cannot_read_is_an_error_and_not_an_absence() {
    let root = tempfile::tempdir().unwrap();
    let store = RuleStore::new(&PentDirs {
        config: root.path().join("config/pent"),
        state: root.path().join("state/pent"),
    });
    let key: RuleKey = "claude".parse().unwrap();
    assert!(store.load(&key).unwrap().rules.is_empty());
    // A directory at the path of the file: the read fails, and it is
    // not a missing file.
    std::fs::create_dir_all(store.path(&key)).unwrap();
    assert!(store.load(&key).is_err());
}

/// `from_env` reads the XDG variables of the process and falls back to
/// the home directory.
#[test]
fn from_env_uses_the_variables_of_the_process() {
    let expected = PentDirs::from_vars(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("XDG_STATE_HOME"),
        dirs::home_dir(),
    );
    assert_eq!(PentDirs::from_env(), expected);
}

mod rules;
