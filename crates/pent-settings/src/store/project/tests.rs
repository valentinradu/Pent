//! The project policies of a workspace.

use super::*;

#[test]
fn pent_looks_in_the_workspace_and_its_parents_below_home() {
    let home = Path::new("/home/u");
    let dirs = project_dirs(Path::new("/home/u/src/app"), Some(home));
    assert_eq!(
        dirs,
        [
            PathBuf::from("/home/u/src/app"),
            PathBuf::from("/home/u/src")
        ]
    );
    assert_eq!(
        project_dirs(Path::new("/srv/app"), Some(home)),
        [PathBuf::from("/srv/app")]
    );
    assert_eq!(
        project_dirs(Path::new("/home/u"), Some(home)),
        [PathBuf::from("/home/u")]
    );
    assert_eq!(
        project_dirs(Path::new("/home/u/app"), None),
        [PathBuf::from("/home/u/app")]
    );
}

#[test]
fn a_project_policy_is_read_and_a_link_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(load_project_policy(dir.path(), None).unwrap(), None);
    let file = dir.path().join(PROJECT_FILE);
    std::fs::write(&file, "version = 2\n[files]\ndeny.read = [\"./.env\"]\n").unwrap();
    let policy = load_project_policy(dir.path(), None).unwrap().unwrap();
    assert_eq!(policy.body.rules.len(), 1);
    assert_eq!(policy.dir, dir.path());
    std::fs::write(&file, "version = 2\n[network]\nallow = [\"a.com\"]\n").unwrap();
    let err = load_project_policy(dir.path(), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("cannot allow"), "{err}");
    assert!(err.contains(&file.display().to_string()), "{err}");
    let other = dir.path().join("other.toml");
    std::fs::rename(&file, &other).unwrap();
    std::os::unix::fs::symlink(&other, &file).unwrap();
    assert!(load_project_policy(dir.path(), None).is_err());
}
