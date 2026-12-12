//! The global policy file.

use super::*;

#[test]
fn a_missing_policy_is_empty_and_a_bad_one_names_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(POLICY_FILE);
    assert_eq!(
        load_global_policy(&path, None).unwrap(),
        GlobalPolicy::default()
    );
    std::fs::write(&path, "version = 2\n[nothing]\n").unwrap();
    let err = load_global_policy(&path, None).unwrap_err().to_string();
    assert!(err.contains(&path.display().to_string()), "{err}");
    assert!(err.contains("nothing"), "{err}");
    std::fs::write(
        &path,
        "version = 2\n[default.network]\ndefault = \"deny\"\n",
    )
    .unwrap();
    let policy = load_global_policy(&path, None).unwrap();
    assert_eq!(
        policy.default.defaults.network,
        Some(pent_rules::PolicyVerdict::Deny)
    );
}
