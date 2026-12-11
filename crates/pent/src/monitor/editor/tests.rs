use std::path::Path;

use super::*;

#[test]
fn the_editor_comes_from_visual_then_editor_then_vi() {
    let some = |s: &str| Some(s.to_string());
    assert_eq!(editor_words(some("code -w"), some("nano")), ["code", "-w"]);
    assert_eq!(editor_words(some("  "), some("nano")), ["nano"]);
    assert_eq!(editor_words(None, None), ["vi"]);
}

/// The arguments of the command, as text.
fn args(words: &[&str]) -> Vec<String> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    command_for(&words, Path::new("/h/x; rm -rf ~"))
        .unwrap()
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn vim_opens_read_only_with_no_modelines_and_the_path_is_one_argument() {
    assert_eq!(
        args(&["/usr/bin/nvim"]),
        ["-R", "--cmd", "set nomodeline", "/h/x; rm -rf ~"]
    );
    assert_eq!(args(&["vi"]), ["-R", "/h/x; rm -rf ~"]);
    assert_eq!(args(&["code", "-w"]), ["-w", "/h/x; rm -rf ~"]);
}

#[tokio::test]
async fn a_file_that_does_not_exist_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("new.txt");
    let opened = open(&missing).await;
    assert!(
        opened
            .as_ref()
            .is_err_and(|e| e.contains("does not exist yet")),
        "{opened:?}"
    );
}
