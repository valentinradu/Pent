use std::path::Path;

use super::*;

#[test]
fn the_editor_comes_from_visual_then_editor_then_vi() {
    let some = |s: &str| Some(s.to_string());
    assert_eq!(editor_words(some("code -w"), some("nano")), ["code", "-w"]);
    assert_eq!(editor_words(some("  "), some("nano")), ["nano"]);
    assert_eq!(editor_words(None, None), ["vi"]);
}

/// The arguments of the command for an editor of the kind `kind`.
fn args(words: &[&str], kind: EditorKind) -> Vec<String> {
    let words: Vec<String> = words.iter().map(|w| (*w).to_string()).collect();
    command_for(&words, kind, Path::new("/h/x; rm -rf ~"))
        .unwrap()
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn vim_opens_read_only_with_no_modelines_and_the_path_is_one_argument() {
    assert_eq!(
        args(&["/usr/bin/nvim"], EditorKind::Vim),
        [
            "-R",
            "--cmd",
            "set nomodeline modelines=0",
            "--cmd",
            "autocmd BufReadPre * setlocal nomodeline | set modelines=0",
            "/h/x; rm -rf ~"
        ]
    );
    assert_eq!(args(&["vi"], EditorKind::Vi), ["-R", "/h/x; rm -rf ~"]);
    assert_eq!(
        args(&["code", "-w"], EditorKind::Other),
        ["-w", "/h/x; rm -rf ~"]
    );
}

/// The default `vi` is often vim: a link to it, or vim under the name
/// `vi`. Such a `vi` also gets no modelines; another `vi` stays a vi.
#[test]
fn a_vi_that_is_vim_gets_no_modelines() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, text: &[u8]| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    };
    let path_of = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    assert_eq!(editor_kind("nvim"), EditorKind::Vim);
    let minimal = file("vi", b"\x7fELF ... VIM - Vi IMproved 9.1 ...");
    assert_eq!(editor_kind(&minimal), EditorKind::Vim);
    let tiny = file("vim.tiny", b"\x7fELF");
    std::fs::create_dir(dir.path().join("link")).unwrap();
    std::os::unix::fs::symlink(&tiny, dir.path().join("link/view")).unwrap();
    assert_eq!(editor_kind(&path_of("link/view")), EditorKind::Vim);
    let busybox = file("busybox", b"\x7fELF ... BusyBox ...");
    std::fs::create_dir(dir.path().join("bb")).unwrap();
    std::os::unix::fs::symlink(&busybox, dir.path().join("bb/vi")).unwrap();
    assert_eq!(editor_kind(&path_of("bb/vi")), EditorKind::Vi);
    assert_eq!(editor_kind("code"), EditorKind::Other);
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

/// A FIFO would hold the editor and thus the monitor: it opens nothing.
#[tokio::test]
async fn a_fifo_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("skip: mkfifo is not on this machine");
        return;
    }
    let opened = open(&fifo).await;
    assert!(
        opened
            .as_ref()
            .is_err_and(|e| e.contains("not a regular file")),
        "{opened:?}"
    );
}

/// The scan finds a mark also across two pieces of the read, and not in
/// a file that does not hold it.
#[test]
fn the_scan_finds_a_mark_across_two_pieces() {
    let mark = b"Vi IMproved";
    let mut bytes = vec![b'x'; 64 * 1024 - 4];
    bytes.extend_from_slice(mark);
    bytes.extend_from_slice(&[b'y'; 100]);
    assert!(holds(bytes.as_slice(), mark));
    assert!(!holds(vec![b'x'; 200 * 1024].as_slice(), mark));
}
