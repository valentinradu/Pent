use pent_rules::{RulePath, Sensitive};

use super::*;

fn file(kind: FileKind, path: &Path) -> Request {
    Request::File {
        kind,
        path: RulePath::new(path.to_str().unwrap()).unwrap(),
    }
}

#[test]
fn a_normal_file_gives_its_start_and_a_binary_file_its_size() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let text = dir.join("notes.txt");
    std::fs::write(&text, "buy milk\n").unwrap();
    assert_eq!(
        content_of(&file(FileKind::Read, &text), Class::Normal).as_deref(),
        Some("buy milk\n")
    );
    let long = dir.join("long.txt");
    std::fs::write(&long, "x".repeat(MAX_CONTENT * 2)).unwrap();
    let got = content_of(&file(FileKind::Read, &long), Class::Normal).unwrap();
    assert!(
        got.starts_with(&format!("({} bytes in all; the start:) x", MAX_CONTENT * 2)),
        "{got}"
    );
    // The prompt cuts the content at its limit: the size stays.
    let prompt = crate::advisor::advice::cut(&got, MAX_CONTENT);
    assert!(
        prompt.contains(&format!("{} bytes in all", MAX_CONTENT * 2)),
        "{prompt}"
    );
    let binary = dir.join("a.out");
    std::fs::write(&binary, b"\x7fELF\0\0\0").unwrap();
    assert_eq!(
        content_of(&file(FileKind::Exec, &binary), Class::Normal).as_deref(),
        Some("a binary file of 7 bytes")
    );
}

/// A sensitive file gives no content: the model sees no secret.
#[test]
fn a_sensitive_file_gives_no_content() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let key = dir.join("id_ed25519");
    std::fs::write(&key, "PRIVATE KEY").unwrap();
    let request = file(FileKind::Read, &key);
    // The control: as a normal file, it gives its content.
    assert!(content_of(&request, Class::Normal).is_some());
    for class in [Class::Sensitive(Sensitive::Credential), Class::Pent] {
        assert_eq!(content_of(&request, class), None, "{class:?}");
    }
}

/// A link, at the end or in the middle of the path, gives no content:
/// the class of the question is the class of the link, not of its target.
#[test]
fn a_link_in_the_path_gives_no_content() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let secret_dir = dir.join("secret");
    std::fs::create_dir(&secret_dir).unwrap();
    std::fs::write(secret_dir.join("key"), "PRIVATE KEY").unwrap();
    // The control: the real path gives its content.
    let real = file(FileKind::Read, &secret_dir.join("key"));
    assert!(content_of(&real, Class::Normal).is_some());
    std::os::unix::fs::symlink(secret_dir.join("key"), dir.join("last")).unwrap();
    std::os::unix::fs::symlink(&secret_dir, dir.join("middle")).unwrap();
    for linked in [dir.join("last"), dir.join("middle/key")] {
        assert_eq!(
            content_of(&file(FileKind::Read, &linked), Class::Normal),
            None,
            "{linked:?}"
        );
    }
}

#[test]
fn a_directory_gives_its_names_with_a_limit() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    for i in 0..(MAX_NAMES + 5) {
        std::fs::write(dir.join(format!("f{i:03}")), "").unwrap();
    }
    let got = content_of(&file(FileKind::List, &dir), Class::Normal).unwrap();
    assert!(
        got.starts_with(&format!("{} names: f000, f001", MAX_NAMES + 5)),
        "{got}"
    );
    assert!(got.ends_with(", …"), "{got}");
    // A FIFO never holds pentd, and gives no content.
    let fifo = dir.join("pipe");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: `c` is a valid C string that lives for the call.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_eq!(
        content_of(&file(FileKind::Read, &fifo), Class::Normal),
        None
    );
}

/// The list reads the directory that the check saw: a link that takes the
/// place of the directory after the check (here, to a directory of
/// secrets) changes nothing.
#[test]
fn the_names_come_from_the_checked_directory() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("d");
    let secret = root.path().join("secret");
    std::fs::create_dir(&work).unwrap();
    std::fs::create_dir(&secret).unwrap();
    std::fs::write(work.join("main.rs"), "").unwrap();
    std::fs::write(secret.join("id_ed25519"), "").unwrap();
    let dir = std::fs::File::open(&work).unwrap();
    std::fs::rename(&work, root.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(&secret, &work).unwrap();
    let names = names_in(&dir).unwrap();
    assert!(names.contains("main.rs"), "{names}");
    assert!(!names.contains("id_ed25519"), "{names}");
}

/// A FIFO that the program named gets no open of pentd: a writer that
/// waits in its open stays blocked, and the FIFO gives no content.
#[test]
fn a_fifo_gets_no_open() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    if !made.is_ok_and(|s| s.success()) {
        eprintln!("skip: mkfifo is not on this machine");
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let writer_path = fifo.clone();
    let writer = std::thread::spawn(move || {
        let opened = std::fs::OpenOptions::new().write(true).open(&writer_path);
        // The test reads the channel; a closed channel only ends the test.
        let _ = tx.send(opened.is_ok());
    });
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(
        content_of(&file(FileKind::Read, &fifo), Class::Normal),
        None
    );
    let early = rx.recv_timeout(std::time::Duration::from_millis(300));
    assert!(
        early.is_err(),
        "the writer left its open: pentd opened the FIFO"
    );
    // The test opens the FIFO itself, so the writer ends.
    let _reader = std::fs::File::open(&fifo).unwrap();
    assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)), Ok(true));
    writer.join().unwrap();
}
