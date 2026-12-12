//! The signatures of the project policies.

use std::path::PathBuf;

use super::*;

const TEXT: &str = "version = 2\n[files]\ndeny.read = [\"./.env\"]\n";

/// A config directory with a key, a project folder and the state.
struct Fixture {
    _root: tempfile::TempDir,
    dirs: SignDirs,
    folder: PathBuf,
}

fn fixture() -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let folder = root.path().join("app");
    std::fs::create_dir_all(&folder).unwrap();
    init_key(&config).unwrap();
    let dirs = SignDirs {
        config,
        state: ProjectState::new(&root.path().join("state")),
    };
    Fixture {
        _root: root,
        dirs,
        folder,
    }
}

#[test]
fn a_signature_survives_its_file_and_names_its_signer() {
    let f = fixture();
    let sig = sign_project(&f.dirs, &f.folder, TEXT, 1000).unwrap();
    let text = std::fs::read_to_string(f.folder.join(SIG_FILE)).unwrap();
    assert!(text.starts_with("pent-policy-time: 1000\n-----BEGIN SSH SIGNATURE-----"));
    let parsed = SigFile::parse(&text).unwrap();
    assert_eq!(parsed.time, sig.time);
    assert_eq!(
        check_project(&f.dirs, &f.folder, TEXT).unwrap(),
        Trust::Signed {
            signer: "me".to_string(),
            time: 1000
        }
    );
    // The key file is private.
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(f.dirs.config.join(KEY_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // A second key cannot be made over the first.
    assert!(matches!(
        init_key(&f.dirs.config),
        Err(SignError::KeyExists { .. })
    ));
}

#[test]
fn a_changed_byte_another_folder_or_another_key_is_refused() {
    let f = fixture();
    sign_project(&f.dirs, &f.folder, TEXT, 1000).unwrap();
    let sig = SigFile::parse(&std::fs::read_to_string(f.folder.join(SIG_FILE)).unwrap()).unwrap();
    let signers = load_signers(&f.dirs.config).unwrap();
    let changed = TEXT.replace(".env", ".enw");
    assert!(matches!(
        verify_policy(&signers, &f.folder, changed.as_bytes(), &sig),
        Err(SignError::BadSignature)
    ));
    let other = f.folder.with_file_name("copy");
    assert!(matches!(
        verify_policy(&signers, &other, TEXT.as_bytes(), &sig),
        Err(SignError::BadSignature)
    ));
    let later = SigFile {
        time: sig.time + 1,
        sig: sig.sig.clone(),
    };
    assert!(matches!(
        verify_policy(&signers, &f.folder, TEXT.as_bytes(), &later),
        Err(SignError::BadSignature)
    ));
    // A key that is not in the allowed signers.
    let stranger = tempfile::tempdir().unwrap();
    init_key(stranger.path()).unwrap();
    let strange_signers = load_signers(stranger.path()).unwrap();
    assert!(matches!(
        verify_policy(&strange_signers, &f.folder, TEXT.as_bytes(), &sig),
        Err(SignError::UnknownSigner)
    ));
}

#[test]
fn an_older_signature_is_refused_and_the_copy_stays() {
    let f = fixture();
    sign_project(&f.dirs, &f.folder, TEXT, 1000).unwrap();
    let old_sig = std::fs::read_to_string(f.folder.join(SIG_FILE)).unwrap();
    let newer = format!("{TEXT}[network]\ndefault = \"ask\"\n");
    sign_project(&f.dirs, &f.folder, &newer, 2000).unwrap();
    // A program puts back the old file and its old, valid signature.
    std::fs::write(f.folder.join(SIG_FILE), old_sig).unwrap();
    match check_project(&f.dirs, &f.folder, TEXT).unwrap() {
        Trust::Copy { problem, verified } => {
            assert!(problem.contains("older"), "{problem}");
            assert_eq!(verified.text, newer);
            assert_eq!(verified.time, 2000);
        }
        other => panic!("{other:?}"),
    }
    // A clock that goes back still signs after the last signature.
    let sig = sign_project(&f.dirs, &f.folder, TEXT, 10).unwrap();
    assert_eq!(sig.time, 2001);
}

/// A clock that goes back gives a new text a newer time, so the old text
/// with its signature of the same second never comes back.
#[test]
fn a_signature_of_the_same_time_for_another_text_is_refused() {
    let f = fixture();
    sign_project(&f.dirs, &f.folder, TEXT, 200).unwrap();
    let old_sig = std::fs::read_to_string(f.folder.join(SIG_FILE)).unwrap();
    let newer = format!("{TEXT}[network]\ndefault = \"ask\"\n");
    let sig = sign_project(&f.dirs, &f.folder, &newer, 150).unwrap();
    assert_eq!(sig.time, 201);
    std::fs::write(f.folder.join(SIG_FILE), &old_sig).unwrap();
    assert!(matches!(
        check_project(&f.dirs, &f.folder, TEXT).unwrap(),
        Trust::Copy { .. }
    ));
    // A state from an older pent can hold two texts at one time: the
    // check refuses the other text of the same second.
    f.dirs
        .state
        .save(
            &f.folder,
            &Verified {
                time: 200,
                text: newer.clone(),
            },
        )
        .unwrap();
    match check_project(&f.dirs, &f.folder, TEXT).unwrap() {
        Trust::Copy { problem, verified } => {
            assert!(problem.contains("not newer"), "{problem}");
            assert_eq!(verified.text, newer);
        }
        other => panic!("{other:?}"),
    }
}

/// A program can write `.pent.toml.sig`: a link, a directory or a file
/// that is not UTF-8 is a problem of the signature, never an error that
/// stops a run.
#[test]
fn a_signature_file_that_cannot_be_read_keeps_the_copy() {
    let f = fixture();
    sign_project(&f.dirs, &f.folder, TEXT, 1000).unwrap();
    let sig = f.folder.join(SIG_FILE);
    let bad: [&dyn Fn(); 3] = [
        &|| {
            std::fs::remove_file(&sig).unwrap();
            std::os::unix::fs::symlink("/etc/passwd", &sig).unwrap();
        },
        &|| {
            std::fs::remove_file(&sig).unwrap();
            std::fs::create_dir(&sig).unwrap();
        },
        &|| {
            std::fs::remove_dir(&sig).unwrap();
            std::fs::write(&sig, [0xff_u8]).unwrap();
        },
    ];
    for make in bad {
        make();
        match check_project(&f.dirs, &f.folder, TEXT).unwrap() {
            Trust::Copy { problem, verified } => {
                assert!(problem.contains("cannot be read"), "{problem}");
                assert_eq!(verified.text, TEXT);
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The signed text holds the raw bytes of the folder, and pent signs only
/// a folder with a UTF-8 path.
#[test]
fn the_signed_text_holds_the_exact_folder() {
    use std::os::unix::ffi::OsStrExt as _;
    let a = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/home/u/p\xff"));
    let b = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/home/u/p\xfe"));
    assert_ne!(signed_message(a, 1, b"x"), signed_message(b, 1, b"x"));
    let f = fixture();
    assert!(matches!(
        sign_project(&f.dirs, a, TEXT, 1),
        Err(SignError::FolderNotUtf8)
    ));
    assert!(matches!(
        check_project(&f.dirs, a, TEXT).unwrap(),
        Trust::Unsigned { .. }
    ));
}

#[test]
fn a_missing_signature_keeps_the_verified_copy() {
    let f = fixture();
    assert!(matches!(
        check_project(&f.dirs, &f.folder, TEXT).unwrap(),
        Trust::Unsigned { .. }
    ));
    sign_project(&f.dirs, &f.folder, TEXT, 1000).unwrap();
    std::fs::remove_file(f.folder.join(SIG_FILE)).unwrap();
    let edited = TEXT.replace("deny.read", "deny.write");
    match check_project(&f.dirs, &f.folder, &edited).unwrap() {
        Trust::Copy { problem, verified } => {
            assert!(problem.contains("missing"), "{problem}");
            assert_eq!(verified.text, TEXT);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_signer_of_another_namespace_is_skipped() {
    let f = fixture();
    let list = std::fs::read_to_string(f.dirs.config.join(SIGNERS_FILE)).unwrap();
    let other = list.replace("namespaces=\"pent-policy\"", "namespaces=\"git\"");
    std::fs::write(f.dirs.config.join(SIGNERS_FILE), other).unwrap();
    assert!(load_signers(&f.dirs.config).unwrap().is_empty());
    let plain = list.replace(" namespaces=\"pent-policy\"", "");
    std::fs::write(f.dirs.config.join(SIGNERS_FILE), format!("# team\n{plain}")).unwrap();
    assert_eq!(load_signers(&f.dirs.config).unwrap().len(), 1);
}

/// `ssh-keygen -Y verify` accepts the signature of pent for the same
/// signed text. The test skips when `ssh-keygen` is absent.
#[test]
fn ssh_keygen_accepts_the_signature_of_pent() {
    let Ok(probe) = std::process::Command::new("ssh-keygen").arg("-?").output() else {
        eprintln!("skip: ssh-keygen is absent");
        return;
    };
    drop(probe);
    let f = fixture();
    let sig = sign_project(&f.dirs, &f.folder, TEXT, 1000).unwrap();
    let armored = f.folder.join("armored.sig");
    std::fs::write(&armored, sig.sig.to_pem(ssh_key::LineEnding::LF).unwrap()).unwrap();
    let message = signed_message(&f.folder, 1000, TEXT.as_bytes());
    let verify = |message: &[u8]| {
        use std::io::Write as _;
        let mut child = std::process::Command::new("ssh-keygen")
            .args(["-Y", "verify", "-I", "me", "-n", NAMESPACE, "-f"])
            .arg(f.dirs.config.join(SIGNERS_FILE))
            .arg("-s")
            .arg(&armored)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(message).unwrap();
        child.wait().unwrap().success()
    };
    assert!(verify(&message), "ssh-keygen refused the signature");
    assert!(!verify(&signed_message(&f.folder, 1001, TEXT.as_bytes())));
}
