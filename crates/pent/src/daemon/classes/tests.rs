use pent_rules::{PathWidth, Sensitive};

use super::*;

fn read(p: &Path) -> Request {
    Request::File {
        kind: FileKind::Read,
        path: RulePath::new(p).unwrap(),
    }
}

/// A real home below a temporary directory, and a link to it.
fn homes() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let real = root.join("var/home/u");
    std::fs::create_dir_all(real.join(".ssh")).unwrap();
    std::fs::create_dir_all(real.join(".config/foo")).unwrap();
    std::os::unix::fs::symlink(root.join("var/home"), root.join("home")).unwrap();
    (tmp, root.join("home/u"), real)
}

#[test]
fn each_name_of_a_credential_is_sensitive() {
    let (_tmp, link_home, real_home) = homes();
    // pentd knows the home by its link name, as `$HOME` gives it.
    let classes = Classes::new(&link_home, &[]);
    for home in [&link_home, &real_home] {
        let (class, menu) = classes.decide(&read(&home.join(".ssh/id_ed25519")));
        assert_eq!(class, Class::Sensitive(Sensitive::Credential), "{home:?}");
        assert_eq!(menu.len(), 1, "{home:?}");
    }
    // And by its real name.
    let classes = Classes::new(&real_home, &[]);
    let (class, _) = classes.decide(&read(&link_home.join(".ssh/id_ed25519")));
    assert_eq!(class, Class::Sensitive(Sensitive::Credential));
}

#[test]
fn a_graft_gets_a_hole_for_each_sensitive_place() {
    let tmp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(tmp.path()).unwrap();
    let classes = Classes::new(&home, &[]);
    let holes = |dir: &str| classes.graft_holes(&home.join(dir), FileKind::Read);
    // A missing credential directly in the width: no safe hole.
    std::fs::create_dir_all(home.join(".cargo/registry")).unwrap();
    assert_eq!(holes(".cargo"), None);
    // The files exist: each one is a hole.
    std::fs::write(home.join(".cargo/credentials.toml"), "").unwrap();
    std::fs::write(home.join(".cargo/credentials"), "").unwrap();
    assert_eq!(
        holes(".cargo"),
        Some(vec![
            home.join(".cargo/credentials"),
            home.join(".cargo/credentials.toml"),
        ])
    );
    // A missing directory spot gets a hole at its nearest existing
    // directory below the width; a file spot that exists is a hole.
    std::fs::create_dir_all(home.join(".aws/sso")).unwrap();
    std::fs::write(home.join(".aws/credentials"), "").unwrap();
    assert_eq!(
        holes(".aws"),
        Some(vec![home.join(".aws/credentials"), home.join(".aws/sso")])
    );
    // A clean width has no hole; a directory of pent keeps the width
    // with FUSE, for each kind.
    std::fs::create_dir_all(home.join("projects")).unwrap();
    assert_eq!(holes("projects"), Some(Vec::new()));
    assert_eq!(holes(".config"), None);
    // `~/.local/state` holds no spot of a read, only the state of pent.
    std::fs::create_dir_all(home.join(".local/state")).unwrap();
    assert_eq!(holes(".local/state"), None);
}

#[test]
fn the_quick_check_of_the_pent_class_takes_the_real_names() {
    let (_tmp, link_home, real_home) = homes();
    // The directories of pent by their link names, as the XDG
    // variables give them; the FUSE server sends the real names.
    let pent = link_home.join(".config/pent");
    let classes = Classes::new(&link_home, std::slice::from_ref(&pent));
    let real_pent = real_home.join(".config/pent");
    assert!(classes.is_pent_unlinked(&read(&real_pent.join("rules/x.toml"))));
    assert!(classes.is_pent_unlinked(&read(&pent.join("rules/x.toml"))));
    assert!(!classes.is_pent_unlinked(&read(&real_home.join(".config/foo/x"))));
    // A credential is sensitive, not hidden.
    assert!(!classes.is_pent_unlinked(&read(&real_home.join(".ssh/id_ed25519"))));
}

#[test]
fn each_name_of_a_file_of_pent_is_in_the_pent_class() {
    let (_tmp, link_home, real_home) = homes();
    let runtime = real_home.join("run/pent");
    std::fs::create_dir_all(&runtime).unwrap();
    let classes = Classes::new(&link_home, &[runtime]);
    for home in [&link_home, &real_home] {
        let (class, menu) = classes.decide(&Request::UnixSocket(
            RulePath::new(home.join("run/pent/pentd.sock")).unwrap(),
        ));
        assert_eq!(class, Class::Pent, "{home:?}");
        assert!(menu.is_empty());
    }
}

#[test]
fn a_normal_file_gets_the_shortest_menu_of_each_name_of_the_home() {
    let (_tmp, link_home, real_home) = homes();
    let classes = Classes::new(&link_home, &[]);
    // Under the real name, the menu must not offer the real home, its
    // parent or `.config`.
    let (class, menu) = classes.decide(&read(&real_home.join(".config/foo/x")));
    assert_eq!(class, Class::Normal);
    let subtrees: Vec<PathBuf> = menu
        .iter()
        .filter_map(|t| match t {
            Target::File {
                width: PathWidth::Subtree(p),
                ..
            } => Some(p.as_path().to_path_buf()),
            _ => None,
        })
        .collect();
    assert_eq!(subtrees, [real_home.join(".config/foo")], "{menu:?}");
}

#[test]
fn a_missing_file_resolves_through_its_existing_parent() {
    let (_tmp, link_home, real_home) = homes();
    assert_eq!(
        resolve(&link_home.join("new/dir/file")),
        real_home.join("new/dir/file")
    );
    assert_eq!(resolve(Path::new("/")), PathBuf::from("/"));
}
