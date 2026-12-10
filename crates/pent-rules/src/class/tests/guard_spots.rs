//! The tests of the locations of the guard list below a directory: the
//! spots, the write of a directory, and a subtree in a name area.

use super::*;

#[test]
fn the_guard_spots_below_a_directory_have_their_form_and_class() {
    let c = classifier();
    let spots = c.guard_spots_in(Path::new("/home/u"), FileKind::Read);
    let find = |p: &str| spots.iter().find(|s| s.path == Path::new(p)).copied();
    // `~/.ssh` holds keys: a whole directory of credentials.
    let ssh = find("/home/u/.ssh").unwrap_or_else(|| panic!("{spots:?}"));
    assert!(ssh.subtree);
    assert_eq!(ssh.class, Class::Sensitive(Sensitive::Credential));
    // A spot outside the directory is not in the list.
    assert!(c
        .guard_spots_in(Path::new("/home/u/projects"), FileKind::Read)
        .is_empty());
    // A read does not see a spot where the guard stops only a write:
    // `~/.bashrc` is a write spot of one path.
    assert!(find("/home/u/.bashrc").is_none());
    let writes = c.guard_spots_in(Path::new("/home/u"), FileKind::Write);
    let rc = writes
        .iter()
        .find(|s| s.path == Path::new("/home/u/.bashrc"))
        .unwrap_or_else(|| panic!("{writes:?}"));
    assert!(!rc.subtree);
}

/// SEC-4 (`docs/audit/security-10.1.md`): a write of a directory entry
/// is also its rename, and the FUSE server renames a whole tree with
/// one `renameat2(2)`. A guard location below the entry moves with it:
/// `~/.ssh` out to a normal path (its keys are then normal files), or a
/// tree that the program made into `~/.ssh` or `~/.config/git` (a new
/// `authorized_keys`, a new git `config`). The class of the entry
/// itself is normal, so the human sees no warning.
#[test]
fn a_write_of_a_directory_that_holds_a_guard_location_is_sensitive() {
    for dir in ["/home/u/.ssh", "/home/u/.config/git", "/home/u/.cargo"] {
        assert!(
            matches!(file_class(FileKind::Write, dir), Class::Sensitive(_)),
            "write {dir}: {:?}",
            file_class(FileKind::Write, dir)
        );
        // The menu of such a write has only the exact target.
        let p = path(dir);
        let write = Access::File {
            kind: FileKind::Write,
            path: &p,
        };
        assert_eq!(menu(&write).len(), 1, "{dir}");
        // The path alone stays normal, and a read or a list of it too.
        assert_eq!(classifier().classify_alone(&write), Class::Normal, "{dir}");
        assert_eq!(file_class(FileKind::List, dir), Class::Normal, "{dir}");
    }
    // A directory that holds a directory of pent is not in the pent
    // class, so a program may make a missing one, after a question
    // (`~/.config` also holds `~/.config/git`, so its question is
    // sensitive); the FUSE server moves no such directory with one
    // rename (`holds_pent_dir`).
    for dir in [
        "/home/u/.config",
        "/home/u/.local/share",
        "/home/u/.local/state",
    ] {
        assert_ne!(file_class(FileKind::Write, dir), Class::Pent, "{dir}");
    }
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.local/state"),
        Class::Normal
    );
    assert!(classifier().holds_pent_dir(Path::new("/home/u/.config")));
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.config/pent/rules"),
        Class::Pent
    );
    // A directory with no location below it stays normal.
    assert_eq!(
        file_class(FileKind::Write, "/home/u/projects/app"),
        Class::Normal
    );
    assert_eq!(
        file_class(FileKind::Write, "/home/u/.cargo/registry"),
        Class::Normal
    );
}

/// A rule of file names matches at any depth of its directory, so a
/// subtree inside that directory holds the location for a static grant
/// and for a graft, and a directory there moves no matched name.
#[test]
fn a_subtree_inside_a_directory_of_file_names_holds_its_location() {
    let c = classifier();
    let site = Path::new("/home/u/.local/lib/python3.13/site-packages");
    assert!(c.subtree_holds_guard_for(site, FileKind::Write));
    assert!(!c.subtree_holds_guard_for(site, FileKind::Read));
    let spots = c.guard_spots_in(site, FileKind::Write);
    assert!(
        spots.iter().any(|s| s.path == site && s.subtree),
        "{spots:?}"
    );
    assert!(c.in_name_area(site));
    assert!(c.in_name_area(Path::new("/home/u/.ssh/old")));
    // The directory of the rule itself is not inside it: the class of
    // its write holds the location.
    assert!(!c.in_name_area(Path::new("/home/u/.local/lib")));
    assert!(!c.in_name_area(Path::new("/home/u/projects/app")));
    // Two places in the same directory of file names have the same
    // name areas; a place outside it has other ones.
    let pkg = site.join("pkg");
    assert_eq!(c.name_areas(&pkg), c.name_areas(&site.join("pkg-tmp")));
    assert_ne!(
        c.name_areas(&pkg),
        c.name_areas(Path::new("/home/u/.ssh/old"))
    );
    // The menu still offers the subtree: the chain checks each file of
    // it, and `evil.pth` gets its own sensitive class.
    let p = path("/home/u/.local/lib/python3.13/site-packages/pkg/mod.py");
    let write = Access::File {
        kind: FileKind::Write,
        path: &p,
    };
    assert!(
        menu(&write).contains(&"Write /home/u/.local/lib/python3.13/site-packages/**".to_string()),
        "{:?}",
        menu(&write)
    );
    assert_eq!(
        file_class(
            FileKind::Write,
            "/home/u/.local/lib/python3.13/site-packages/evil.pth"
        ),
        Class::Sensitive(Sensitive::Persistence)
    );
}
