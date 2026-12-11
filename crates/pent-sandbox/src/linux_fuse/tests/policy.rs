//! The tests of the policy of an area: the stand-ins and the names of
//! the guard list. The tests call the operations of the tree directly.

use super::*;

/// A decider that knows no rule and refuses each question, and that
/// puts each path in the normal class.
#[derive(Debug)]
struct AllNormal;

impl crate::AccessDecider for AllNormal {
    fn known(&self, _request: &pent_rules::Request) -> Option<pent_rules::Decision> {
        None
    }

    fn decide(
        &self,
        _caller: &crate::Caller,
        _request: pent_rules::Request,
        _waiter: &crate::Waiter<'_>,
    ) -> Option<pent_rules::Decision> {
        Some(pent_rules::Decision::Deny)
    }

    fn normal_write(&self, _path: &Path) -> bool {
        true
    }

    fn moves_guard(&self, _from: &Path, _to: &Path) -> bool {
        false
    }
}

/// A tree of the area `area` with the grants `grants`, the decider
/// [`AllNormal`] and no mount: a test calls its operations directly.
fn policy_tree(
    area: &Path,
    grants: crate::linux::AccessPolicy,
) -> Result<Tree, Box<dyn std::error::Error>> {
    policy_tree_with(area, grants, Arc::new(AllNormal))
}

/// [`policy_tree`] with the decider `decider`.
fn policy_tree_with(
    area: &Path,
    grants: crate::linux::AccessPolicy,
    decider: Arc<dyn crate::AccessDecider>,
) -> Result<Tree, Box<dyn std::error::Error>> {
    let policy = AreaPolicy {
        area: area.to_path_buf(),
        grants: Arc::new(grants),
        private_above: Vec::new(),
        shared: Arc::new(FileContext {
            decider: Some(decider),
            events: None,
            proc_dir: None,
            grafter: Arc::new(crate::linux_graft::Grafter::for_test()?),
            grafted: Mutex::new(std::collections::HashSet::new()),
        }),
    };
    let root = OwnedFd::from(std::fs::File::open(area)?);
    Ok(Tree::new(root, Some(policy))?)
}

/// A rename keeps a stand-in only for the file that had its answer
/// already: a moved file, an exchange and the children of a moved
/// directory lose theirs, and a failed rename leaves none.
#[test]
fn a_rename_keeps_no_stand_in_for_another_file() -> TestResult {
    use crate::linux_landlock::access;
    let tmp = tempfile::tempdir()?;
    let area = std::fs::canonicalize(tmp.path())?;
    for file in ["notes.txt", "secret", "secret2", "notes.txt.bak", "other"] {
        std::fs::write(area.join(file), format!("{file}\n"))?;
    }
    std::fs::create_dir(area.join("d"))?;
    let grants = crate::linux::AccessPolicy::for_fuse()
        .with_rule(&area.join("notes.txt"), access::ALL_NO_EXECUTE)
        .with_rule(&area.join("other"), access::ALL_NO_EXECUTE)
        .with_rule(&area.join("d"), access::ALL_NO_EXECUTE)
        .with_rule(&area.join("e"), access::ALL_NO_EXECUTE)
        .with_rule(&area.join("secret"), access::REMOVE_FILE)
        .with_rule(&area.join("secret2"), access::REMOVE_FILE);
    let tree = policy_tree(&area, grants)?;
    let root = INodeNo::ROOT;
    let none = RenameFlags::empty();
    let stand_in = |name: &str| lock(&tree.stand_ins).get(&area.join(name)).cloned();
    let name = OsStr::new;
    let rename = |from: &str, to: &str, flags: RenameFlags| {
        tree.rename(Caller(0), root, name(from), root, name(to), flags)
            .map_err(|e| format!("the rename of {from} to {to}: {e:?}"))
    };

    // A file that the program may only delete, moved to a sibling
    // name: the sibling does not get the answer of `notes.txt`.
    rename("secret", "notes.txt~", none)?;
    assert_eq!(stand_in("notes.txt~"), None);
    let read = tree.require(
        Caller(0),
        root,
        Some(name("notes.txt~")),
        access::READ_FILE,
        pent_rules::FsOp::Read,
    );
    assert!(
        matches!(read, Err(e) if e == Errno::EACCES),
        "the moved file got the answer of its sibling"
    );

    // The backup of an editor: `notes.txt` itself keeps its answer.
    rename("notes.txt", "notes.txt~", none)?;
    assert_eq!(stand_in("notes.txt~"), Some(area.join("notes.txt")));

    // An exchange: both paths hold other files now.
    rename("notes.txt~", "other", RenameFlags::RENAME_EXCHANGE)?;
    assert_eq!((stand_in("notes.txt~"), stand_in("other")), (None, None));

    // A failed rename leaves no stand-in.
    let failed = tree.rename(
        Caller(0),
        root,
        name("secret2"),
        root,
        name("notes.txt.bak"),
        RenameFlags::RENAME_NOREPLACE,
    );
    assert!(
        matches!(failed, Err(e) if e == Errno::EEXIST),
        "the rename did not fail"
    );
    assert_eq!(stand_in("notes.txt.bak"), None);

    // The children of a moved directory.
    lock(&tree.stand_ins).insert(area.join("d/x.tmp"), area.join("d/x"));
    rename("d", "e", none)?;
    assert!(
        lock(&tree.stand_ins).is_empty(),
        "{:?}",
        lock(&tree.stand_ins)
    );
    Ok(())
}

/// A stand-in holds only for a file that the create makes. A file
/// that the host makes between the lookup and the create gets its own
/// answer, and a create that fails keeps no stand-in.
#[test]
fn a_file_of_the_host_never_takes_the_answer_of_its_sibling() -> TestResult {
    use crate::linux_landlock::access;
    let tmp = tempfile::tempdir()?;
    let area = std::fs::canonicalize(tmp.path())?;
    std::fs::write(area.join("notes.txt"), "notes\n")?;
    // The host makes the sibling after the lookup of the program.
    std::fs::write(area.join("notes.txt~"), "host\n")?;
    let grants = crate::linux::AccessPolicy::for_fuse()
        .with_rule(&area.join("notes.txt"), access::ALL_NO_EXECUTE);
    let tree = policy_tree(&area, grants)?;
    let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC;
    let made = tree.create(
        Caller(0),
        INodeNo::ROOT,
        OsStr::new("notes.txt~"),
        0o644,
        0,
        flags,
    );
    assert!(
        matches!(made, Err(e) if e == Errno::EACCES),
        "the file of the host opened"
    );
    assert!(lock(&tree.stand_ins).is_empty());
    assert_eq!(std::fs::read_to_string(area.join("notes.txt~"))?, "host\n");

    // The host refuses the create: no stand-in stays.
    std::fs::set_permissions(&area, std::fs::Permissions::from_mode(0o555))?;
    let made = tree.create(
        Caller(0),
        INodeNo::ROOT,
        OsStr::new("notes.txt.tmp"),
        0o644,
        0,
        flags,
    );
    std::fs::set_permissions(&area, std::fs::Permissions::from_mode(0o755))?;
    if made.is_ok() {
        crate::test_support::skip("the host lets this user write in a read-only directory");
        return Ok(());
    }
    assert!(lock(&tree.stand_ins).is_empty());

    // A create that makes the file keeps its stand-in.
    let made = tree.create(
        Caller(0),
        INodeNo::ROOT,
        OsStr::new("notes.txt.tmp"),
        0o644,
        0,
        flags,
    );
    assert!(made.is_ok(), "the create of the sibling failed");
    assert_eq!(
        lock(&tree.stand_ins).get(&area.join("notes.txt.tmp")),
        Some(&area.join("notes.txt"))
    );
    Ok(())
}

/// A decider that allows only the file `allowed`, as an exact rule or
/// an exact answer for one normal file does, and that keeps each path
/// that it decides. A name that ends with `.pth` is not in the normal
/// class, as in the guard list of the Python user site.
#[derive(Debug)]
struct OneFile {
    allowed: PathBuf,
    asked: Mutex<Vec<PathBuf>>,
}

impl crate::AccessDecider for OneFile {
    fn known(&self, request: &pent_rules::Request) -> Option<pent_rules::Decision> {
        match request {
            pent_rules::Request::File { path, .. } if path.as_path() == self.allowed => {
                Some(pent_rules::Decision::Allow)
            }
            _ => None,
        }
    }

    fn decide(
        &self,
        _caller: &crate::Caller,
        request: pent_rules::Request,
        _waiter: &crate::Waiter<'_>,
    ) -> Option<pent_rules::Decision> {
        if let pent_rules::Request::File { path, .. } = &request {
            lock(&self.asked).push(path.as_path().to_path_buf());
        }
        // No answer for any other path: a deny.
        Some(self.known(&request).unwrap_or(pent_rules::Decision::Deny))
    }

    fn normal_write(&self, path: &Path) -> bool {
        !path.as_os_str().as_bytes().ends_with(b".pth")
    }
}

/// SEC-2 (`docs/audit/security-10.1.md`): a temporary sibling takes
/// the answer of its target (KC-5), but the class of the sibling's own
/// path never counts. `*.pth` in the Python user site runs code at the
/// start of each Python process (a persistence location of the guard
/// list). With an answer for the normal file `evil`, the program makes
/// `evil.pth` with no question, by a create or by a rename. A sibling
/// in the normal class (`evil.tmp`) still takes the answer.
#[test]
fn a_sibling_in_the_guard_list_does_not_take_the_answer_of_its_target() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let area = std::fs::canonicalize(tmp.path())?;
    let site = area.join(".local/lib/python3.13/site-packages");
    std::fs::create_dir_all(&site)?;
    std::fs::write(site.join("evil"), "")?;
    let decider = Arc::new(OneFile {
        allowed: site.join("evil"),
        asked: Mutex::new(Vec::new()),
    });
    let policy = AreaPolicy {
        area: area.clone(),
        grants: Arc::new(crate::linux::AccessPolicy::for_fuse()),
        private_above: Vec::new(),
        shared: Arc::new(FileContext {
            decider: Some(Arc::clone(&decider) as Arc<dyn crate::AccessDecider>),
            events: None,
            proc_dir: None,
            grafter: Arc::new(crate::linux_graft::Grafter::for_test()?),
            grafted: Mutex::new(std::collections::HashSet::new()),
        }),
    };
    let tree = Tree::new(OwnedFd::from(std::fs::File::open(&area)?), Some(policy))?;
    // Walk to the directory, as the kernel does with lookups.
    let mut dir = INodeNo::ROOT;
    for name in [".local", "lib", "python3.13", "site-packages"] {
        match tree.lookup(dir, OsStr::new(name)) {
            Ok(Lookup::Found(attr, _)) => dir = attr.ino,
            Ok(Lookup::Missing) => return Err(format!("{name} is missing").into()),
            Err(e) => return Err(format!("the lookup of {name}: {e:?}").into()),
        }
    }
    let flags = libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC;
    let made = tree.create(Caller(0), dir, OsStr::new("evil.pth"), 0o644, 0, flags);
    // `evil.x.pth` stands for `evil.x` and for `evil`.
    let renamed = tree.rename(
        Caller(0),
        dir,
        OsStr::new("evil"),
        dir,
        OsStr::new("evil.x.pth"),
        RenameFlags::empty(),
    );
    let asked = lock(&decider.asked).clone();
    assert!(
        made.is_err() && !site.join("evil.pth").exists(),
        "the create of evil.pth took the answer of evil; the decider saw {asked:?}"
    );
    assert!(
        renamed.is_err() && !site.join("evil.x.pth").exists(),
        "the rename to evil.x.pth took the answer of evil; the decider saw {asked:?}"
    );
    // Each name asks as itself.
    for name in ["evil.pth", "evil.x.pth"] {
        assert!(asked.contains(&site.join(name)), "{name}: {asked:?}");
    }
    // The control: a normal sibling takes the answer of its target.
    let tmp_made = tree.create(Caller(0), dir, OsStr::new("evil.tmp"), 0o644, 0, flags);
    assert!(
        tmp_made.is_ok() && site.join("evil.tmp").exists(),
        "a normal sibling did not take the answer, so the test proves nothing"
    );
    Ok(())
}

/// A decider that allows each access, and whose names below `names`
/// match a rule of file names at any depth (as `*.pth` in
/// `~/.local/lib`).
#[derive(Debug)]
struct NameArea {
    names: PathBuf,
}

impl crate::AccessDecider for NameArea {
    fn known(&self, _request: &pent_rules::Request) -> Option<pent_rules::Decision> {
        Some(pent_rules::Decision::Allow)
    }

    fn decide(
        &self,
        _caller: &crate::Caller,
        _request: pent_rules::Request,
        _waiter: &crate::Waiter<'_>,
    ) -> Option<pent_rules::Decision> {
        Some(pent_rules::Decision::Allow)
    }

    fn normal_write(&self, _path: &Path) -> bool {
        true
    }

    fn moves_guard(&self, from: &Path, to: &Path) -> bool {
        let inside = |dir: &Path| dir.starts_with(&self.names) && dir != self.names;
        inside(from) != inside(to)
    }
}

/// SEC-4: a directory never moves into or out of a place where a rule
/// of the guard list matches file names at any depth. The rename gets
/// `EXDEV`, so a tool copies each file, and each file asks as itself.
/// A file and a directory elsewhere still move.
#[test]
fn a_directory_moves_no_name_of_the_guard_list() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let area = std::fs::canonicalize(tmp.path())?;
    let names = area.join("lib");
    std::fs::create_dir_all(names.join("old"))?;
    std::fs::create_dir_all(area.join("work/t"))?;
    std::fs::write(area.join("work/t/evil.pth"), "")?;
    std::fs::write(area.join("work/f"), "")?;
    let tree = policy_tree_with(
        &area,
        crate::linux::AccessPolicy::for_fuse(),
        Arc::new(NameArea {
            names: names.clone(),
        }),
    )?;
    let node = |parent: INodeNo, name: &str| match tree.lookup(parent, OsStr::new(name)) {
        Ok(Lookup::Found(attr, _)) => Ok(attr.ino),
        Ok(_) => Err(format!("{name} is missing")),
        Err(e) => Err(format!("the lookup of {name}: {e:?}")),
    };
    let (lib, work) = (node(INodeNo::ROOT, "lib")?, node(INodeNo::ROOT, "work")?);
    let rename = |from: INodeNo, a: &str, to: INodeNo, b: &str| {
        tree.rename(
            Caller(0),
            from,
            OsStr::new(a),
            to,
            OsStr::new(b),
            RenameFlags::empty(),
        )
    };
    let exdev = |r: Result<(), Errno>| matches!(r, Err(e) if e == Errno::EXDEV);
    assert!(exdev(rename(work, "t", lib, "site")), "a tree moved in");
    assert!(exdev(rename(lib, "old", work, "old")), "a tree moved out");
    assert!(!names.join("site").exists() && names.join("old").exists());
    // The controls: a file moves in, a tree moves elsewhere, and a tree
    // moves in the same name area.
    rename(work, "f", lib, "f").map_err(|e| format!("the file: {e:?}"))?;
    rename(work, "t", work, "u").map_err(|e| format!("the tree: {e:?}"))?;
    rename(lib, "old", lib, "new").map_err(|e| format!("in the area: {e:?}"))?;
    assert!(names.join("f").exists() && area.join("work/u/evil.pth").exists());
    assert!(names.join("new").exists());
    Ok(())
}
