//! The tests of the parts of a graft that need no sandbox: the paths, the
//! access byte, the holes and the child plans.

use super::*;

#[test]
fn a_graft_path_is_relative_with_no_dot_component() {
    for good in ["", "a", "a/b", ".cargo/registry", "...", "a..b"] {
        assert!(valid_relative(good.as_bytes()), "{good:?}");
    }
    for bad in [
        "/", "/a", "a/", "a//b", ".", "..", "a/../b", "a/.", "./a", "a\0b",
    ] {
        assert!(!valid_relative(bad.as_bytes()), "{bad:?}");
    }
    assert!(!valid_relative(&vec![b'a'; MAX_GRAFT_PATH + 1]));
}

#[test]
fn the_access_byte_survives_a_round_trip() {
    for access in [
        GraftAccess::Read,
        GraftAccess::ReadExec,
        GraftAccess::Write,
        GraftAccess::WriteExec,
    ] {
        assert_eq!(GraftAccess::from_byte(access.byte()), Some(access));
    }
    assert_eq!(GraftAccess::from_byte(4), None);
}

/// The child grafts of a width: only the safe child directories, never
/// a link, in the order of the names, and at most `MAX_CHILD_GRAFTS`.
/// A width that is safe as a whole is one graft.
#[test]
fn the_child_plans_skip_links_and_stop_at_the_limit() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let base = std::fs::canonicalize(tmp.path())?;
    let mut fake = FakeDecider::new(Vec::new(), base.join("pent"));
    let count = MAX_CHILD_GRAFTS + 6;
    for i in 0..count {
        let dir = base.join(format!("d{i:03}"));
        std::fs::create_dir(&dir)?;
        fake.graftable.push(dir);
    }
    std::fs::create_dir(base.join("unsafe"))?;
    std::fs::write(base.join("file"), "")?;
    std::os::unix::fs::symlink(base.join("d000"), base.join("a-link"))?;
    fake.graftable.push(base.join("a-link"));
    fake.graftable.push(base.join("file"));
    fake.holes = vec![base.join("d001/secret")];
    let plans = graft_plans(&fake, pent_rules::FileKind::Read, &base);
    let dirs: Vec<PathBuf> = plans.iter().map(|(d, _)| d.clone()).collect();
    let wanted: Vec<PathBuf> = (0..MAX_CHILD_GRAFTS)
        .map(|i| base.join(format!("d{i:03}")))
        .collect();
    assert_eq!(dirs, wanted);
    assert_eq!(
        plans.get(1).map(|(_, h)| h.clone()),
        Some(vec![PathBuf::from("secret")])
    );
    // A child after the first `MAX_CHILD_PLANS` gets no plan.
    let late = tempfile::tempdir()?;
    let late = std::fs::canonicalize(late.path())?;
    let mut few = FakeDecider::new(Vec::new(), late.join("pent"));
    for i in 0..MAX_CHILD_PLANS {
        std::fs::create_dir(late.join(format!("a{i:03}")))?;
    }
    std::fs::create_dir(late.join("z"))?;
    few.graftable.push(late.join("z"));
    assert!(graft_plans(&few, pent_rules::FileKind::Read, &late).is_empty());
    fake.graftable.push(base.clone());
    let whole = graft_plans(&fake, pent_rules::FileKind::Read, &base);
    assert_eq!(
        whole,
        vec![(base.clone(), vec![PathBuf::from("d001/secret")])]
    );
    Ok(())
}

#[test]
fn the_holes_of_a_write_graft_go_up_to_their_first_component() {
    let holes = [
        PathBuf::from("a/b"),
        PathBuf::from("a/c/d"),
        PathBuf::from("e"),
        PathBuf::new(),
    ];
    assert_eq!(
        writable_holes(&holes),
        [PathBuf::new(), PathBuf::from("a"), PathBuf::from("e")]
    );
}
