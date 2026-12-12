//! The tests of the decision of a rule set: the kinds, the widths, and a
//! deny that always wins.

use super::*;

#[test]
fn each_file_kind_covers_the_expected_kinds() {
    use FileKind::{Exec, List, Read, Write};
    let all = [List, Read, Write, Exec];
    let expect =
        |rule: FileKind| -> Vec<FileKind> { all.into_iter().filter(|a| rule.covers(*a)).collect() };
    assert_eq!(expect(List), vec![List]);
    assert_eq!(expect(Read), vec![List, Read]);
    assert_eq!(expect(Write), vec![List, Read, Write]);
    assert_eq!(expect(Exec), vec![List, Read, Exec]);
}

#[test]
fn a_subtree_covers_the_paths_below_it_and_not_its_siblings() -> TestResult {
    let rules = set(vec![file(
        FileKind::Read,
        PathWidth::Subtree(path("/home/u/.cargo/registry")?),
        Decision::Allow,
    )])?;
    let inside = path("/home/u/.cargo/registry/src/x.rs")?;
    let base = path("/home/u/.cargo/registry")?;
    let sibling = path("/home/u/.cargo/registry-old/x")?;
    let parent = path("/home/u/.cargo/config.toml")?;
    assert_eq!(rules.decide(&read(&inside)), Some(Decision::Allow));
    assert_eq!(rules.decide(&read(&base)), Some(Decision::Allow));
    assert_eq!(rules.decide(&read(&sibling)), None);
    assert_eq!(rules.decide(&read(&parent)), None);
    // A read rule does not permit a write.
    let write = Access::File {
        kind: FileKind::Write,
        path: &inside,
    };
    assert_eq!(rules.decide(&write), None);
    Ok(())
}

#[test]
fn an_exact_list_rule_covers_only_that_directory() -> TestResult {
    let rules = set(vec![file(
        FileKind::List,
        PathWidth::Exact(path("/home/u")?),
        Decision::Allow,
    )])?;
    let home = path("/home/u")?;
    let below = path("/home/u/notes")?;
    assert_eq!(rules.decide(&list(&home)), Some(Decision::Allow));
    assert_eq!(rules.decide(&list(&below)), None);
    // A list rule gives the names, not the content.
    let read = Access::File {
        kind: FileKind::Read,
        path: &home,
    };
    assert_eq!(rules.decide(&read), None);
    Ok(())
}

#[test]
fn a_deny_always_wins() -> TestResult {
    let rules = set(vec![
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u/x")?),
            Decision::Allow,
        ),
        file(
            FileKind::Read,
            PathWidth::Exact(path("/home/u/x/secret")?),
            Decision::Deny,
        ),
        file(
            FileKind::Read,
            PathWidth::Subtree(path("/home/u")?),
            Decision::Deny,
        ),
    ])?;
    assert_eq!(
        rules.decide(&read(&path("/home/u/x/secret")?)),
        Some(Decision::Deny)
    );
    // The exact allow inside the subtree of a deny does not apply.
    assert_eq!(
        rules.decide(&read(&path("/home/u/x/a")?)),
        Some(Decision::Deny)
    );
    assert_eq!(
        rules.decide(&read(&path("/home/u/y")?)),
        Some(Decision::Deny)
    );
    assert_eq!(rules.decide(&read(&path("/home/v")?)), None);
    Ok(())
}

#[test]
fn deny_wins_a_tie() -> TestResult {
    let p = path("/home/u/x")?;
    let rules = set(vec![
        file(
            FileKind::Write,
            PathWidth::Exact(p.clone()),
            Decision::Allow,
        ),
        file(FileKind::Read, PathWidth::Exact(p.clone()), Decision::Deny),
    ])?;
    let read = Access::File {
        kind: FileKind::Read,
        path: &p,
    };
    assert_eq!(rules.decide(&read), Some(Decision::Deny));
    Ok(())
}

#[test]
fn a_deny_refuses_its_kind_and_the_wider_kinds_only() -> TestResult {
    let p = path("/home/u/x")?;
    let access = |kind| Access::File { kind, path: &p };
    let all = [
        FileKind::List,
        FileKind::Read,
        FileKind::Write,
        FileKind::Exec,
    ];
    let refused = |deny: FileKind| -> Result<Vec<FileKind>, RuleError> {
        let rules = set(vec![file(
            deny,
            PathWidth::Exact(p.clone()),
            Decision::Deny,
        )])?;
        Ok(all
            .into_iter()
            .filter(|k| rules.decide(&access(*k)) == Some(Decision::Deny))
            .collect())
    };
    use FileKind::{Exec, List, Read, Write};
    assert_eq!(refused(List)?, [List, Read, Write, Exec]);
    assert_eq!(refused(Read)?, [Read, Write, Exec]);
    assert_eq!(refused(Write)?, [Write]);
    assert_eq!(refused(Exec)?, [Exec]);
    // An allow keeps the narrower kinds.
    let rules = set(vec![file(
        Write,
        PathWidth::Exact(p.clone()),
        Decision::Allow,
    )])?;
    let allowed: Vec<FileKind> = all
        .into_iter()
        .filter(|k| rules.decide(&access(*k)) == Some(Decision::Allow))
        .collect();
    assert_eq!(allowed, [List, Read, Write]);
    Ok(())
}

#[test]
fn sockets_and_ports_match_exactly() -> TestResult {
    let sock = path("/run/user/1000/docker.sock")?;
    let other = path("/run/user/1000/other.sock")?;
    let port = NonZeroU16::new(5432).ok_or(RuleError::EmptyKey)?;
    let port2 = NonZeroU16::new(5433).ok_or(RuleError::EmptyKey)?;
    let rules = set(vec![
        rule(Target::UnixSocket(sock.clone()), Decision::Deny),
        rule(Target::Localhost(port), Decision::Allow),
    ])?;
    assert_eq!(
        rules.decide(&Access::UnixSocket(&sock)),
        Some(Decision::Deny)
    );
    assert_eq!(rules.decide(&Access::UnixSocket(&other)), None);
    assert_eq!(
        rules.decide(&Access::Localhost(port)),
        Some(Decision::Allow)
    );
    assert_eq!(rules.decide(&Access::Localhost(port2)), None);
    // A file rule never answers a socket access.
    let file_rules = set(vec![file(
        FileKind::Write,
        PathWidth::Subtree(path("/run/user/1000")?),
        Decision::Allow,
    )])?;
    assert_eq!(file_rules.decide(&Access::UnixSocket(&sock)), None);
    Ok(())
}
