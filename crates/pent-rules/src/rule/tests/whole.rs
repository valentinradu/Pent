//! The tests of the whole allow rules: a deny rule inside the width of an
//! allow rule makes a hole.

use super::*;

/// The allow rules of `set` that hold on their whole width.
fn whole_allows(set: &RuleSet) -> Vec<&Rule> {
    set.rules.iter().filter(|rule| set.is_whole(rule)).collect()
}

#[test]
fn a_deny_inside_an_allow_takes_the_allow_out_of_the_whole_allows() -> TestResult {
    let home = path("/home/u")?;
    let ssh = path("/home/u/.ssh")?;
    let key = path("/home/u/.ssh/id")?;
    let wide = file(
        FileKind::Read,
        PathWidth::Subtree(home.clone()),
        Decision::Allow,
    );
    let hole = file(
        FileKind::Read,
        PathWidth::Subtree(ssh.clone()),
        Decision::Deny,
    );
    // An exact allow at the top of the hole does not close the hole
    // below it.
    let top = file(
        FileKind::Read,
        PathWidth::Exact(ssh.clone()),
        Decision::Allow,
    );
    let rules = set(vec![wide.clone(), hole, top.clone()])?;
    assert_eq!(whole_allows(&rules), vec![&top]);
    assert_eq!(rules.decide(&read(&key)), Some(Decision::Deny));

    // A deny of a write leaves a read grant whole, and a deny of a read
    // makes a hole in a write grant.
    let no_write = file(
        FileKind::Write,
        PathWidth::Subtree(ssh.clone()),
        Decision::Deny,
    );
    assert_eq!(
        whole_allows(&set(vec![wide.clone(), no_write])?),
        vec![&wide]
    );
    let write = file(FileKind::Write, PathWidth::Subtree(home), Decision::Allow);
    let no_read = file(FileKind::Read, PathWidth::Exact(key), Decision::Deny);
    assert!(whole_allows(&set(vec![write, no_read])?).is_empty());

    // A wider deny loses to a deeper allow, so the allow stays whole.
    let deep = file(FileKind::Read, PathWidth::Subtree(ssh), Decision::Allow);
    let wide_deny = file(
        FileKind::Read,
        PathWidth::Subtree(path("/home")?),
        Decision::Deny,
    );
    assert_eq!(
        whole_allows(&set(vec![deep.clone(), wide_deny])?),
        vec![&deep]
    );
    Ok(())
}

#[test]
fn a_deny_inside_a_domain_or_on_a_socket_makes_a_hole() -> TestResult {
    let domain =
        |w: &str, d| -> Result<Rule, RuleError> { Ok(rule(Target::Domain(w.parse()?), d)) };
    let any = domain("**.example.com", Decision::Allow)?;
    let one = domain("*.example.com", Decision::Allow)?;
    let api = domain("api.example.com", Decision::Allow)?;
    let deeper = domain("*.cdn.example.com", Decision::Deny)?;
    // The deny covers names two labels below the base: only `**` reaches
    // them.
    let rules = set(vec![any, one.clone(), api.clone(), deeper])?;
    assert_eq!(whole_allows(&rules), vec![&one, &api]);
    let no_api = domain("api.example.com", Decision::Deny)?;
    assert!(whole_allows(&set(vec![api, no_api])?).is_empty());
    let other = domain("other.org", Decision::Allow)?;
    let no_one = domain("*.example.com", Decision::Deny)?;
    assert_eq!(
        whole_allows(&set(vec![other.clone(), no_one])?),
        vec![&other]
    );

    let sock = path("/run/x.sock")?;
    let allow = rule(Target::UnixSocket(sock.clone()), Decision::Allow);
    let deny = rule(Target::UnixSocket(sock), Decision::Deny);
    assert!(whole_allows(&set(vec![allow.clone(), deny])?).is_empty());
    let port = |n| NonZeroU16::new(n).ok_or(RuleError::EmptyKey);
    let open = rule(Target::Localhost(port(5432)?), Decision::Allow);
    let closed = rule(Target::Localhost(port(6379)?), Decision::Deny);
    assert_eq!(
        whole_allows(&set(vec![allow.clone(), open.clone(), closed])?),
        vec![&allow, &open]
    );
    Ok(())
}
