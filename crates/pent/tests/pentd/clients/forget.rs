//! `pent rules forget` through pentd: each form of the forget removes only
//! the rules that it names.

use super::*;

#[test]
fn pent_rules_forget_goes_through_pentd_and_keeps_the_other_rules() -> TestResult {
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let rules = state.path().join("pent/rules");
    std::fs::create_dir_all(&rules)?;
    let file = rules.join("cargo.toml");
    std::fs::write(&file, TWO_RULES)?;
    let _pentd = ready(&rt, state.path())?;

    let err = fails(&pent(
        &rt,
        state.path(),
        &["rules", "forget", "cargo", "3"],
    )?)?;
    assert!(err.contains("cargo has no rule 3"), "{err}");
    let err = fails(&pent(
        &rt,
        state.path(),
        &["rules", "forget", "cargo", "0"],
    )?)?;
    assert!(err.contains("cargo has no rule 0"), "{err}");

    let (_, err) = ok(&pent(
        &rt,
        state.path(),
        &["rules", "forget", "cargo", "1"],
    )?)?;
    assert!(
        err.contains("forgot 1 rule of cargo: read /home/u/reg/**"),
        "{err}"
    );
    let text = std::fs::read_to_string(&file)?;
    assert!(!text.contains("/home/u/reg"), "{text}");
    assert!(text.contains("# The database."), "{text}");
    assert!(text.contains("port = 5432"), "{text}");

    let (_, err) = ok(&pent(&rt, state.path(), &["rules", "forget", "cargo"])?)?;
    assert!(err.contains("forgot 1 rule of cargo"), "{err}");
    let (out, err) = ok(&pent(&rt, state.path(), &["rules", "show", "cargo"])?)?;
    assert!(out.is_empty() && err.contains("none"), "{out}{err}");

    // A key with no file gets no file.
    let (_, err) = ok(&pent(&rt, state.path(), &["rules", "forget", "node"])?)?;
    assert!(err.contains("node has no such rule now"), "{err}");
    assert!(!rules.join("node.toml").exists());
    Ok(())
}

#[test]
fn a_forget_by_target_removes_only_that_target() -> TestResult {
    // The CLI sends the target, not the number, so a change of the
    // order of the file cannot make pentd remove another rule.
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let rules = state.path().join("pent/rules");
    std::fs::create_dir_all(&rules)?;
    std::fs::write(rules.join("cargo.toml"), TWO_RULES)?;
    let _pentd = ready(&rt, state.path())?;
    let mut client = Client::connect(&rt)?;
    let port = std::num::NonZeroU16::new(5432).ok_or("port 0")?;
    let key: pent_rules::RuleKey = "cargo".parse()?;
    let forget = |target| {
        Message::Forget(pent_rules::Forget {
            key: key.clone(),
            target: Some(target),
            workspace: None,
        })
    };
    client.send(forget(Target::Localhost(port)))?;
    assert!(matches!(client.recv()?, Message::Forgotten(f) if f.count == 1));
    // The same target again: nothing goes, and the other rule stays.
    client.send(forget(Target::Localhost(port)))?;
    assert!(matches!(client.recv()?, Message::Forgotten(f) if f.count == 0));
    let (out, _) = ok(&pent(&rt, state.path(), &["rules", "show", "cargo"])?)?;
    assert_eq!(out.lines().count(), 1, "{out}");
    assert!(out.contains("read /home/u/reg/**"), "{out}");
    Ok(())
}

/// One target in three places: in each workspace, in `/srv/app` and in
/// `/srv/other`.
const ONE_TARGET_THREE_WORKSPACES: &str = r#"version = 1

[[rule]]
kind = "localhost"
port = 5432
decision = "allow"
source = "human"
created = 2026-11-22T12:00:00Z

[[rule]]
kind = "localhost"
port = 5432
decision = "allow"
source = "human"
created = 2026-11-22T12:00:01Z
workspace = "/srv/app"

[[rule]]
kind = "localhost"
port = 5432
decision = "deny"
source = "human"
created = 2026-11-22T12:00:02Z
workspace = "/srv/other"
"#;

#[test]
fn a_forget_by_number_keeps_the_rules_of_the_other_workspaces() -> TestResult {
    // The rule number 2 is the rule of `/srv/app`: the rule of
    // `/srv/other` and the rule with no workspace have the same target,
    // and they stay.
    let rt = Runtime::new()?;
    let state = tempfile::tempdir()?;
    let rules = state.path().join("pent/rules");
    std::fs::create_dir_all(&rules)?;
    let file = rules.join("cargo.toml");
    std::fs::write(&file, ONE_TARGET_THREE_WORKSPACES)?;
    let _pentd = ready(&rt, state.path())?;
    let (_, err) = ok(&pent(
        &rt,
        state.path(),
        &["rules", "forget", "cargo", "2"],
    )?)?;
    assert!(err.contains("forgot 1 rule of cargo"), "{err}");
    let text = std::fs::read_to_string(&file)?;
    assert!(!text.contains("/srv/app"), "{text}");
    assert!(text.contains("/srv/other"), "{text}");
    assert_eq!(text.matches("[[rule]]").count(), 2, "{text}");
    // The rule with no workspace is now number 1.
    let (_, err) = ok(&pent(
        &rt,
        state.path(),
        &["rules", "forget", "cargo", "1"],
    )?)?;
    assert!(err.contains("forgot 1 rule of cargo"), "{err}");
    let text = std::fs::read_to_string(&file)?;
    assert!(text.contains("/srv/other"), "{text}");
    assert_eq!(text.matches("[[rule]]").count(), 1, "{text}");
    Ok(())
}
