//! The tests of the values of a rule: the key, the rule path, the
//! workspace of a rule and the text of a target.

use super::*;

#[test]
fn a_rule_holds_in_its_workspace_or_everywhere() -> TestResult {
    let mut rule = rule(Target::Localhost(NonZeroU16::MIN), Decision::Allow);
    let app = path("/home/u/app")?;
    assert!(rule.holds_in(None) && rule.holds_in(Some(&app)));
    rule.workspace = Some(app.clone());
    assert!(rule.holds_in(Some(&app)));
    assert!(!rule.holds_in(Some(&path("/home/u/other")?)));
    // A directory below the workspace is another workspace.
    assert!(!rule.holds_in(Some(&path("/home/u/app/sub")?)));
    assert!(!rule.holds_in(None));
    Ok(())
}

#[test]
fn a_key_comes_from_the_file_name_of_the_command() -> TestResult {
    assert_eq!(
        RuleKey::from_command("~/.local/bin/claude")?.as_str(),
        "claude"
    );
    assert_eq!(RuleKey::from_command("cargo")?.as_str(), "cargo");
    for name in [
        "g++",
        "c++",
        "clang++",
        "x86_64-linux-gnu-gcc",
        "node@20",
        "vim~",
        "python3.12",
    ] {
        assert_eq!(
            RuleKey::from_command(&format!("/usr/bin/{name}"))?.as_str(),
            name
        );
    }
    for bad in ["a b", "a:b", "a$b", "a*b", "née", "a\\b", "a\nb"] {
        assert!(
            matches!(bad.parse::<RuleKey>(), Err(RuleError::InvalidKey(_))),
            "{bad:?}"
        );
    }
    assert!(matches!(
        RuleKey::from_command("/"),
        Err(RuleError::NoBasename(_))
    ));
    assert!(matches!(
        ".hidden".parse::<RuleKey>(),
        Err(RuleError::InvalidKey(_))
    ));
    assert!(matches!(
        "a/b".parse::<RuleKey>(),
        Err(RuleError::InvalidKey(_))
    ));
    assert!(matches!("".parse::<RuleKey>(), Err(RuleError::EmptyKey)));
    assert!(matches!(
        "x".repeat(65).parse::<RuleKey>(),
        Err(RuleError::KeyTooLong(_))
    ));
    Ok(())
}

#[test]
fn a_rule_path_has_one_normal_form_and_no_nul() -> TestResult {
    for (text, normal) in [
        ("//home//u/x/", "/home/u/x"),
        ("/home/./u", "/home/u"),
        ("/", "/"),
    ] {
        let p = RulePath::new(text)?;
        assert_eq!(p.as_path().as_os_str(), normal, "{text}");
    }
    assert_eq!(RulePath::new("//a//b/")?, RulePath::new("/a/b")?);
    assert!(matches!(
        RulePath::new("/run/x\0y"),
        Err(RuleError::PathHasNul(_))
    ));
    Ok(())
}

#[test]
fn a_rule_path_is_absolute_and_normal() {
    assert!(RulePath::new("/home/u/x").is_ok());
    assert!(matches!(
        RulePath::new("home/u"),
        Err(RuleError::RelativePath(_))
    ));
    assert!(matches!(
        RulePath::new("/home/u/../v"),
        Err(RuleError::PathNotNormal(_))
    ));
}

#[test]
fn a_target_has_a_short_text() -> TestResult {
    let file = |kind, width| Target::File { kind, width };
    let port = NonZeroU16::new(8080).ok_or(RuleError::EmptyKey)?;
    for (target, text) in [
        (
            file(FileKind::Read, PathWidth::Exact(path("/etc/hosts")?)),
            "read /etc/hosts",
        ),
        (
            file(FileKind::Write, PathWidth::Subtree(path("/home/u/.cargo")?)),
            "write /home/u/.cargo/**",
        ),
        (
            file(FileKind::Exec, PathWidth::Subtree(path("/")?)),
            "exec /**",
        ),
        (
            file(FileKind::List, PathWidth::Exact(path("/tmp")?)),
            "list /tmp",
        ),
        (Target::Domain("*.npmjs.org".parse()?), "domain *.npmjs.org"),
        (
            Target::UnixSocket(path("/run/x.sock")?),
            "unix-socket /run/x.sock",
        ),
        (Target::Localhost(port), "localhost 8080"),
    ] {
        assert_eq!(target.to_string(), text);
    }
    Ok(())
}
