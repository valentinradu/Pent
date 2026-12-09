
use super::*;

type TestResult = Result<(), RuleError>;

fn path(p: &str) -> Result<RulePath, RuleError> {
    RulePath::new(p)
}

fn rule(target: Target, decision: Decision) -> Rule {
    Rule {
        target,
        decision,
        source: Source::Human,
        created: SystemTime::UNIX_EPOCH,
        workspace: None,
    }
}

fn file(kind: FileKind, width: PathWidth, decision: Decision) -> Rule {
    rule(Target::File { kind, width }, decision)
}

fn read(path: &RulePath) -> Access<'_> {
    Access::File {
        kind: FileKind::Read,
        path,
    }
}

fn list(path: &RulePath) -> Access<'_> {
    Access::File {
        kind: FileKind::List,
        path,
    }
}

fn set(rules: Vec<Rule>) -> Result<RuleSet, RuleError> {
    Ok(RuleSet {
        key: "claude".parse()?,
        rules,
    })
}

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
fn a_domain_name_is_normalized_and_checked() -> TestResult {
    assert_eq!(
        "API.Example.COM.".parse::<DomainName>()?.as_str(),
        "api.example.com"
    );
    for bad in ["", "a..b", "-a.com", "a-.com", "a b.com", "a!b.com"] {
        assert!(
            bad.parse::<DomainName>().is_err(),
            "{bad:?} must be refused"
        );
    }
    // DNS allows `_`, and the proxy takes it: a question, not a silent
    // refusal.
    for good in ["a_b.com", "_dmarc.example.com"] {
        assert_eq!(good.parse::<DomainName>()?.as_str(), good);
    }
    Ok(())
}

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
fn the_most_specific_rule_wins() -> TestResult {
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
    assert_eq!(
        rules.decide(&read(&path("/home/u/x/a")?)),
        Some(Decision::Allow)
    );
    assert_eq!(
        rules.decide(&read(&path("/home/u/y")?)),
        Some(Decision::Deny)
    );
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
fn domain_widths_follow_the_proxy() -> TestResult {
    let name = |s: &str| s.parse::<DomainName>();
    let rules = set(vec![
        rule(
            Target::Domain(DomainWidth::Exact(name("api.example.com")?)),
            Decision::Allow,
        ),
        rule(
            Target::Domain(DomainWidth::wildcard(name("npmjs.org")?, Depth::OneLabel)?),
            Decision::Allow,
        ),
        rule(
            Target::Domain(DomainWidth::wildcard(name("cdn.net.example")?, Depth::Any)?),
            Decision::Allow,
        ),
    ])?;
    let decide = |s: &str| -> Result<Option<Decision>, RuleError> {
        Ok(rules.decide(&Access::Domain(&name(s)?)))
    };
    assert_eq!(decide("api.example.com")?, Some(Decision::Allow));
    assert_eq!(decide("www.example.com")?, None);
    assert_eq!(decide("registry.npmjs.org")?, Some(Decision::Allow));
    assert_eq!(
        decide("npmjs.org")?,
        None,
        "a wildcard does not cover its base"
    );
    assert_eq!(decide("a.b.npmjs.org")?, None, "*. is one label");
    assert_eq!(
        decide("a.b.cdn.net.example")?,
        Some(Decision::Allow),
        "**. is any depth"
    );
    assert_eq!(decide("evilnpmjs.org")?, None);
    Ok(())
}

/// The one matcher of a domain width, which the rules and the proxy
/// share: a wildcard compares whole labels, and covers no base.
#[test]
fn a_domain_width_covers_whole_labels_below_its_base() -> TestResult {
    let name = |s: &str| s.parse::<DomainName>();
    let one: DomainWidth = "*.npmjs.org".parse()?;
    let any: DomainWidth = "**.npmjs.org".parse()?;
    let exact: DomainWidth = "npmjs.org".parse()?;
    for width in [&one, &any, &exact] {
        assert_eq!(width.name(), &name("npmjs.org")?);
    }
    let cases = [
        ("npmjs.org", false, false, true),
        ("a.npmjs.org", true, true, false),
        ("a.b.npmjs.org", false, true, false),
        ("evilnpmjs.org", false, false, false),
        ("a.evilnpmjs.org", false, false, false),
        ("npmjs.org.evil", false, false, false),
    ];
    for (text, by_one, by_any, by_exact) in cases {
        let n = name(text)?;
        assert_eq!(one.covers(&n), by_one, "*. and {text}");
        assert_eq!(any.covers(&n), by_any, "**. and {text}");
        assert_eq!(exact.covers(&n), by_exact, "exact and {text}");
    }
    Ok(())
}

/// Each problem of a name has its own error, so the proxy and the rule
/// file tell the user what is wrong.
#[test]
fn a_bad_domain_name_names_its_problem() {
    let name = |s: &str| s.parse::<DomainName>();
    assert_eq!(name(""), Err(DomainNameError::Empty));
    assert_eq!(name("."), Err(DomainNameError::Empty));
    assert!(matches!(
        name("b\u{fc}cher.de"),
        Err(DomainNameError::NonAscii(_))
    ));
    assert!(matches!(name("a..b"), Err(DomainNameError::EmptyLabel(_))));
    assert!(matches!(
        name(&"a".repeat(64)),
        Err(DomainNameError::LabelTooLong(_))
    ));
    assert!(matches!(
        name(&["a"; 130].join(".")),
        Err(DomainNameError::TooLong(_))
    ));
    assert!(matches!(
        name("a b.com"),
        Err(DomainNameError::InvalidCharacter { ch: ' ', .. })
    ));
    assert!(matches!(
        name("-a.com"),
        Err(DomainNameError::HyphenAtEdge(_))
    ));
    assert!(matches!(
        name("a-.com"),
        Err(DomainNameError::HyphenAtEdge(_))
    ));
    for text in ["*", "**", "a.*.com", "*.*.com", "***.com"] {
        assert!(
            matches!(
                text.parse::<DomainWidth>(),
                Err(DomainNameError::InvalidWildcard(_))
            ),
            "{text:?}"
        );
    }
}

#[test]
fn a_wildcard_cannot_cover_a_public_suffix() -> TestResult {
    for base in ["com", "co.uk", "github.io"] {
        let result = DomainWidth::wildcard(base.parse()?, Depth::OneLabel);
        assert!(
            matches!(result, Err(DomainNameError::WildcardTooWide(_))),
            "{base}"
        );
    }
    Ok(())
}

#[test]
fn a_domain_width_parses_the_form_of_the_proxy() -> TestResult {
    for text in ["api.example.com", "*.npmjs.org", "**.cdn.example"] {
        assert_eq!(text.parse::<DomainWidth>()?.to_string(), text);
    }
    assert!(matches!(
        "*.co.uk".parse::<DomainWidth>(),
        Err(DomainNameError::WildcardTooWide(_))
    ));
    assert!(matches!(
        "*.".parse::<DomainWidth>(),
        Err(DomainNameError::Empty)
    ));
    assert!(matches!(
        "a.*.com".parse::<DomainWidth>(),
        Err(DomainNameError::InvalidWildcard(_))
    ));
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
