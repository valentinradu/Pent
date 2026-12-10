//! The tests of the domain names and the domain widths: the normal form,
//! the errors, the wildcards and the public suffixes.

use super::*;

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
