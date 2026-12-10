//! The tests of the patterns and the names: the parse, the limits, and the
//! forms that the filter refuses.

use super::*;

/// The maximum length of a domain name in its text form.
const MAX_NAME_LEN: usize = 253;

#[test]
fn test_pattern_parse_exact() -> Result<(), DomainNameError> {
    let pattern = width("example.com")?;
    assert!(pattern.is_exact());
    assert_eq!(pattern.to_string(), "example.com");
    Ok(())
}

/// An exact pattern matches its own name and no other name.
#[test]
fn an_exact_pattern_matches_only_its_own_name() -> Result<(), DomainNameError> {
    let pattern = width("example.com")?;
    assert!(covers(&pattern, "example.com"));
    assert!(!covers(&pattern, "other.com"));
    assert!(!covers(&pattern, "sub.example.com"));
    Ok(())
}

/// The limit is 253 bytes: a name of 253 bytes is valid, and a name of
/// 254 bytes is not.
#[test]
fn the_name_length_limit_is_253_bytes() {
    let name_253 = make_name(MAX_NAME_LEN);
    assert_eq!(name_253.len(), MAX_NAME_LEN);
    assert_eq!(normalize(&name_253), Ok(name_253.clone()));
    let name_254 = make_name(MAX_NAME_LEN + 1);
    assert_eq!(
        normalize(&name_254),
        Err(DomainNameError::TooLong(name_254))
    );
}

/// A host name of exactly `len` bytes, with labels of 31 bytes.
fn make_name(len: usize) -> String {
    let mut name = String::new();
    while name.len() < len {
        if !name.is_empty() {
            name.push('.');
        }
        let room = len.saturating_sub(name.len()).min(31);
        name.push_str(&"a".repeat(room));
    }
    name
}

#[test]
fn test_pattern_parse_single_wildcard() -> Result<(), DomainNameError> {
    let pattern = width("*.example.com")?;
    assert!(!pattern.is_exact());
    assert!(covers(&pattern, "sub.example.com"));
    assert!(!covers(&pattern, "a.b.example.com"));
    Ok(())
}

#[test]
fn test_pattern_parse_multi_wildcard() -> Result<(), DomainNameError> {
    let pattern = width("**.example.com")?;
    assert!(!pattern.is_exact());
    assert!(covers(&pattern, "a.b.example.com"));
    assert!(covers(&pattern, "sub.example.com"));
    Ok(())
}

/// A wildcard with no base covers each top-level domain, which is a
/// public suffix. The filter refuses it, as the rules do.
#[test]
fn a_wildcard_with_no_base_is_refused() {
    for text in ["*", "**", "*.", "**."] {
        assert!(width(text).is_err(), "{text:?} must be refused");
    }
    assert!(matches!(
        width("*"),
        Err(DomainNameError::InvalidWildcard(_))
    ));
}

/// A wildcard never covers a public suffix or a shared hosting domain
/// (`psl`), as in the rules.
#[test]
fn a_wildcard_over_a_public_suffix_is_refused() {
    for text in [
        "*.com",
        "**.com",
        "*.co.uk",
        "**.github.io",
        "*.s3.amazonaws.com",
        "*.local",
    ] {
        assert!(
            matches!(width(text), Err(DomainNameError::WildcardTooWide(_))),
            "{text:?} must be refused"
        );
        let filter = DomainFilter::new(&[text.to_string()]);
        assert_eq!(filter.pattern_count(), 0, "{text:?} stays out");
        assert!(
            DomainFilter::try_new(&[text.to_string()]).is_err(),
            "{text:?} stops a run that gives it with --allow"
        );
    }
    // The exact name of a public suffix is no wildcard.
    assert!(DomainFilter::new(&["github.io".to_string()]).is_allowed("github.io"));
}

/// A label that starts or ends with `-` is no valid host name. The
/// filter blocks it at once, as the rules do.
#[test]
fn a_label_with_a_hyphen_at_an_edge_is_refused() {
    let filter = DomainFilter::new(&["**.example.com".to_string()]);
    for name in ["-a.example.com", "a-.example.com", "a.-b.example.com"] {
        assert!(matches!(
            normalize(name),
            Err(DomainNameError::HyphenAtEdge(_))
        ));
        assert!(!filter.is_allowed(name), "{name:?} must be blocked");
    }
    assert!(filter.is_allowed("a-b.example.com"));
    assert!(matches!(
        width("-a.com"),
        Err(DomainNameError::HyphenAtEdge(_))
    ));
}

/// The filter takes a pattern as it is, as the rules do: whitespace is
/// a character that a name cannot hold.
#[test]
fn a_pattern_with_whitespace_is_refused() {
    let filter = DomainFilter::new(&["  example.com  ".to_string()]);
    assert_eq!(filter.pattern_count(), 0);
    assert!(!filter.is_allowed("example.com"));
    assert!(matches!(
        width(" example.com"),
        Err(DomainNameError::InvalidCharacter { ch: ' ', .. })
    ));
}

#[test]
fn test_push_normalizes_exact_pattern() -> Result<(), DomainNameError> {
    let mut filter = DomainFilter::new(&[]);
    filter.push("Example.COM.".to_string())?;
    assert!(filter.is_allowed("example.com"));
    assert!(filter.is_allowed("EXAMPLE.com."));
    assert!(matches!(
        filter.matches("example.com"),
        DomainMatch::Exact(_)
    ));
    Ok(())
}

#[test]
fn test_push_rejects_non_ascii_pattern() {
    let mut filter = DomainFilter::new(&[]);
    let result = filter.push("b\u{fc}cher.example".to_string());
    assert!(matches!(result, Err(DomainNameError::NonAscii(_))));
    assert_eq!(filter.pattern_count(), 0);
}

#[test]
fn test_push_rejects_bad_wildcard() {
    let mut filter = DomainFilter::new(&[]);
    assert!(matches!(
        filter.push("api.*.example.com".to_string()),
        Err(DomainNameError::InvalidWildcard(_))
    ));
}

#[test]
fn test_try_new_rejects_invalid_pattern() {
    let result = DomainFilter::try_new(&["ok.com".to_string(), "bad domain.com".to_string()]);
    assert!(matches!(
        result,
        Err(DomainNameError::InvalidCharacter { ch: ' ', .. })
    ));
}

#[test]
fn test_new_skips_invalid_pattern() {
    let filter = DomainFilter::new(&["ok.com".to_string(), "\u{e9}.com".to_string()]);
    assert_eq!(filter.pattern_count(), 1);
    assert!(filter.is_allowed("ok.com"));
}

#[test]
fn the_domain_name_rules() {
    assert_eq!(
        normalize("API.GitHub.com."),
        Ok("api.github.com".to_string())
    );
    assert_eq!(
        normalize("_dmarc.example.com"),
        Ok("_dmarc.example.com".to_string())
    );
    assert_eq!(normalize(""), Err(DomainNameError::Empty));
    assert_eq!(normalize("."), Err(DomainNameError::Empty));
    assert!(matches!(
        normalize("a..b"),
        Err(DomainNameError::EmptyLabel(_))
    ));
    assert!(matches!(
        normalize(&"a".repeat(64)),
        Err(DomainNameError::LabelTooLong(_))
    ));
    assert!(matches!(
        normalize(&["a"; 130].join(".")),
        Err(DomainNameError::TooLong(_))
    ));
    assert!(matches!(
        normalize("evil.com\0.ok.com"),
        Err(DomainNameError::InvalidCharacter { .. })
    ));
    assert!(matches!(
        normalize("*.example.com"),
        Err(DomainNameError::InvalidCharacter { ch: '*', .. })
    ));
    assert!(matches!(
        normalize("-a.example.com"),
        Err(DomainNameError::HyphenAtEdge(_))
    ));
    assert!(matches!(
        normalize("b\u{fc}cher.example"),
        Err(DomainNameError::NonAscii(_))
    ));
}
