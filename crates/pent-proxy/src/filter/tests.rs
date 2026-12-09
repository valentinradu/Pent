
use super::*;

/// The maximum length of a domain name in its text form.
const MAX_NAME_LEN: usize = 253;

/// Parse an allowlist pattern.
fn width(text: &str) -> Result<DomainWidth, DomainNameError> {
    text.parse()
}

/// Return true if `width` covers the name `name` after its normalization.
fn covers(width: &DomainWidth, name: &str) -> bool {
    name.parse::<DomainName>()
        .is_ok_and(|name| width.covers(&name))
}

/// The normal form of a host name, as text.
fn normalize(name: &str) -> Result<String, DomainNameError> {
    name.parse::<DomainName>().map(String::from)
}

// ========================================================================
// DomainWidth Tests
// ========================================================================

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

// ========================================================================
// Exact Match Tests
// ========================================================================

#[test]
fn test_exact_match_same() {
    let filter = DomainFilter::new(&["example.com".to_string()]);
    assert!(filter.is_allowed("example.com"));
}

#[test]
fn test_exact_match_no_subdomain() {
    let filter = DomainFilter::new(&["example.com".to_string()]);
    assert!(!filter.is_allowed("sub.example.com"));
    assert!(!filter.is_allowed("www.example.com"));
}

#[test]
fn test_exact_match_no_parent() {
    let filter = DomainFilter::new(&["sub.example.com".to_string()]);
    assert!(!filter.is_allowed("example.com"));
}

#[test]
fn test_exact_match_different_tld() {
    let filter = DomainFilter::new(&["example.com".to_string()]);
    assert!(!filter.is_allowed("example.org"));
    assert!(!filter.is_allowed("example.net"));
}

// ========================================================================
// Single Wildcard Tests (*.example.com)
// ========================================================================

#[test]
fn test_single_wildcard_one_level() {
    let filter = DomainFilter::new(&["*.example.com".to_string()]);
    assert!(filter.is_allowed("sub.example.com"));
    assert!(filter.is_allowed("www.example.com"));
    assert!(filter.is_allowed("api.example.com"));
}

#[test]
fn test_single_wildcard_not_base() {
    // *.example.com should NOT match example.com
    let filter = DomainFilter::new(&["*.example.com".to_string()]);
    assert!(!filter.is_allowed("example.com"));
}

#[test]
fn test_single_wildcard_not_multi_level() {
    // *.example.com should NOT match a.b.example.com
    let filter = DomainFilter::new(&["*.example.com".to_string()]);
    assert!(!filter.is_allowed("a.b.example.com"));
    assert!(!filter.is_allowed("x.y.z.example.com"));
}

#[test]
fn test_single_wildcard_different_suffix() {
    let filter = DomainFilter::new(&["*.example.com".to_string()]);
    assert!(!filter.is_allowed("sub.example.org"));
    assert!(!filter.is_allowed("sub.notexample.com"));
}

// ========================================================================
// Multi Wildcard Tests (**.example.com)
// ========================================================================

#[test]
fn test_multi_wildcard_two_levels() {
    let filter = DomainFilter::new(&["**.example.com".to_string()]);
    assert!(filter.is_allowed("a.b.example.com"));
}

#[test]
fn test_multi_wildcard_many_levels() {
    let filter = DomainFilter::new(&["**.example.com".to_string()]);
    assert!(filter.is_allowed("a.b.c.d.e.example.com"));
}

#[test]
fn test_multi_wildcard_one_level() {
    // ** should also match single level subdomain
    let filter = DomainFilter::new(&["**.example.com".to_string()]);
    assert!(filter.is_allowed("sub.example.com"));
}

#[test]
fn test_multi_wildcard_not_base() {
    // **.example.com should NOT match example.com
    let filter = DomainFilter::new(&["**.example.com".to_string()]);
    assert!(!filter.is_allowed("example.com"));
}

// ========================================================================
// Case Sensitivity Tests
// ========================================================================

#[test]
fn test_case_insensitive_exact() {
    let filter = DomainFilter::new(&["Example.COM".to_string()]);
    assert!(filter.is_allowed("example.com"));
    assert!(filter.is_allowed("EXAMPLE.COM"));
    assert!(filter.is_allowed("ExAmPlE.cOm"));
}

#[test]
fn test_case_insensitive_wildcard() {
    let filter = DomainFilter::new(&["*.GitHub.COM".to_string()]);
    assert!(filter.is_allowed("api.github.com"));
    assert!(filter.is_allowed("API.GITHUB.COM"));
}

// ========================================================================
// Normalization Tests
// ========================================================================

#[test]
fn test_trailing_dot_ignored() {
    // DNS names can have trailing dot (FQDN)
    let filter = DomainFilter::new(&["example.com".to_string()]);
    assert!(filter.is_allowed("example.com."));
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
fn test_empty_domain_not_allowed() {
    let filter = DomainFilter::new(&["example.com".to_string()]);
    assert!(!filter.is_allowed(""));
}

// ========================================================================
// DomainMatch Type Tests
// ========================================================================

#[test]
fn test_domain_match_exact_type() {
    let filter = DomainFilter::new(&["exact.com".to_string()]);
    let result = filter.matches("exact.com");
    assert!(matches!(result, DomainMatch::Exact(_)));
    assert_eq!(result.domain(), Some("exact.com"));
}

#[test]
fn test_domain_match_wildcard_type() {
    let filter = DomainFilter::new(&["*.wild.com".to_string()]);
    let result = filter.matches("sub.wild.com");
    assert!(matches!(result, DomainMatch::Wildcard { .. }));
    assert_eq!(result.domain(), Some("sub.wild.com"));
}

#[test]
fn test_domain_match_blocked_type() {
    let filter = DomainFilter::new(&["allowed.com".to_string()]);
    let result = filter.matches("blocked.com");
    assert!(matches!(result, DomainMatch::Blocked));
    assert_eq!(result.domain(), None);
    assert!(!result.is_allowed());
}

// ========================================================================
// Multiple Patterns Tests
// ========================================================================

#[test]
fn test_multiple_exact_patterns() {
    let filter = DomainFilter::new(&[
        "a.com".to_string(),
        "b.com".to_string(),
        "c.com".to_string(),
    ]);
    assert!(filter.is_allowed("a.com"));
    assert!(filter.is_allowed("b.com"));
    assert!(filter.is_allowed("c.com"));
    assert!(!filter.is_allowed("d.com"));
}

#[test]
fn test_mixed_patterns() {
    let filter = DomainFilter::new(&[
        "exact.com".to_string(),
        "*.single.com".to_string(),
        "**.multi.com".to_string(),
    ]);
    assert!(filter.is_allowed("exact.com"));
    assert!(filter.is_allowed("sub.single.com"));
    assert!(filter.is_allowed("a.b.c.multi.com"));
    assert!(!filter.is_allowed("other.com"));
}

#[test]
fn test_overlapping_patterns() {
    // Both exact and wildcard match - exact should take precedence
    let filter = DomainFilter::new(&["api.github.com".to_string(), "*.github.com".to_string()]);
    let result = filter.matches("api.github.com");
    // Should prefer exact match
    assert!(matches!(result, DomainMatch::Exact(_)));
}

// ========================================================================
// Edge Cases
// ========================================================================

#[test]
fn test_empty_allowlist() {
    let filter = DomainFilter::new(&[]);
    assert!(!filter.is_allowed("any.com"));
    assert_eq!(filter.pattern_count(), 0);
}

#[test]
fn test_single_label_domain() {
    // "localhost" is a valid domain
    let filter = DomainFilter::new(&["localhost".to_string()]);
    assert!(filter.is_allowed("localhost"));
}

#[test]
fn test_very_long_domain() {
    // Max label is 63 chars, max domain is 253 chars
    let long_label = "a".repeat(63);
    let domain = format!("{long_label}.example.com");
    let filter = DomainFilter::new(&["*.example.com".to_string()]);
    assert!(filter.is_allowed(&domain));
}

#[test]
fn test_numeric_subdomain() {
    let filter = DomainFilter::new(&["*.example.com".to_string()]);
    assert!(filter.is_allowed("123.example.com"));
    assert!(filter.is_allowed("192-168-1-1.example.com"));
}

#[test]
fn test_hyphen_in_domain() {
    let filter = DomainFilter::new(&["my-domain.example.com".to_string()]);
    assert!(filter.is_allowed("my-domain.example.com"));
}

#[test]
fn test_punycode_domain() {
    // Internationalized domains use punycode (xn--...)
    let filter = DomainFilter::new(&["*.example.com".to_string()]);
    assert!(filter.is_allowed("xn--nxasmq5b.example.com"));
}

// ========================================================================
// Real-world Patterns
// ========================================================================

/// `githubusercontent.com` is a public suffix (each user has a name
/// below it), so the filter refuses `*.githubusercontent.com`, as
/// the rules do; the exact names stay possible.
#[test]
fn test_github_patterns() {
    let filter = DomainFilter::new(&[
        "github.com".to_string(),
        "*.github.com".to_string(),
        "*.githubusercontent.com".to_string(),
        "raw.githubusercontent.com".to_string(),
    ]);
    assert_eq!(filter.pattern_count(), 3);
    assert!(filter.is_allowed("github.com"));
    assert!(filter.is_allowed("api.github.com"));
    assert!(filter.is_allowed("raw.githubusercontent.com"));
    assert!(!filter.is_allowed("avatars.githubusercontent.com"));
}

#[test]
fn test_api_patterns() {
    let filter = DomainFilter::new(&[
        "api.anthropic.com".to_string(),
        "api.openai.com".to_string(),
    ]);
    assert!(filter.is_allowed("api.anthropic.com"));
    assert!(filter.is_allowed("api.openai.com"));
    assert!(!filter.is_allowed("anthropic.com"));
    assert!(!filter.is_allowed("openai.com"));
}

// ========================================================================
// Normalization and Validation Tests
// ========================================================================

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
fn test_lookup_rejects_unicode_case_folding() {
    // The Kelvin sign (U+212A) lowercases to "k" with Unicode rules.
    // The filter must not treat it as "k".
    let filter = DomainFilter::new(&["kelvin.com".to_string()]);
    assert!(!filter.is_allowed("\u{212a}elvin.com"));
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
