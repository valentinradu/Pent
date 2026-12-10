//! The tests of the match of a name against the allowlist: exact names,
//! wildcards, the case, and real lists.

use super::*;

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

#[test]
fn test_trailing_dot_ignored() {
    // DNS names can have trailing dot (FQDN)
    let filter = DomainFilter::new(&["example.com".to_string()]);
    assert!(filter.is_allowed("example.com."));
}

#[test]
fn test_empty_domain_not_allowed() {
    let filter = DomainFilter::new(&["example.com".to_string()]);
    assert!(!filter.is_allowed(""));
}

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

#[test]
fn test_lookup_rejects_unicode_case_folding() {
    // The Kelvin sign (U+212A) lowercases to "k" with Unicode rules.
    // The filter must not treat it as "k".
    let filter = DomainFilter::new(&["kelvin.com".to_string()]);
    assert!(!filter.is_allowed("\u{212a}elvin.com"));
}
