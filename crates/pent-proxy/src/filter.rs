//! Domain allowlist filtering with wildcard support.
#![allow(unreachable_pub)]
//!
//! Matches domains against a configured allowlist. Each entry is a
//! [`DomainWidth`] of `pent-profile`, the type of the rules, and the filter
//! uses its matcher ([`DomainWidth::covers`]). Thus the allowlist and the
//! rules give the same answer for each name. The forms:
//! - Exact matches: `api.anthropic.com`
//! - Wildcard subdomains: `*.github.com` (matches `api.github.com`, `raw.github.com`)
//! - Any depth: `**.example.com` (matches `a.b.example.com`).
//!
//! The filter refuses a pattern with two wildcards (`*.*.example.com`,
//! FUZZ-3), a wildcard with no base (`*`, `**`), and a wildcard that covers
//! a public suffix (`*.com`, `*.github.io`).
//!
//! # Matching Rules
//!
//! | Pattern | Matches | Does Not Match |
//! |---------|---------|----------------|
//! | `example.com` | `example.com` | `sub.example.com`, `www.example.com` |
//! | `*.example.com` | `sub.example.com`, `www.example.com` | `example.com`, `a.b.example.com` |
//! | `**.example.com` | `a.b.example.com`, `x.y.z.example.com` | `example.com` |
//!

use std::collections::HashSet;

use pent_profile::{DomainName, DomainNameError, DomainWidth};

/// Result of a domain match check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainMatch {
    /// Domain exactly matches an allowlist entry.
    Exact(String),

    /// Domain matches a wildcard pattern.
    Wildcard {
        /// The matched domain.
        domain: String,
        /// The pattern that matched.
        pattern: String,
    },

    /// Domain is not in the allowlist.
    Blocked,
}

impl DomainMatch {
    /// Returns `true` if the domain is allowed (exact or wildcard match).
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        !matches!(self, Self::Blocked)
    }

    /// Returns the matched domain if allowed.
    #[must_use]
    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Exact(d) => Some(d),
            Self::Wildcard { domain, .. } => Some(domain),
            Self::Blocked => None,
        }
    }
}

/// Domain filter with compiled allowlist patterns.
///
/// Efficiently checks domains against a list of allowed patterns.
/// Thread-safe and can be shared across async tasks.
pub struct DomainFilter {
    /// The widths of the allowlist, in the order of the entries.
    widths: Vec<DomainWidth>,

    /// The names of the exact widths, for a lookup in O(1).
    exact_matches: HashSet<DomainName>,
}

impl DomainFilter {
    /// Create a new domain filter from an allowlist.
    ///
    /// The filter skips patterns that are not valid and logs a warning for
    /// each of them. Use [`DomainFilter::try_new`] to get an error instead.
    ///
    /// # Arguments
    /// * `allowlist` - List of allowed domain patterns
    ///
    /// # Example
    /// ```
    /// use pent_proxy::{DomainFilter, DomainMatch};
    ///
    /// let filter = DomainFilter::new(&[
    ///     "api.anthropic.com".to_string(),
    ///     "*.github.com".to_string(),
    /// ]);
    /// assert!(matches!(
    ///     filter.matches("api.anthropic.com"),
    ///     DomainMatch::Exact(_)
    /// ));
    /// assert!(matches!(
    ///     filter.matches("raw.github.com"),
    ///     DomainMatch::Wildcard { .. }
    /// ));
    /// assert!(matches!(filter.matches("example.com"), DomainMatch::Blocked));
    /// ```
    #[must_use]
    pub fn new(allowlist: &[String]) -> Self {
        let mut filter = Self::empty();
        for entry in allowlist {
            if let Err(e) = filter.push(entry.clone()) {
                tracing::warn!(pattern = %entry, error = %e, "skip the allowlist pattern that is not valid");
            }
        }
        filter
    }

    /// Create a new domain filter from an allowlist, and reject patterns that
    /// are not valid.
    ///
    /// # Errors
    /// Returns the first [`DomainNameError`] if a pattern is not valid.
    pub fn try_new(allowlist: &[String]) -> Result<Self, DomainNameError> {
        let mut filter = Self::empty();
        for entry in allowlist {
            filter.push(entry.clone())?;
        }
        Ok(filter)
    }

    /// Create a filter with no patterns.
    fn empty() -> Self {
        Self {
            widths: Vec::new(),
            exact_matches: HashSet::new(),
        }
    }

    /// Check if a domain matches the allowlist.
    ///
    /// The filter normalizes the domain with the rules of [`DomainName`].
    /// A domain that is not a valid host name is blocked.
    ///
    /// # Arguments
    /// * `domain` - Domain to check
    ///
    /// # Returns
    /// * `DomainMatch::Exact` - Domain exactly matches an entry
    /// * `DomainMatch::Wildcard` - Domain matches a wildcard pattern
    /// * `DomainMatch::Blocked` - Domain is not allowed
    #[must_use]
    pub fn matches(&self, domain: &str) -> DomainMatch {
        domain
            .parse::<DomainName>()
            .map_or(DomainMatch::Blocked, |name| self.matches_name(&name))
    }

    /// Check a name that is already in normal form against the allowlist.
    #[must_use]
    pub fn matches_name(&self, name: &DomainName) -> DomainMatch {
        // Check exact matches first (O(1) lookup)
        if self.exact_matches.contains(name) {
            return DomainMatch::Exact(name.to_string());
        }

        // Check wildcard patterns
        for width in &self.widths {
            if !width.is_exact() && width.covers(name) {
                return DomainMatch::Wildcard {
                    domain: name.to_string(),
                    pattern: width.to_string(),
                };
            }
        }

        DomainMatch::Blocked
    }

    /// Returns `true` if the domain is allowed.
    ///
    /// Convenience method equivalent to `filter.matches(domain).is_allowed()`.
    #[must_use]
    pub fn is_allowed(&self, domain: &str) -> bool {
        self.matches(domain).is_allowed()
    }

    /// Return true if the allowlist permits `name`.
    #[must_use]
    pub fn allows(&self, name: &DomainName) -> bool {
        self.matches_name(name).is_allowed()
    }

    /// Get the number of patterns in the filter.
    #[must_use]
    pub const fn pattern_count(&self) -> usize {
        self.widths.len()
    }

    /// Get all patterns as strings, in their normal form.
    #[must_use]
    pub fn patterns(&self) -> Vec<String> {
        self.widths.iter().map(ToString::to_string).collect()
    }

    /// Add a domain pattern to this filter in-place.
    ///
    /// The `HashSet` and `Vec` are updated directly in O(1) amortized time.
    ///
    /// # Errors
    /// Returns a [`DomainNameError`] if the pattern is not valid. The filter
    /// does not change in this case.
    pub fn push(&mut self, domain: String) -> Result<(), DomainNameError> {
        let width = domain.parse::<DomainWidth>()?;
        if let DomainWidth::Exact(name) = &width {
            // Index the normalized form, because `matches` looks up the
            // normalized form of the queried domain.
            self.exact_matches.insert(name.clone());
        }
        self.widths.push(width);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
    /// (`psl`). The proxy took these patterns before step 9.4b; the rules
    /// never did.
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
    /// proxy took such a name before step 9.4b, and then the decider
    /// refused it; now the filter blocks it at once, as the rules do.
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
    /// a character that a name cannot hold. Before step 9.4b the filter
    /// removed it at the two ends.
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
    /// below it), so the filter refuses `*.githubusercontent.com` since
    /// step 9.4b, as the rules do; the exact names stay possible.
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
}

/// Property tests of the host normalization and of the domain filter.
///
/// The name comes from the hostile program, and the pattern comes from the
/// profile. The same properties run as a `cargo fuzz` target in `fuzz/`
/// (`domain_filter`); this module repeats them with a fixed seed, so
/// that the stable toolchain also checks them. See
/// `docs/testing/fuzzing-and-coverage.md`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // the generator uses only literals
mod filter_properties {
    use super::*;
    use crate::test_support::{rounds, Rng};

    /// The maximum length of a domain name in its text form.
    const MAX_NAME_LEN: usize = 253;

    /// The maximum length of one label.
    const MAX_LABEL_LEN: usize = 63;

    /// The normal form of a host name, as text.
    fn normalize(name: &str) -> Result<String, DomainNameError> {
        name.parse::<DomainName>().map(String::from)
    }

    /// The number of names that each property test reads by default.
    const ROUNDS: usize = 200_000;

    /// The characters that the generator puts in a name.
    const ALPHABET: &[u8] = b"ab.-_*0\x00 \x7fA\xc3\xa9";

    /// Build a name or a pattern.
    fn gen_name(rng: &mut Rng) -> String {
        let len = rng.below(20);
        let bytes: Vec<u8> = (0..len)
            .map(|_| {
                let at = rng.below(ALPHABET.len());
                *ALPHABET.get(at).unwrap_or(&b'a')
            })
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// A normalized name follows the rules of the documentation, and the
    /// normalization is idempotent. The proxy normalizes a name more than
    /// one time (the request, then the server name of the TLS session), and
    /// the second run must not change the decision.
    #[test]
    fn a_normalized_name_follows_the_rules() {
        let mut rng = Rng::new(0x5EED_0501);
        let total = rounds(ROUNDS);
        let mut checked = 0usize;
        for _ in 0..total {
            let text = gen_name(&mut rng);
            let Ok(name) = normalize(&text) else {
                continue;
            };
            checked = checked.saturating_add(1);
            assert!(name.is_ascii(), "the name {name:?} is not ASCII");
            assert!(!name.is_empty(), "the name is empty");
            assert!(name.len() <= MAX_NAME_LEN, "the name {name:?} is too long");
            assert_eq!(name, name.to_ascii_lowercase(), "the name is not lowercase");
            for label in name.split('.') {
                assert!(!label.is_empty(), "the name {name:?} has an empty label");
                assert!(label.len() <= MAX_LABEL_LEN, "a label is too long");
                assert!(
                    label
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                    "the name {name:?} has a character that is not permitted"
                );
                assert!(
                    !label.starts_with('-') && !label.ends_with('-'),
                    "the name {name:?} has a label with '-' at an edge"
                );
            }
            assert_eq!(
                normalize(&name).ok().as_deref(),
                Some(name.as_str()),
                "the normalization is not idempotent for {name:?}"
            );
        }
        assert!(
            checked > total / 100,
            "only {checked} of {total} inputs were a name; the test proves little"
        );
    }

    /// Build a pattern and a name that are often related, so that the
    /// filter really matches them. A pair of two names that have nothing in
    /// common proves nothing about the wildcard rules.
    fn gen_pair(rng: &mut Rng) -> (String, String) {
        const LABELS: [&str; 5] = ["a", "b", "example", "com", "x-y"];
        let label = |rng: &mut Rng| LABELS.get(rng.below(LABELS.len())).copied().unwrap_or("a");
        let depth = 1usize.saturating_add(rng.below(3));
        let base: Vec<&str> = (0..depth).map(|_| label(rng)).collect();
        let base = base.join(".");
        let pattern = match rng.below(4) {
            0 => format!("*.{base}"),
            1 => format!("**.{base}"),
            2 => base.clone(),
            _ => {
                // A pattern that is not valid, or a catch-all.
                let odd = ["*", "**", "*.*", "a..b", &base];
                odd.get(rng.below(odd.len()))
                    .copied()
                    .unwrap_or("*")
                    .to_string()
            }
        };
        let extra = rng.below(3);
        let mut name = String::new();
        for _ in 0..extra {
            name.push_str(label(rng));
            name.push('.');
        }
        name.push_str(&base);
        if rng.one_in(6) {
            name.push_str(".other");
        }
        if rng.one_in(8) {
            name = name.to_ascii_uppercase();
        }
        if rng.one_in(8) {
            name = gen_name(rng);
        }
        (pattern, name)
    }

    /// A wildcard pattern matches only a name below its suffix.
    #[test]
    fn a_wildcard_matches_only_below_its_suffix() {
        let mut rng = Rng::new(0x5EED_0502);
        let total = rounds(ROUNDS);
        let mut matched = 0usize;
        for _ in 0..total {
            let (pattern_text, name) = gen_pair(&mut rng);
            let Ok(pattern) = pattern_text.parse::<DomainWidth>() else {
                continue;
            };
            let Ok(name) = name.parse::<DomainName>() else {
                continue;
            };
            if !pattern.covers(&name) {
                continue;
            }
            matched = matched.saturating_add(1);
            let normalized = name.as_str();
            let text = pattern.to_string();
            if pattern.is_exact() {
                assert_eq!(normalized, text, "an exact pattern matched another name");
                continue;
            }
            // A wildcard always has a base: "*" and "**" are refused.
            let suffix = text.trim_start_matches('*');
            assert!(suffix.len() > 1, "the wildcard {text:?} has no base");
            let head = normalized.strip_suffix(suffix).unwrap_or_else(|| {
                panic!("{text:?} matched {normalized:?}, which is not below it")
            });
            assert!(!head.is_empty(), "the wildcard matched the bare domain");
            if !text.starts_with("**") {
                assert!(
                    !head.contains('.'),
                    "the single wildcard {text:?} matched more than one label"
                );
            }
        }
        assert!(
            matched > total / 1000,
            "only {matched} of {total} pairs matched; the test proves little"
        );
    }

    /// The catch-all patterns. Before step 9.4b, `*` allowed every name
    /// of one label and `**` allowed every name. They cover each public
    /// suffix, so the filter refuses them now, as the rules do, and no
    /// name gets through them.
    #[test]
    fn the_catch_all_patterns_are_refused() {
        for text in ["*", "**"] {
            let filter = DomainFilter::new(&[text.to_string()]);
            assert_eq!(filter.pattern_count(), 0, "{text:?} must be refused");
            assert!(!filter.is_allowed("localhost"), "{text:?} allows nothing");
            assert!(
                !filter.is_allowed("evil.example.com"),
                "{text:?} allows nothing"
            );
            assert!(DomainFilter::try_new(&[text.to_string()]).is_err());
        }
    }

    /// FUZZ-3. The documentation of this module names the form
    /// `*.*.example.com`, and says that it matches `a.b.example.com`. The
    /// code accepts a wildcard only in the first label, so it rejects the
    /// form. `DomainFilter::new` then drops the pattern and logs a
    /// warning, and the name stays blocked. The behaviour is fail-closed;
    /// the documentation is wrong.
    #[test]
    fn a_pattern_with_two_wildcards_is_rejected() {
        assert!(
            matches!(
                "*.*.example.com".parse::<DomainWidth>(),
                Err(DomainNameError::InvalidWildcard(_))
            ),
            "the parser now accepts two wildcards; update FUZZ-3"
        );
        let filter = DomainFilter::new(&["*.*.example.com".to_string()]);
        assert_eq!(
            filter.pattern_count(),
            0,
            "the filter kept a pattern that it cannot parse"
        );
        assert!(
            !filter.is_allowed("a.b.example.com"),
            "the dropped pattern must allow no name"
        );
    }
}
