//! Domain allowlist filtering with wildcard support.
#![allow(unreachable_pub)]
//!
//! Matches domains against a configured allowlist. Each entry is a
//! [`DomainWidth`] of `pent-rules`, the type of the rules, and the filter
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

use pent_rules::{DomainName, DomainNameError, DomainWidth};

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
    pub(crate) const fn is_allowed(&self) -> bool {
        !matches!(self, Self::Blocked)
    }

    /// Returns the matched domain if allowed.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn domain(&self) -> Option<&str> {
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
    pub(crate) fn matches_name(&self, name: &DomainName) -> DomainMatch {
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
    pub(crate) fn allows(&self, name: &DomainName) -> bool {
        self.matches_name(name).is_allowed()
    }

    /// Get the number of patterns in the filter.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn pattern_count(&self) -> usize {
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
    pub(crate) fn push(&mut self, domain: String) -> Result<(), DomainNameError> {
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
mod tests;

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

    /// The catch-all patterns `*` and `**`. They cover each public
    /// suffix, so the filter refuses them, as the rules do, and no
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
