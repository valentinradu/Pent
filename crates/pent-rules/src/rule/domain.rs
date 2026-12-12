//! A domain name in its normal form, and the domains that a network rule
//! covers: one name or a wildcard below a base.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::psl;

/// The maximum length of a domain name.
const MAX_DOMAIN_LEN: usize = 253;

/// The maximum length of one label of a domain name.
const MAX_LABEL_LEN: usize = 63;

/// A domain name or a domain width that is not valid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainNameError {
    /// The name is empty.
    #[error("the domain name is empty")]
    Empty,

    /// The name contains characters that are not ASCII.
    ///
    /// Pent includes no IDNA library. Write internationalized names in
    /// their punycode (`xn--`) form.
    #[error("the domain name {0:?} contains non-ASCII characters; use the punycode (xn--) form")]
    NonAscii(String),

    /// The name contains a character that is not permitted in a host name.
    #[error("the domain name {name:?} contains the character {ch:?}, which is not permitted")]
    InvalidCharacter {
        /// The name that has the problem.
        name: String,
        /// The character that is not permitted.
        ch: char,
    },

    /// The name contains an empty label (for example `a..b`).
    #[error("the domain name {0:?} contains an empty label")]
    EmptyLabel(String),

    /// A label in the name is longer than 63 bytes.
    #[error("the domain name {0:?} contains a label that is longer than 63 bytes")]
    LabelTooLong(String),

    /// A label in the name starts or ends with `-`.
    #[error("the domain name {0:?} contains a label that starts or ends with '-'")]
    HyphenAtEdge(String),

    /// The name is longer than 253 bytes.
    #[error("the domain name {0:?} is longer than 253 bytes")]
    TooLong(String),

    /// A wildcard is in a position that is not permitted. Only the first
    /// label of a width can be `*` or `**`, and a base must follow it.
    #[error("the pattern {0:?} has a wildcard in a position that is not permitted")]
    InvalidWildcard(String),

    /// A wildcard would cover a public suffix or a shared hosting domain.
    #[error("the wildcard {0:?} is too wide: it covers a public suffix")]
    WildcardTooWide(String),
}

/// A domain name in normal form: lowercase ASCII, no trailing dot.
///
/// This is the one validator of a domain name for the rules, the classes
/// and the proxy. The proxy checks and resolves the same normal form, thus
/// the decision always applies to the name that the proxy resolves.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DomainName(String);

impl TryFrom<String> for DomainName {
    type Error = DomainNameError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<DomainName> for String {
    fn from(name: DomainName) -> Self {
        name.0
    }
}

impl DomainName {
    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Check one label of the lowercase name `name`.
fn check_label(name: &str, label: &str) -> Result<(), DomainNameError> {
    if label.is_empty() {
        return Err(DomainNameError::EmptyLabel(name.to_string()));
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(DomainNameError::LabelTooLong(name.to_string()));
    }
    // DNS allows `_` (`_dmarc`, the labels of a service): a name with it
    // must get a question, not a silent refusal.
    if let Some(ch) = label
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || *c == '-' || *c == '_'))
    {
        return Err(DomainNameError::InvalidCharacter {
            name: name.to_string(),
            ch,
        });
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(DomainNameError::HyphenAtEdge(name.to_string()));
    }
    Ok(())
}

impl FromStr for DomainName {
    type Err = DomainNameError;

    /// Lowercase the ASCII letters, remove one trailing dot, and check the
    /// name. The function refuses a name that is not ASCII, that is empty
    /// or longer than 253 bytes, an empty label, a label longer than 63
    /// bytes, a label that starts or ends with `-`, and characters other
    /// than letters, digits, `-` and `_`. It removes no whitespace.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if !s.is_ascii() {
            return Err(DomainNameError::NonAscii(s.to_string()));
        }
        let lower = s.to_ascii_lowercase();
        let name = lower.strip_suffix('.').unwrap_or(&lower);
        if name.is_empty() {
            return Err(DomainNameError::Empty);
        }
        if name.len() > MAX_DOMAIN_LEN {
            return Err(DomainNameError::TooLong(name.to_string()));
        }
        for label in name.split('.') {
            check_label(name, label)?;
        }
        Ok(Self(name.to_string()))
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The domains that a network rule or an entry of the proxy allowlist
/// covers: `*.example.com` is exactly one more label, `**.example.com` is
/// any depth. Neither form covers `example.com` itself, and no wildcard
/// covers a public suffix. This is the one wildcard type of the rules, the
/// classes and the proxy, and [`DomainWidth::covers`] is its one matcher.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum DomainWidth {
    /// The name itself.
    Exact(DomainName),
    /// `*.base`: one more label.
    OneLabel(DomainName),
    /// `**.base`: one or more labels.
    AnyDepth(DomainName),
}

/// How deep a domain wildcard goes below its base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// `*.base`: exactly one more label.
    OneLabel,
    /// `**.base`: one or more labels.
    Any,
}

impl DomainWidth {
    /// Make a wildcard below `base` with the depth `depth`.
    ///
    /// # Errors
    /// Returns [`DomainNameError::WildcardTooWide`] if the wildcard would
    /// cover a public suffix, for example `*.com` or `*.github.io`.
    pub fn wildcard(base: DomainName, depth: Depth) -> Result<Self, DomainNameError> {
        let width = match depth {
            Depth::Any => Self::AnyDepth(base),
            Depth::OneLabel => Self::OneLabel(base),
        };
        if !psl::wildcard_allowed(width.name().as_str()) {
            return Err(DomainNameError::WildcardTooWide(width.to_string()));
        }
        Ok(width)
    }

    /// The name of an exact width, or the base of a wildcard.
    #[must_use]
    pub const fn name(&self) -> &DomainName {
        match self {
            Self::Exact(name) | Self::OneLabel(name) | Self::AnyDepth(name) => name,
        }
    }

    /// Return true if the width is one name, not a wildcard.
    #[must_use]
    pub const fn is_exact(&self) -> bool {
        matches!(self, Self::Exact(_))
    }

    /// Return true if each name of this width is also in `outer`.
    #[must_use]
    pub fn within(&self, outer: &Self) -> bool {
        let under = |base: &DomainName, other: &DomainName| {
            base == other || Self::AnyDepth(other.clone()).covers(base)
        };
        match (self, outer) {
            (Self::Exact(name), _) => outer.covers(name),
            (Self::OneLabel(a), Self::OneLabel(b)) => a == b,
            (Self::OneLabel(a) | Self::AnyDepth(a), Self::AnyDepth(b)) => under(a, b),
            _ => false,
        }
    }

    /// Return true if the width covers `name`.
    #[must_use]
    pub fn covers(&self, name: &DomainName) -> bool {
        let base = match self {
            Self::Exact(exact) => return exact == name,
            Self::OneLabel(base) | Self::AnyDepth(base) => base,
        };
        // The labels in front of the base, without the dot before the base.
        let Some(head) = name
            .as_str()
            .strip_suffix(base.as_str())
            .and_then(|rest| rest.strip_suffix('.'))
        else {
            return false;
        };
        match self {
            Self::OneLabel(_) => !head.is_empty() && !head.contains('.'),
            Self::Exact(_) | Self::AnyDepth(_) => !head.is_empty(),
        }
    }
}

impl TryFrom<String> for DomainWidth {
    type Error = DomainNameError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<DomainWidth> for String {
    fn from(width: DomainWidth) -> Self {
        width.to_string()
    }
}

impl FromStr for DomainWidth {
    type Err = DomainNameError;

    /// Parse the form `name`, `*.base` or `**.base`. The base follows the
    /// rules of [`DomainName`]. The function refuses a wildcard in another
    /// position (`a.*.com`, `*.*.com`), a wildcard with no base (`*`,
    /// `**`), and a wildcard that covers a public suffix (`*.com`).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (base, depth) = if let Some(base) = s.strip_prefix("**.") {
            (base, Some(Depth::Any))
        } else if let Some(base) = s.strip_prefix("*.") {
            (base, Some(Depth::OneLabel))
        } else {
            (s, None)
        };
        if base.contains('*') {
            return Err(DomainNameError::InvalidWildcard(s.to_string()));
        }
        let base = base.parse()?;
        match depth {
            Some(depth) => Self::wildcard(base, depth),
            None => Ok(Self::Exact(base)),
        }
    }
}

impl fmt::Display for DomainWidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(name) => write!(f, "{name}"),
            Self::OneLabel(base) => write!(f, "*.{base}"),
            Self::AnyDepth(base) => write!(f, "**.{base}"),
        }
    }
}
