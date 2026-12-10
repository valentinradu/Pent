//! The unit tests of the domain filter, with one file for each topic.
//! This file holds the helpers that the topics share.

use super::*;

mod matching;
mod patterns;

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
