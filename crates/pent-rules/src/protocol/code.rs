//! The codes of the protocol: a number that pent shows as a short text, for
//! a session and for a question.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::text::safe;

/// The characters of a code: the digits and the lowercase letters, without
/// `0`, `1`, `i`, `l` and `o`, which look like other characters.
pub(crate) const CODE_ALPHABET: &[u8; 31] = b"23456789abcdefghjkmnpqrstuvwxyz";

/// The length of a code.
pub(crate) const CODE_LEN: usize = 6;

/// The number of codes: 31^6. The value of a [`SessionId`] or of a
/// [`QuestionId`] is below it.
pub const CODE_SPACE: u64 = 887_503_681;

/// The base of a code: the number of its characters.
const CODE_BASE: u64 = 31;

/// A code is not valid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} is not a code of pent: a code has {CODE_LEN} characters from 2-9 and a-z, without i, l and o", safe(.0))]
pub struct BadCode(String);

/// The text of `value` as a code. A value at or above [`CODE_SPACE`] has
/// no code.
fn code_text(value: u64) -> Option<String> {
    if value >= CODE_SPACE {
        return None;
    }
    let mut digits = [b'2'; CODE_LEN];
    let mut rest = value;
    for digit in digits.iter_mut().rev() {
        let index = usize::try_from(rest % CODE_BASE).ok()?;
        *digit = *CODE_ALPHABET.get(index)?;
        rest /= CODE_BASE;
    }
    Some(digits.iter().map(|&b| char::from(b)).collect())
}

/// The value of the code `text`. An uppercase letter counts as lowercase.
fn code_value(text: &str) -> Result<u64, BadCode> {
    let bad = || BadCode(text.to_string());
    if text.chars().count() != CODE_LEN {
        return Err(bad());
    }
    text.chars().try_fold(0_u64, |value, c| {
        let lower = u8::try_from(c.to_ascii_lowercase()).map_err(|_| bad())?;
        let index = CODE_ALPHABET
            .iter()
            .position(|&a| a == lower)
            .ok_or_else(bad)?;
        let index = u64::try_from(index).map_err(|_| bad())?;
        // Six digits of base 31 stay far below `u64::MAX`.
        Ok(value.saturating_mul(CODE_BASE).saturating_add(index))
    })
}

/// A number that pent shows as a code of [`CODE_LEN`] characters, for
/// example `k3m9tx`. pentd draws each number at random, so a number of a
/// pentd that stopped does not name a question of the next pentd, and a
/// typo rarely names another open question.
macro_rules! code_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// The value is below [`CODE_SPACE`]. The text and the JSON form are
        /// the code.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub u64);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match code_text(self.0) {
                    Some(text) => f.write_str(&text),
                    None => write!(f, "<{} out of range>", self.0),
                }
            }
        }

        impl std::str::FromStr for $name {
            type Err = BadCode;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                code_value(text).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let text = code_text(self.0)
                    .ok_or_else(|| serde::ser::Error::custom("the number has no code"))?;
                serializer.serialize_str(&text)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                text.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

code_id!(
    /// The number of a session: one run of `pent run`. pentd gives it.
    SessionId
);

code_id!(
    /// The number of a question. pentd gives it, and `pent allow ID` names
    /// it.
    QuestionId
);
