//! The key of a set of rules: the file name of the root program.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::RuleError;

/// The maximum length of a rule key.
const MAX_KEY_LEN: usize = 64;

/// The key of a set of rules: the file name of the root program, for example
/// `claude` for `pent run -- ~/.local/bin/claude`.
///
/// A key has 1 to 64 characters from `[A-Za-z0-9._+@~-]`, and it does not
/// start with `.`. Thus a key is always a safe file name, and the names of
/// the well-known programs fit, for example `g++`, `clang++` and
/// `x86_64-linux-gnu-gcc`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuleKey(String);

impl TryFrom<String> for RuleKey {
    type Error = RuleError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<RuleKey> for String {
    fn from(key: RuleKey) -> Self {
        key.0
    }
}

/// Commands whose file name is a bad key, because many different programs
/// run through them. `pent run` shows a warning when one of these names is
/// the key and the user did not give `--key`.
const GENERIC_COMMANDS: &[&str] = &[
    "bash", "sh", "zsh", "fish", "dash", "env", "python", "python3", "node", "deno", "bun", "ruby",
    "perl", "php", "java", "npx", "uvx", "pipx", "sudo", "nix", "xargs",
];

impl RuleKey {
    /// Return true if the key is a generic interpreter or shell, for which
    /// the user should give `--key`.
    #[must_use]
    pub fn is_generic(&self) -> bool {
        GENERIC_COMMANDS.contains(&self.as_str())
    }

    /// Make a key from the command that the user gave. Pent uses the file
    /// name as typed, not the resolved path, so a new version directory of
    /// the program does not change the key.
    ///
    /// # Errors
    /// Returns an error if the command has no file name, or if the file name
    /// is not a valid key.
    pub fn from_command(command: &str) -> Result<Self, RuleError> {
        Path::new(command)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| RuleError::NoBasename(command.to_string()))?
            .parse()
    }

    /// The key as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RuleKey {
    type Err = RuleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(RuleError::EmptyKey);
        }
        if s.len() > MAX_KEY_LEN {
            return Err(RuleError::KeyTooLong(s.to_string()));
        }
        let valid = !s.starts_with('.')
            && s.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '~')
            });
        if !valid {
            return Err(RuleError::InvalidKey(s.to_string()));
        }
        Ok(Self(s.to_string()))
    }
}

impl fmt::Display for RuleKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
