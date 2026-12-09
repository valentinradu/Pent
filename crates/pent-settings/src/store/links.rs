//! The links between the keys and the profiles ([`ProfileLinks`]), and the
//! form of their file.

use pent_rules::RuleKey;
use thiserror::Error;

/// The file of the links between the keys and the profiles, in the
/// directory of the profiles.
pub(super) const LINKS_FILE: &str = ".uses.toml";

/// The lock file of [`LINKS_FILE`].
pub(super) const LINKS_LOCK: &str = ".uses.lock";

/// The version of the file of the links.
const LINKS_VERSION: u32 = 1;

/// The profiles that each key uses. At the start,
/// `pent run` adds the rules of each profile of its key to the rules of
/// the key, so a change of a profile reaches each key that uses it.
///
/// The file holds a version and a table of keys:
///
/// ```toml
/// version = 1
///
/// [uses]
/// cargo = ["rust-build"]
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileLinks {
    uses: std::collections::BTreeMap<RuleKey, Vec<RuleKey>>,
}

/// The file of the links is not valid.
#[derive(Debug, Error)]
pub enum LinksError {
    /// The text is not valid TOML, or it has an unknown field or a name
    /// that is not a valid key.
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
    /// The file has a version that this pent does not know.
    #[error("the version {0} is not known")]
    Version(u32),
}

/// The form of the file of the links.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LinksDoc {
    version: u32,
    #[serde(default)]
    uses: std::collections::BTreeMap<RuleKey, Vec<RuleKey>>,
}

impl ProfileLinks {
    /// Parse the text of the file of the links.
    pub(super) fn from_toml(text: &str) -> Result<Self, LinksError> {
        let doc: LinksDoc = toml::from_str(text)?;
        if doc.version != LINKS_VERSION {
            return Err(LinksError::Version(doc.version));
        }
        Ok(Self { uses: doc.uses })
    }

    /// The text of the file of the links.
    pub(super) fn to_toml(&self) -> String {
        let doc = LinksDoc {
            version: LINKS_VERSION,
            uses: self.uses.clone(),
        };
        // A map of names to lists of names always encodes.
        toml::to_string(&doc).unwrap_or_default()
    }

    /// The profiles of `key`, in the order of their links.
    #[must_use]
    pub fn of(&self, key: &RuleKey) -> &[RuleKey] {
        self.uses.get(key).map_or(&[], Vec::as_slice)
    }

    /// The keys that use `profile`, in order.
    #[must_use]
    pub fn users(&self, profile: &RuleKey) -> Vec<RuleKey> {
        self.uses
            .iter()
            .filter(|(_, profiles)| profiles.contains(profile))
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// Link `key` to `profile`. Returns false when the link exists.
    pub fn add(&mut self, key: &RuleKey, profile: &RuleKey) -> bool {
        let profiles = self.uses.entry(key.clone()).or_default();
        if profiles.contains(profile) {
            return false;
        }
        profiles.push(profile.clone());
        true
    }

    /// Remove the link of `key` to `profile`. Returns false when there was
    /// no such link.
    pub fn remove(&mut self, key: &RuleKey, profile: &RuleKey) -> bool {
        let Some(profiles) = self.uses.get_mut(key) else {
            return false;
        };
        let before = profiles.len();
        profiles.retain(|p| p != profile);
        let removed = profiles.len() != before;
        if profiles.is_empty() {
            self.uses.remove(key);
        }
        removed
    }

    /// Remove each link to `profile`. Returns the number of keys that lost
    /// it.
    pub fn remove_profile(&mut self, profile: &RuleKey) -> usize {
        let users = self.users(profile);
        for key in &users {
            self.remove(key, profile);
        }
        users.len()
    }
}
