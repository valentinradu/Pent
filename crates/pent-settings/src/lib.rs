//! The settings and the stores of pent.
//!
//! This crate provides:
//! - The global settings `pent.toml` ([`PentConfig`]): the `[proxy]` tunables
//!   and the `[[sandbox.mounts]]`. The file has no paths and no domains.
//! - The rule files of each key and the profiles ([`RuleStore`],
//!   [`ProfileLinks`]).
//! - The shared sandbox types ([`SandboxPaths`], [`NetworkMode`], [`Mount`]).
//!
//! Pent finds its files with the XDG rules (see [`PentDirs`]):
//! `$XDG_CONFIG_HOME/pent` (default `~/.config/pent`) and
//! `$XDG_STATE_HOME/pent` (default `~/.local/state/pent`).
//!
//! # Example
//!
//! ```no_run
//! use pent_settings::{ConfigLoader, PentDirs};
//!
//! let dirs = PentDirs::from_env();
//! let config = ConfigLoader::load(std::path::Path::new("."), dirs.as_ref()).unwrap();
//! println!("{:?}", config.proxy.upstream_dns);
//! ```

mod advisor;
mod loader;
mod network;
mod notify;
mod paths;
mod private_file;
mod runtime;
mod store;

pub use advisor::{
    AdvisorModel, AdvisorServer, AdvisorSettings, BadAdvisorModel, BadAdvisorServer,
};
pub use loader::ConfigLoader;
pub use network::NetworkMode;
pub use notify::{EmptyNotifyCommand, NotifyCommand, NotifySettings};
pub use paths::{child_home, expand_and_join, RwGlobError, SandboxPaths};
pub use runtime::{current_uid, RuntimeDir, RuntimeDirError, HIDDEN_ROOTS};
pub use store::{ForgetRules, LinksError, PentDirs, ProfileLinks, RuleStore, StoreError};

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

use paths::expand_and_join_with;

/// Errors from settings operations.
#[derive(Error, Debug)]
pub enum SettingsError {
    /// TOML deserialization failed.
    #[error("Failed to parse config: {0}")]
    ParseError(#[from] toml::de::Error),

    /// TOML deserialization of a specific config file failed.
    #[error("Failed to parse config file {}: {source}", path.display())]
    ParseFile {
        /// The config file that failed to parse.
        path: PathBuf,
        /// The parse error.
        source: Box<toml::de::Error>,
    },

    /// A config file does not contain valid UTF-8.
    #[error("Config file {} is not valid UTF-8", path.display())]
    NotUtf8 {
        /// The config file with the invalid content.
        path: PathBuf,
    },

    /// TOML serialization failed.
    #[error("Failed to serialize config: {0}")]
    SerializeError(#[from] toml::ser::Error),

    /// I/O error reading or writing a config file.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The config file has a key that pent does not use now. The message
    /// tells the user where the setting went.
    #[error("{}: {message}", path.display())]
    MovedKey {
        /// The config file with the old key.
        path: PathBuf,
        /// What changed and what to do.
        message: &'static str,
    },
}

/// An additional mount point exposed inside the sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// Path to expose. Pent expands a leading `~`. The loader resolves a
    /// relative path against the workspace.
    pub path: PathBuf,
    /// Whether the path is read-only inside the sandbox.
    ///
    /// The default is `true`. Set `readonly = false` to give write access.
    #[serde(default = "default_mount_readonly")]
    pub readonly: bool,
}

/// Default value of [`Mount::readonly`]: a mount is read-only unless the
/// config says otherwise.
const fn default_mount_readonly() -> bool {
    true
}

/// TOML `[sandbox]` section.
///
/// The section has only the mounts. The paths are in the profiles.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSettings {
    /// Additional mount points.
    #[serde(default)]
    pub mounts: Vec<Mount>,
}

/// The proxy policy for destination addresses that are not public.
///
/// These addresses are loopback, private (RFC 1918), CGNAT, link-local,
/// unique local and multicast addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivateDestinations {
    /// The proxy rejects these addresses, also for an allowed domain.
    #[default]
    Deny,
    /// The proxy connects to these addresses for an allowed domain.
    Allow,
}

/// TOML `[proxy]` section: the tunables of the proxy.
///
/// The section has no domains. The domains are in the profiles.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxySettings {
    /// Upstream DNS servers (e.g. `["8.8.8.8:53"]`).
    /// If absent, system resolvers from `/etc/resolv.conf` are used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_dns: Option<Vec<String>>,

    /// DNS response TTL in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ttl_seconds: Option<u32>,

    /// TCP connection timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_connect_timeout_secs: Option<u64>,

    /// TCP idle timeout in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_idle_timeout_secs: Option<u64>,

    /// The policy for destinations that are not public. The default is
    /// `"deny"`. Set `"allow"` when an allowed domain resolves to an
    /// internal address (for example a company registry on `10.x`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_destinations: Option<PrivateDestinations>,
}

/// The keys that older versions of pent used, and where each setting went.
///
/// Each entry is `(table, key, message)`. An empty table is the top level.
const MOVED_KEYS: &[(&str, &str, &str)] = &[
    (
        "",
        "judge",
        "pent has no section [judge] now: it is [advisor], with the same keys and no `mode`; \
         the advisor only annotates, and the human decides each question",
    ),
    (
        "",
        "profiles",
        "`profiles` was removed: pent asks while a program runs and keeps each answer as a rule; \
         see `pent rules`",
    ),
    (
        "sandbox",
        "paths",
        "`sandbox.paths` was removed: pent asks for each path and keeps the answer as a rule; \
         see `pent rules`",
    ),
    (
        "proxy",
        "domain_allowlist",
        "`domain_allowlist` was removed: pent asks for each domain and keeps the answer as a \
         rule; see `pent rules`",
    ),
    (
        "sandbox",
        "network",
        "`sandbox.network` was removed; `pent run --network` sets the network mode",
    ),
];

/// Find the first old key in the TOML text.
///
/// Returns `None` when the text has no old key, or when the text is not valid
/// TOML. The typed parse then reports the syntax error.
fn find_moved_key(text: &str) -> Option<&'static str> {
    let table: toml::Table = text.parse().ok()?;
    MOVED_KEYS.iter().find_map(|&(section, key, message)| {
        let scope = if section.is_empty() {
            Some(&table)
        } else {
            table.get(section).and_then(toml::Value::as_table)
        };
        scope
            .is_some_and(|t| t.contains_key(key))
            .then_some(message)
    })
}

/// Top-level pent configuration, corresponding to the global `pent.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PentConfig {
    /// Sandbox configuration.
    #[serde(default)]
    pub sandbox: SandboxSettings,

    /// Proxy configuration.
    #[serde(default)]
    pub proxy: ProxySettings,

    /// The notification hook of pentd.
    #[serde(default)]
    pub notify: NotifySettings,

    /// The advisor model of pentd.
    #[serde(default)]
    pub advisor: AdvisorSettings,
}

impl PentConfig {
    /// Parse a `PentConfig` from a TOML string.
    ///
    /// # Errors
    /// Returns `SettingsError::MovedKey` if the TOML has a key of an older
    /// version of pent, and `SettingsError::ParseError` if the TOML is
    /// malformed or contains unrecognised keys for this schema.
    pub fn parse(toml: &str) -> Result<Self, SettingsError> {
        if let Some(message) = find_moved_key(toml) {
            return Err(SettingsError::MovedKey {
                path: PathBuf::from("pent.toml"),
                message,
            });
        }
        toml::from_str(toml).map_err(SettingsError::ParseError)
    }

    /// Parse a `PentConfig` from the bytes of the file at `path`.
    ///
    /// This function does not read `path`. It uses `path` only in the error
    /// message.
    ///
    /// # Errors
    /// Returns `SettingsError::NotUtf8` if the bytes are not UTF-8,
    /// `SettingsError::MovedKey` if the file has a key of an older version of
    /// pent, or `SettingsError::ParseFile` if the TOML is malformed or
    /// contains unrecognised keys.
    pub fn parse_file_contents(path: &Path, contents: &[u8]) -> Result<Self, SettingsError> {
        let text = std::str::from_utf8(contents).map_err(|_| SettingsError::NotUtf8 {
            path: path.to_path_buf(),
        })?;
        if let Some(message) = find_moved_key(text) {
            return Err(SettingsError::MovedKey {
                path: path.to_path_buf(),
                message,
            });
        }
        toml::from_str(text).map_err(|source| SettingsError::ParseFile {
            path: path.to_path_buf(),
            source: Box::new(source),
        })
    }

    /// Load a `PentConfig` from a file on disk.
    ///
    /// # Errors
    /// Returns `SettingsError::Io` on read failure, and the errors of
    /// [`PentConfig::parse_file_contents`].
    pub fn load(path: &Path) -> Result<Self, SettingsError> {
        let contents = std::fs::read(path)?;
        Self::parse_file_contents(path, &contents)
    }

    /// Expand `~` in mount paths, and resolve relative mount paths against
    /// `base`.
    ///
    /// The loader calls this function with the workspace as `base`. Pent does
    /// not normalize `..`.
    pub fn resolve_relative_paths(&mut self, base: &Path) {
        let home = dirs::home_dir();
        for mount in &mut self.sandbox.mounts {
            mount.path = expand_and_join_with(&mount.path, home.as_deref(), base);
        }
    }

    /// Serialize this config to a TOML string.
    ///
    /// # Errors
    /// Returns `SettingsError::SerializeError` if serialization fails.
    pub fn to_toml(&self) -> Result<String, SettingsError> {
        toml::to_string_pretty(self).map_err(SettingsError::SerializeError)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test stops at the first failure
mod tests;
