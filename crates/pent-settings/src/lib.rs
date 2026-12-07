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

mod loader;
mod private_file;
mod runtime;
mod store;

pub use loader::ConfigLoader;
pub use runtime::{current_uid, RuntimeDir, RuntimeDirError, HIDDEN_ROOTS};
pub use store::{ForgetRules, LinksError, PentDirs, ProfileLinks, RuleStore, StoreError};

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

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

/// A `read_write` entry uses a glob, which the Linux backend does not support.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[error(
    "read_write path {entry:?} uses a glob ('*') which is not supported \
     on Linux (a Landlock rule binds to one existing path); \
     remove the trailing '*' or use the exact filename"
)]
pub struct RwGlobError {
    /// The `read_write` entry that ends with `*`.
    pub entry: String,
}

/// Network isolation mode for sandboxed processes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
// Deserialization goes through `NetworkModeRepr`: serde ignores unknown keys
// of a unit variant in an internally tagged enum, also with
// `deny_unknown_fields`.
#[serde(tag = "mode", rename_all = "snake_case", from = "NetworkModeRepr")]
pub enum NetworkMode {
    /// Unrestricted network access.
    Unrestricted,
    /// Only loopback (127.0.0.1 / `::1`) is reachable.
    LocalhostOnly,
    /// Route all traffic through a local proxy at the given address.
    ///
    /// `proxy_addr` and `dns_port` are assigned at runtime when the proxy
    /// server starts; they are not read from or written to config files.
    ///
    /// On Linux, the sandbox ignores both values: the child makes the proxy
    /// listeners on fixed loopback ports in its own network namespace
    /// (`pent_sandbox::child_proxy_addr`).
    ProxyOnly {
        /// The address of the proxy as the child sees it.
        #[serde(skip, default = "default_proxy_addr")]
        proxy_addr: std::net::SocketAddr,
        /// The port of the DNS server of the proxy as the child sees it.
        #[serde(skip)]
        dns_port: u16,
    },
    /// No network access at all.
    #[default]
    Blocked,
}

fn default_proxy_addr() -> std::net::SocketAddr {
    std::net::SocketAddr::from(([127, 0, 0, 1], 0))
}

/// The TOML form of [`NetworkMode`]: a table with only the `mode` key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkModeRepr {
    mode: NetworkModeKind,
}

/// The values of the `mode` key.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NetworkModeKind {
    Unrestricted,
    LocalhostOnly,
    ProxyOnly,
    Blocked,
}

impl From<NetworkModeRepr> for NetworkMode {
    fn from(repr: NetworkModeRepr) -> Self {
        match repr.mode {
            NetworkModeKind::Unrestricted => Self::Unrestricted,
            NetworkModeKind::LocalhostOnly => Self::LocalhostOnly,
            NetworkModeKind::ProxyOnly => Self::ProxyOnly {
                proxy_addr: default_proxy_addr(),
                dns_port: 0,
            },
            NetworkModeKind::Blocked => Self::Blocked,
        }
    }
}

type ExpandedPath = (PathBuf, bool);
type ExpandedPathLists = (
    Vec<ExpandedPath>,
    Vec<ExpandedPath>,
    Vec<ExpandedPath>,
    Vec<ExpandedPath>,
);

/// Filesystem paths made available to the sandboxed process.
///
/// Each entry is a string. Pent expands a leading `~` or `~/` to the home
/// directory. Pent does not expand environment variables such as `$HOME`.
/// [`SandboxPaths::resolve_relative`] resolves a relative entry against the
/// workspace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxPaths {
    /// Paths that may be traversed (stat / readdir) but not read or written.
    #[serde(default)]
    pub traversal: Vec<String>,
    /// Paths accessible for reading.
    #[serde(default)]
    pub read: Vec<String>,
    /// Paths accessible for reading and execution (binary directories, installed tools).
    #[serde(default)]
    pub execute: Vec<String>,
    /// Paths accessible for reading and writing.
    #[serde(default)]
    pub read_write: Vec<String>,
}

impl SandboxPaths {
    /// Merge `other` paths on top of `self`, deduplicating all four lists.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.traversal.extend(other.traversal);
        dedup_preserve_order(&mut self.traversal);
        self.read.extend(other.read);
        dedup_preserve_order(&mut self.read);
        self.execute.extend(other.execute);
        dedup_preserve_order(&mut self.execute);
        self.read_write.extend(other.read_write);
        dedup_preserve_order(&mut self.read_write);
        self
    }

    /// Validate that no `read_write` entry ends with `*`.
    ///
    /// On Linux, a Landlock rule binds to the inode of one existing path, so
    /// a glob pattern (`~/.claude.json*`) cannot name the files that a
    /// program makes later. A file in a FUSE area needs no such rule: the
    /// FUSE server decides each access by its path.
    ///
    /// # Errors
    ///
    /// Returns [`RwGlobError`] for the first `read_write` entry that ends
    /// with `*`.
    pub fn validate_no_rw_globs(&self) -> Result<(), RwGlobError> {
        match self.read_write.iter().find(|entry| entry.ends_with('*')) {
            Some(entry) => Err(RwGlobError {
                entry: entry.clone(),
            }),
            None => Ok(()),
        }
    }

    /// Resolve each relative entry against `base`.
    ///
    /// An entry that starts with `/` or `~` does not change. Pent does not
    /// normalize `..`, thus an entry such as `../other` names a directory
    /// outside `base`.
    pub fn resolve_relative(&mut self, base: &Path) {
        for list in [
            &mut self.traversal,
            &mut self.read,
            &mut self.execute,
            &mut self.read_write,
        ] {
            for entry in list.iter_mut() {
                if let Some(resolved) = resolve_entry(entry, base) {
                    *entry = resolved;
                }
            }
        }
    }

    /// Expand each list into `PathBuf` values.
    ///
    /// Expand paths, resolving `~/` to the user's home directory.
    ///
    /// Returns `(traversal, read, execute, read_write)` where each list contains
    /// `(path, is_glob)` pairs.  A path is a glob when the config entry ends
    /// with `*`; the `*` is stripped from the returned `PathBuf` and callers
    /// should treat the path as a prefix (matching the path and everything
    /// under / starting with it).
    #[must_use]
    pub fn expand_paths(&self) -> ExpandedPathLists {
        let home = dirs::home_dir();
        let expand = |s: &str| -> ExpandedPath {
            let (s, is_glob) = s
                .strip_suffix('*')
                .map_or((s, false), |stripped| (stripped, true));
            (expand_tilde(Path::new(s), home.as_deref()), is_glob)
        };
        let to_paths = |v: &Vec<String>| v.iter().map(|s| expand(s)).collect::<Vec<_>>();
        (
            to_paths(&self.traversal),
            to_paths(&self.read),
            to_paths(&self.execute),
            to_paths(&self.read_write),
        )
    }
}

/// Expand a leading `~` component in `path` to the home directory of the
/// user.
///
/// The path does not change when the home directory is not known or when the
/// first component is not `~`. Use this function for a list that
/// [`SandboxPaths`] does not hold, for example the Unix sockets of a
/// profile.
#[must_use]
pub fn expand_home(path: &Path) -> PathBuf {
    expand_tilde(path, dirs::home_dir().as_deref())
}

/// Expand a leading `~` component in `path` to the home directory of the
/// user, then make a relative result absolute against `base`.
///
/// An absolute path stays as it is, and an empty path gives `base`. Only
/// the component `~` expands: `~user` is a relative name. When the home
/// directory is not known, `~` stays and the path joins `base`. The
/// function does not remove `..` and reads nothing from the file system.
#[must_use]
pub fn expand_and_join(path: &Path, base: &Path) -> PathBuf {
    expand_and_join_with(path, dirs::home_dir().as_deref(), base)
}

/// [`expand_and_join`] with the home directory `home`.
fn expand_and_join_with(path: &Path, home: Option<&Path>, base: &Path) -> PathBuf {
    let expanded = expand_tilde(path, home);
    if expanded.as_os_str().is_empty() {
        // `Path::join` with an empty path adds a separator at the end.
        return base.to_path_buf();
    }
    base.join(expanded)
}

/// The home directory of the child of a run.
///
/// `run_home` is the `HOME` of the environment of the run (from `--env` or
/// from the environment of pent). It wins when it is set; else the home
/// directory of the user applies. A relative `HOME` of the run names a
/// directory below `cwd`, the working directory of the child, as it does
/// for the programs of the child. An empty `HOME` of the run, or a home
/// directory of the user that is not absolute, gives `None`. The function
/// reads nothing from the file system.
///
/// The FUSE area, the classes of pentd and the agent sockets of the mask
/// all use this function, so they agree on one directory.
#[must_use]
pub fn child_home(run_home: Option<&str>, cwd: &Path) -> Option<PathBuf> {
    child_home_with(run_home, dirs::home_dir(), cwd)
}

/// [`child_home`] with the home directory of the user `user_home`.
fn child_home_with(
    run_home: Option<&str>,
    user_home: Option<PathBuf>,
    cwd: &Path,
) -> Option<PathBuf> {
    match run_home {
        Some("") => None,
        Some(home) => Some(cwd.join(home)),
        None => user_home.filter(|home| home.is_absolute()),
    }
}

/// Expand a leading `~` component in `path` to `home`.
///
/// The path does not change when `home` is `None` or when the first component
/// is not `~`.
fn expand_tilde(path: &Path, home: Option<&Path>) -> PathBuf {
    let Some(home) = home else {
        return path.to_path_buf();
    };
    match path.strip_prefix("~") {
        Ok(rest) if rest.as_os_str().is_empty() => home.to_path_buf(),
        Ok(rest) => home.join(rest),
        Err(_) => path.to_path_buf(),
    }
}

/// Resolve one relative config entry against `base`.
///
/// Returns `None` when the entry is empty, absolute, or starts with `~`, or
/// when the result is not valid UTF-8. In these cases the entry stays as it is.
fn resolve_entry(entry: &str, base: &Path) -> Option<String> {
    if entry.is_empty() || entry.starts_with('~') || Path::new(entry).is_absolute() {
        return None;
    }
    base.join(entry).into_os_string().into_string().ok()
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

/// TOML `[advisor]` section: the model that pentd asks before the human
/// (`docs/design/pent.md`, section 8). The model runs behind a local
/// llama.cpp server; without `server` there is no advisor.
///
/// Only the global `pent.toml` can set it: pentd reads only that file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisorSettings {
    /// The llama.cpp server, on loopback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<AdvisorServer>,
    /// The name of the model on the server. `llama-swap` routes by it; a
    /// plain `llama-server` does not need it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<AdvisorModel>,
    /// The file that holds the API key of the server, when the server has
    /// one (`llama-server --api-key-file`). A `~` at the start is the home
    /// directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<PathBuf>,
    /// The files and directories of the server and of its models (the model
    /// files, the configuration of `llama-swap`). They are in the pent
    /// class: the sandbox cannot see them, so no program can give the advisor
    /// a softer model or a softer prompt. A `~` at the start is the home
    /// directory; a relative path has no effect, and `pent check` says so.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protect: Vec<PathBuf>,
    /// The other ports of the server, for example the port of each
    /// `llama-server` that `llama-swap` starts. They are in the pent class,
    /// as the port of `server`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<std::num::NonZeroU16>,
}

impl AdvisorSettings {
    /// The file of the API key, with `~` expanded.
    #[must_use]
    pub fn api_key_path(&self) -> Option<PathBuf> {
        self.api_key_file.as_deref().map(expand_home)
    }

    /// The paths of `protect`, with `~` expanded to `home` (the home
    /// directory of the caller; `None` keeps the `~`).
    #[must_use]
    pub fn protect_paths(&self, home: Option<&Path>) -> Vec<PathBuf> {
        self.protect.iter().map(|p| expand_tilde(p, home)).collect()
    }
}

/// The server of the advisor is not a URL that pent takes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "the advisor server `{0}` is not `http://HOST:PORT` with the host 127.0.0.1, [::1] or localhost"
)]
pub struct BadAdvisorServer(String);

/// The address of a llama.cpp server on loopback, from a URL
/// `http://HOST:PORT` (the port 80 when the URL has none). The host is
/// `127.0.0.1`, `[::1]` or `localhost` (that is, `127.0.0.1` and then
/// `[::1]`, with no lookup): the cases hold paths and command lines, and
/// they stay on the machine. pent talks plain HTTP: there is no TLS on
/// loopback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AdvisorServer {
    url: String,
    /// The addresses to try, in order: one, or two for `localhost`.
    addrs: Vec<std::net::SocketAddr>,
    port: u16,
}

impl AdvisorServer {
    /// The addresses of the server, in the order to try them.
    #[must_use]
    pub fn addrs(&self) -> &[std::net::SocketAddr] {
        &self.addrs
    }

    /// The port of the server.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The URL as the settings file gives it.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }
}

impl std::fmt::Display for AdvisorServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.url)
    }
}

impl TryFrom<String> for AdvisorServer {
    type Error = BadAdvisorServer;

    fn try_from(url: String) -> Result<Self, Self::Error> {
        let bad = || BadAdvisorServer(url.clone());
        let rest = url.strip_prefix("http://").ok_or_else(bad)?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let authority = pent_rules::parse_authority(rest).map_err(|_| bad())?;
        let port = authority.port().map_or(80, std::num::NonZeroU16::get);
        let v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        // The host as written: only these three forms name the loopback.
        let ips = match authority.written_host() {
            "127.0.0.1" => vec![v4],
            "[::1]" => vec![v6],
            "localhost" => vec![v4, v6],
            _ => return Err(bad()),
        };
        Ok(Self {
            addrs: ips
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, port))
                .collect(),
            port,
            url,
        })
    }
}

impl From<AdvisorServer> for String {
    fn from(server: AdvisorServer) -> Self {
        server.url
    }
}

/// The name of the advisor model is empty, too long, or has a control or a
/// format character.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "the advisor model must be a name of 1 to 256 characters with no control or format \
     character (a bidi mark or a zero-width space shows a name that is not the name)"
)]
pub struct BadAdvisorModel;

/// The name of a model on the server of the advisor: 1 to 256 bytes with no
/// control character.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AdvisorModel(String);

impl AdvisorModel {
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for AdvisorModel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for AdvisorModel {
    type Error = BadAdvisorModel;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        if name.is_empty() || name.len() > 256 || name.chars().any(pent_rules::is_unsafe_char) {
            return Err(BadAdvisorModel);
        }
        Ok(Self(name))
    }
}

impl From<AdvisorModel> for String {
    fn from(model: AdvisorModel) -> Self {
        model.0
    }
}

/// TOML `[notify]` section: the hook that pentd runs when new questions
/// come.
///
/// Only the global `pent.toml` can set it: the hook runs outside the
/// sandbox, and pent has no settings file in a workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifySettings {
    /// The program and its arguments. pentd runs it with no shell, and with
    /// the number of open questions in `PENT_PENDING`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<NotifyCommand>,
}

/// The command of the notification hook is empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the notify command is empty; give the program as the first element")]
pub struct EmptyNotifyCommand;

/// A command for the notification hook: a program and its arguments, with
/// a program that is not empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct NotifyCommand(Vec<String>);

impl NotifyCommand {
    /// The program.
    #[must_use]
    pub fn program(&self) -> &str {
        self.0.first().map_or("", String::as_str)
    }

    /// The arguments after the program.
    #[must_use]
    pub fn args(&self) -> &[String] {
        self.0.get(1..).unwrap_or_default()
    }
}

impl TryFrom<Vec<String>> for NotifyCommand {
    type Error = EmptyNotifyCommand;

    fn try_from(parts: Vec<String>) -> Result<Self, Self::Error> {
        if parts.first().is_none_or(String::is_empty) {
            return Err(EmptyNotifyCommand);
        }
        Ok(Self(parts))
    }
}

impl From<NotifyCommand> for Vec<String> {
    fn from(command: NotifyCommand) -> Self {
        command.0
    }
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

/// Remove duplicates from a `Vec<String>` while preserving insertion order.
fn dedup_preserve_order(v: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    v.retain(|x| seen.insert(x.clone()));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    #[test]
    fn the_advisor_has_its_section_and_the_old_one_says_where_it_went() {
        assert_eq!(
            PentConfig::parse("").unwrap().advisor,
            AdvisorSettings::default()
        );
        let protected = PentConfig::parse(
            "[advisor]\nprotect = [\"/m/models\", \"/etc/llama-swap.yaml\"]\nports = [5800, 5801]\n",
        )
        .unwrap()
        .advisor;
        assert_eq!(
            protected.protect_paths(None),
            [
                PathBuf::from("/m/models"),
                PathBuf::from("/etc/llama-swap.yaml")
            ]
        );
        let tilde = PentConfig::parse("[advisor]\nprotect = [\"~/models\"]\n")
            .unwrap()
            .advisor;
        assert_eq!(
            tilde.protect_paths(Some(Path::new("/home/u"))),
            [PathBuf::from("/home/u/models")]
        );
        assert_eq!(
            protected.ports.iter().map(|p| p.get()).collect::<Vec<_>>(),
            [5800, 5801]
        );
        assert!(PentConfig::parse("[advisor]\nports = [0]\n").is_err());
        // The old section names the new one.
        let old = PentConfig::parse("[judge]\nserver = \"http://127.0.0.1:8012\"\n");
        assert!(
            matches!(&old, Err(SettingsError::MovedKey { message, .. }) if message.contains("it is [advisor]")),
            "{old:?}"
        );
        for bad in [
            "[advisor]\nmodel = \"\"\n",
            "[advisor]\nmode = \"recommend\"\n",
            "[advisor]\npath = \"/m/advisor.gguf\"\n",
        ] {
            assert!(PentConfig::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_advisor_server_is_on_loopback_only() {
        let config = PentConfig::parse(
            "[advisor]\nserver = \"http://127.0.0.1:8012\"\nmodel = \"qwen\"\n\
             api_key_file = \"/k/api-key\"\n",
        )
        .unwrap();
        let server = config.advisor.server.unwrap();
        assert_eq!(server.addrs(), ["127.0.0.1:8012".parse().unwrap()]);
        assert_eq!(server.port(), 8012);
        assert_eq!(server.url(), "http://127.0.0.1:8012");
        assert_eq!(config.advisor.model.unwrap().as_str(), "qwen");
        assert_eq!(
            config.advisor.api_key_file.as_deref(),
            Some(Path::new("/k/api-key"))
        );
        for (url, addrs) in [
            (
                "http://localhost:8012/",
                &["127.0.0.1:8012", "[::1]:8012"][..],
            ),
            ("http://[::1]:9000", &["[::1]:9000"][..]),
            ("http://[::1]", &["[::1]:80"][..]),
            ("http://127.0.0.1", &["127.0.0.1:80"][..]),
        ] {
            let server = AdvisorServer::try_from(url.to_string()).unwrap();
            let want: Vec<std::net::SocketAddr> =
                addrs.iter().map(|a| a.parse().unwrap()).collect();
            assert_eq!(server.addrs(), want, "{url}");
        }
        for url in [
            "https://127.0.0.1:8012",
            "http://10.0.0.2:8012",
            "http://example.com:8012",
            "http://127.0.0.1.example.com:80",
            "http://127.0.0.2:8012",
            "http://127.0.0.1:8012/v1",
            "http://127.0.0.1:8012@example.com",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://:8012",
            "127.0.0.1:8012",
            "http://127.0.0.1:+8012",
            "http://localhost:",
            "http://[::1]:",
            "http://[::1",
            "http://::1:8012",
        ] {
            assert!(AdvisorServer::try_from(url.to_string()).is_err(), "{url}");
        }
        assert!(AdvisorModel::try_from("a\nb".to_string()).is_err());
        // A bidi or zero-width mark would show a name that is not the name.
        let bidi = AdvisorModel::try_from("qw\u{200b}en".to_string());
        assert!(
            matches!(&bidi, Err(e) if e.to_string().contains("no control or format character")),
            "{bidi:?}"
        );
        assert!(AdvisorModel::try_from("a\u{202e}b".to_string()).is_err());
        assert!(AdvisorModel::try_from("m".repeat(257)).is_err());
    }

    #[test]
    fn the_notify_command_is_a_program_and_its_arguments() {
        let config = PentConfig::parse(
            "[notify]\ncommand = [\"notify-send\", \"pent\", \"$PENT_PENDING\"]\n",
        )
        .unwrap();
        let command = config.notify.command.unwrap();
        assert_eq!(command.program(), "notify-send");
        assert_eq!(command.args(), ["pent", "$PENT_PENDING"]);
        assert!(PentConfig::parse("").unwrap().notify.command.is_none());
        for bad in [
            "[notify]\ncommand = []\n",
            "[notify]\ncommand = [\"\"]\n",
            "[notify]\ncommand = \"notify-send\"\n",
            "[notify]\ncmd = [\"x\"]\n",
        ] {
            assert!(PentConfig::parse(bad).is_err(), "{bad}");
        }
    }
    use super::*;

    #[test]
    fn test_parse_empty_config() {
        let config = PentConfig::parse("").unwrap();
        assert!(config.sandbox.mounts.is_empty());
        assert!(config.proxy.upstream_dns.is_none());
    }

    #[test]
    fn test_parse_proxy_tunables() {
        let config = PentConfig::parse(
            "[proxy]\nupstream_dns = [\"1.1.1.1:53\"]\ndns_ttl_seconds = 60\n\
             tcp_connect_timeout_secs = 5\ntcp_idle_timeout_secs = 9\n",
        )
        .unwrap();
        assert_eq!(
            config.proxy.upstream_dns,
            Some(vec!["1.1.1.1:53".to_string()])
        );
        assert_eq!(config.proxy.dns_ttl_seconds, Some(60));
        assert_eq!(config.proxy.tcp_connect_timeout_secs, Some(5));
        assert_eq!(config.proxy.tcp_idle_timeout_secs, Some(9));
    }

    #[test]
    fn test_private_destinations_parse() {
        let global = PentConfig::parse("[proxy]\nprivate_destinations = \"allow\"\n");
        assert!(global.is_ok(), "{global:?}");
        let Ok(global) = global else { return };
        assert_eq!(
            global.proxy.private_destinations,
            Some(PrivateDestinations::Allow)
        );
        assert!(PentConfig::parse("[proxy]\nprivate_destinations = \"maybe\"\n").is_err());
    }

    #[test]
    fn test_old_keys_name_the_new_flow() {
        for (toml, key) in [
            (
                "[proxy]\ndomain_allowlist = [\"a.com\"]\n",
                "`domain_allowlist`",
            ),
            ("[sandbox.paths]\nread = [\"/x\"]\n", "`sandbox.paths`"),
            ("profiles = [\"@npm\"]\n", "`profiles`"),
            (
                "[sandbox.network]\nmode = \"blocked\"\n",
                "`sandbox.network`",
            ),
        ] {
            let err = PentConfig::parse(toml).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains(key), "{toml:?}: {msg}");
            assert!(msg.starts_with("pent.toml: "), "{toml:?}: {msg}");
            if key != "`sandbox.network`" {
                assert!(msg.contains("pent rules"), "{toml:?}: {msg}");
            }
        }
    }

    #[test]
    fn test_old_key_error_names_the_file() {
        let err = PentConfig::parse_file_contents(
            Path::new("/x/pent.toml"),
            b"[proxy]\ndomain_allowlist = []\n",
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "/x/pent.toml: `domain_allowlist` was removed: pent asks for each domain and keeps \
             the answer as a rule; see `pent rules`"
        );
    }

    #[test]
    fn test_roundtrip_toml() {
        let toml = "[proxy]\nupstream_dns = [\"8.8.8.8:53\"]\n[[sandbox.mounts]]\npath = \"/m\"\n";
        let config = PentConfig::parse(toml).unwrap();
        let serialized = config.to_toml().unwrap();
        let reparsed = PentConfig::parse(&serialized).unwrap();
        assert_eq!(reparsed.proxy.upstream_dns, config.proxy.upstream_dns);
        assert_eq!(reparsed.sandbox.mounts.len(), 1);
    }

    #[test]
    fn test_render_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pent.toml");

        let mut config = PentConfig::default();
        config.proxy.dns_ttl_seconds = Some(42);

        std::fs::write(&path, config.to_toml().unwrap()).unwrap();

        let loaded = PentConfig::load(&path).unwrap();
        assert_eq!(loaded.proxy.dns_ttl_seconds, Some(42));
    }

    #[test]
    fn test_sandbox_paths_merge() {
        let base = SandboxPaths {
            traversal: vec!["/".to_string()],
            read: vec!["/usr/lib".to_string()],
            execute: vec!["/usr/bin".to_string()],
            read_write: vec!["/tmp".to_string()],
        };
        let extra = SandboxPaths {
            traversal: vec![],
            read: vec!["/opt/foo".to_string()],
            execute: vec!["/usr/bin".to_string(), "/usr/local/bin".to_string()],
            read_write: vec!["/tmp".to_string(), "/var".to_string()],
        };
        let merged = base.merge(extra);
        assert_eq!(merged.traversal, vec!["/"]);
        assert_eq!(merged.read, vec!["/usr/lib", "/opt/foo"]);
        // /usr/bin deduplicated
        assert_eq!(merged.execute, vec!["/usr/bin", "/usr/local/bin"]);
        // /tmp deduplicated
        assert_eq!(merged.read_write, vec!["/tmp", "/var"]);
    }

    #[test]
    fn test_sandbox_paths_expand_paths() {
        let paths = SandboxPaths {
            traversal: vec!["/".to_string()],
            read: vec!["/usr/lib".to_string()],
            execute: vec!["/usr/bin".to_string()],
            read_write: vec!["/tmp".to_string()],
        };
        let (traversal, read, execute, read_write) = paths.expand_paths();
        assert_eq!(traversal, vec![(PathBuf::from("/"), false)]);
        assert_eq!(read, vec![(PathBuf::from("/usr/lib"), false)]);
        assert_eq!(execute, vec![(PathBuf::from("/usr/bin"), false)]);
        assert_eq!(read_write, vec![(PathBuf::from("/tmp"), false)]);
    }

    #[test]
    fn test_unknown_keys_rejected() {
        for (toml, key) in [
            ("typo = 1\n", "typo"),
            ("[sandbox]\nnetwrk = 1\n", "netwrk"),
            ("[proxy]\ndomain_alowlist = []\n", "domain_alowlist"),
            (
                "[[sandbox.mounts]]\npath = \"/x\"\nread_only = true\n",
                "read_only",
            ),
        ] {
            let result = PentConfig::parse(toml);
            assert!(result.is_err(), "{toml:?} must be rejected");
            if let Err(err) = result {
                assert!(err.to_string().contains(key), "{toml:?}: {err}");
            }
        }
    }

    #[test]
    fn test_network_mode_repr_rejects_unknown_keys() {
        #[derive(Deserialize)]
        struct Wrapper {
            #[allow(dead_code)] // the test checks only the parse result
            network: NetworkMode,
        }
        for toml in [
            "[network]\nmode = \"blocked\"\nproxy = 1\n",
            "[network]\nmode = \"proxy_only\"\ndns_port = 53\n",
        ] {
            assert!(toml::from_str::<Wrapper>(toml).is_err(), "{toml:?}");
        }
        assert!(toml::from_str::<Wrapper>("[network]\nmode = \"proxy_only\"\n").is_ok());
    }

    #[test]
    fn test_parse_file_contents_names_the_file() {
        let err = PentConfig::parse_file_contents(Path::new("/x/pent.toml"), b"[proxy]\nfoo = 1\n")
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("/x/pent.toml"), "{msg}");
        assert!(msg.contains("foo"), "{msg}");
    }

    #[test]
    fn test_mount_readonly_default_true() {
        let config =
            PentConfig::parse("[[sandbox.mounts]]\npath = \"/a\"\n[[sandbox.mounts]]\npath = \"/b\"\nreadonly = false\n")
                .unwrap();
        assert!(config.sandbox.mounts[0].readonly);
        assert!(!config.sandbox.mounts[1].readonly);
    }

    #[test]
    fn test_validate_no_rw_globs() {
        let ok = SandboxPaths {
            read_write: vec!["~/.claude.json".to_string()],
            ..Default::default()
        };
        assert!(ok.validate_no_rw_globs().is_ok());
        let bad = SandboxPaths {
            read_write: vec!["~/.claude.json*".to_string()],
            ..Default::default()
        };
        let err = bad.validate_no_rw_globs().unwrap_err();
        assert_eq!(err.entry, "~/.claude.json*");
        assert!(err.to_string().contains("glob"));
    }

    #[test]
    fn test_expand_tilde() {
        let home = Path::new("/home/u");
        assert_eq!(expand_tilde(Path::new("~"), Some(home)), home);
        assert_eq!(
            expand_tilde(Path::new("~/a/b"), Some(home)),
            PathBuf::from("/home/u/a/b")
        );
        assert_eq!(
            expand_tilde(Path::new("~other/a"), Some(home)),
            PathBuf::from("~other/a")
        );
        assert_eq!(
            expand_tilde(Path::new("/a"), Some(home)),
            PathBuf::from("/a")
        );
        assert_eq!(expand_tilde(Path::new("~/a"), None), PathBuf::from("~/a"));
    }

    #[test]
    fn test_resolve_relative() {
        let mut paths = SandboxPaths {
            read_write: ["out", "../up", "/abs", "~/h", "g*"]
                .iter()
                .map(ToString::to_string)
                .collect(),
            ..Default::default()
        };
        paths.resolve_relative(Path::new("/ws"));
        assert_eq!(
            paths.read_write,
            vec!["/ws/out", "/ws/../up", "/abs", "~/h", "/ws/g*"]
        );
    }

    #[test]
    fn test_resolve_relative_mount_paths() {
        let mut config = PentConfig::parse("[[sandbox.mounts]]\npath = \"mnt\"\n").unwrap();
        config.resolve_relative_paths(Path::new("/ws"));
        assert_eq!(config.sandbox.mounts[0].path, PathBuf::from("/ws/mnt"));
    }

    #[test]
    fn test_settings_error_display() {
        let err = PentConfig::parse("invalid toml :::").unwrap_err();
        assert!(!err.to_string().is_empty());
    }

    /// A lone `~` expands to the home directory, with no separator at the
    /// end. A path under `~` keeps the rest of the path.
    #[test]
    fn test_expand_tilde_gives_the_home_directory_without_a_trailing_separator() {
        let home = Path::new("/home/u");
        assert_eq!(
            expand_tilde(Path::new("~"), Some(home)).as_os_str(),
            home.as_os_str()
        );
        assert_eq!(
            expand_tilde(Path::new("~/a/b"), Some(home)),
            PathBuf::from("/home/u/a/b")
        );
        assert_eq!(
            expand_tilde(Path::new("~other/a"), Some(home)),
            PathBuf::from("~other/a"),
            "only the component \"~\" expands"
        );
        assert_eq!(
            expand_tilde(Path::new("~/a"), None),
            PathBuf::from("~/a"),
            "the path stays when the home directory is not known"
        );
    }

    /// [`expand_and_join`] expands `~`, keeps an absolute path and joins a
    /// relative path to the base.
    #[test]
    fn expand_and_join_expands_the_tilde_and_joins_a_relative_path() {
        let home = Some(Path::new("/home/u"));
        let base = Path::new("/ws");
        let join = |p: &str| expand_and_join_with(Path::new(p), home, base);
        assert_eq!(join("~").as_os_str(), "/home/u");
        assert_eq!(join("~/x"), PathBuf::from("/home/u/x"));
        assert_eq!(join("/abs/x"), PathBuf::from("/abs/x"));
        assert_eq!(join("rel/x"), PathBuf::from("/ws/rel/x"));
        assert_eq!(
            join("~other/x"),
            PathBuf::from("/ws/~other/x"),
            "only the component \"~\" expands"
        );
        assert_eq!(
            join("").as_os_str(),
            "/ws",
            "an empty path gives the base, with no separator at the end"
        );
        assert_eq!(
            join("../up").as_os_str(),
            "/ws/../up",
            "the function does not remove `..`"
        );
        assert_eq!(
            expand_and_join_with(Path::new("~/x"), None, base),
            PathBuf::from("/ws/~/x"),
            "without a home directory the `~` stays"
        );
    }

    /// The `HOME` of the run wins over the home directory of the user. A
    /// relative `HOME` of the run is below the working directory of the
    /// child.
    #[test]
    fn child_home_takes_the_home_of_the_run_first() {
        let user = || Some(PathBuf::from("/home/u"));
        let cwd = Path::new("/ws");
        assert_eq!(
            child_home_with(Some("/run/h"), user(), cwd),
            Some(PathBuf::from("/run/h"))
        );
        assert_eq!(child_home_with(None, user(), cwd), user());
        assert_eq!(
            child_home_with(Some("h"), user(), cwd),
            Some(PathBuf::from("/ws/h")),
            "a relative HOME of the run is below the working directory"
        );
        assert_eq!(
            child_home_with(Some(""), user(), cwd),
            None,
            "an empty HOME of the run is no home directory"
        );
        assert_eq!(child_home_with(None, Some(PathBuf::from("rel")), cwd), None);
        assert_eq!(child_home_with(None, None, cwd), None);
    }

    /// [`expand_home`] expands a leading `~` and keeps every other path.
    #[test]
    fn test_expand_home_keeps_an_absolute_path_and_expands_a_tilde() {
        assert_eq!(expand_home(Path::new("/abs/x")), PathBuf::from("/abs/x"));
        assert_eq!(
            expand_home(Path::new("relative/x")),
            PathBuf::from("relative/x")
        );
        match dirs::home_dir() {
            Some(home) => assert_eq!(expand_home(Path::new("~/x")), home.join("x")),
            // Without a home directory the path does not change.
            None => assert_eq!(expand_home(Path::new("~/x")), PathBuf::from("~/x")),
        }
    }

    /// Each value of the `mode` key gives the matching [`NetworkMode`].
    #[test]
    fn test_network_mode_parses_each_mode() {
        let cases = [
            ("unrestricted", NetworkMode::Unrestricted),
            ("localhost_only", NetworkMode::LocalhostOnly),
            ("blocked", NetworkMode::Blocked),
            (
                "proxy_only",
                NetworkMode::ProxyOnly {
                    proxy_addr: default_proxy_addr(),
                    dns_port: 0,
                },
            ),
        ];
        for (mode, expected) in cases {
            let parsed: Result<NetworkMode, _> = toml::from_str(&format!("mode = \"{mode}\"\n"));
            assert!(parsed.is_ok(), "{mode}: {parsed:?}");
            assert_eq!(parsed.ok(), Some(expected), "{mode}");
        }
        assert!(toml::from_str::<NetworkMode>("mode = \"none\"\n").is_err());
        assert!(toml::from_str::<NetworkMode>("mode = \"blocked\"\nextra = 1\n").is_err());
    }
}
