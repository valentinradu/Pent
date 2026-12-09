//! The `[advisor]` section of `pent.toml`: the llama.cpp server of the
//! advisor, the name of its model, and the files and ports that pent
//! protects for it.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

use crate::paths::{expand_home, expand_tilde};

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
