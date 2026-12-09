//! The descriptions of known places: what a path, a
//! domain, a socket or a port is, for example "the package cache of cargo"
//! for `~/.cargo/registry`.
//!
//! A description comes from a fixed table and from the request alone, with
//! no model, so a screen can show it before the note of the advisor. Some
//! descriptions hold a name from the path (`~/.cache/NAME` is "the cache of
//! NAME"): the program chose that name, so a screen shows a description
//! through [`crate::safe`].

use std::path::Path;

use crate::protocol::Request;

/// The known places below the home directory, as a path relative to the
/// home and its description. The longest match wins.
const HOME_PLACES: &[(&str, &str)] = &[
    (".cargo/registry", "the package cache of cargo (Rust)"),
    (".cargo/git", "the git cache of cargo (Rust)"),
    (".cargo/bin", "the programs that cargo installed"),
    (
        ".cargo/credentials.toml",
        "the registry tokens of cargo (a secret)",
    ),
    (
        ".cargo/credentials",
        "the registry tokens of cargo (a secret)",
    ),
    (".cargo", "the home of cargo (Rust)"),
    (".rustup", "the Rust toolchains of rustup"),
    (".npm/_cacache", "the package cache of npm"),
    (".npm", "the home of npm"),
    (
        ".npmrc",
        "the settings of npm; they can hold a registry token",
    ),
    (".yarn", "the home of Yarn"),
    (".bun", "the home of Bun"),
    (".deno", "the home of Deno"),
    (".cache/pip", "the download cache of pip (Python)"),
    (".cache/go-build", "the build cache of Go"),
    ("go/pkg/mod", "the module cache of Go"),
    (".m2", "the package cache of Maven"),
    (".ccache", "the compiler cache of ccache"),
    (".gradle", "the home of Gradle, with its cache"),
    (".ssh", "the SSH keys and settings of the user"),
    (".gnupg", "the GnuPG keys of the user"),
    (".aws", "the AWS credentials and settings"),
    (".kube", "the Kubernetes credentials and settings"),
    (
        ".docker",
        "the Docker settings; they can hold registry logins",
    ),
    (".netrc", "the passwords for remote hosts (netrc)"),
    (".git-credentials", "the passwords of git for remote hosts"),
    (".gitconfig", "the git settings of the user"),
    (".config/git", "the git settings of the user"),
    (".bashrc", "a start file of the shell"),
    (".bash_profile", "a start file of the shell"),
    (".profile", "a start file of the shell"),
    (".zshrc", "a start file of the shell"),
    (
        ".bash_history",
        "the command history of the shell; it can hold a secret",
    ),
    (
        ".zsh_history",
        "the command history of the shell; it can hold a secret",
    ),
    (".claude", "the home of Claude Code"),
    (".claude.json", "the settings of Claude Code"),
    (".local/bin", "the programs of the user"),
];

/// The known places below the home directory with the name of a tool as
/// their next part: `~/.cache/NAME` is "the cache of NAME".
const HOME_TOOL_PLACES: &[(&str, &str)] = &[
    (".cache", "the cache of"),
    (".config", "the settings of"),
    (".local/share", "the data of"),
    (".local/state", "the state of"),
];

/// The roots of the places where one tool keeps its own files (a cache, a
/// toolchain, a package store), below the home directory. A group of
/// questions can cover such a root. A root of
/// settings is not here: settings can hold a secret.
const TOOL_ROOTS: &[&str] = &[
    ".cargo/registry",
    ".cargo/git",
    ".rustup",
    ".npm",
    ".yarn",
    ".bun",
    ".deno",
    ".cache/pip",
    ".cache/go-build",
    "go/pkg/mod",
    ".m2",
    ".gradle",
    ".ccache",
];

/// The directory below the home directory whose next part names a tool
/// with its own cache: `~/.cache/NAME`.
const TOOL_CACHE_DIR: &str = ".cache";

/// The root of the tool place of `path`: a root of a known tool
/// (`~/.cargo/registry`, `~/.cargo/git`, `~/.rustup`, `~/.npm`, `~/.m2`
/// and others), or `~/.cache/NAME`, below the home directory `home`. `None` for a path
/// outside a tool place.
#[must_use]
pub fn tool_root(path: &Path, home: &Path) -> Option<std::path::PathBuf> {
    let rest = path.strip_prefix(home).ok()?;
    if let Some(root) = TOOL_ROOTS
        .iter()
        .filter(|root| rest.starts_with(root))
        .max_by_key(|root| root.len())
    {
        return Some(home.join(root));
    }
    let below = rest.strip_prefix(TOOL_CACHE_DIR).ok()?;
    let tool = below.components().next()?;
    Some(home.join(TOOL_CACHE_DIR).join(tool))
}

/// The known places outside the home directory. The longest match wins.
const SYSTEM_PLACES: &[(&str, &str)] = &[
    ("/nix/store", "the Nix store: installed software, read-only"),
    ("/usr/lib", "the libraries of the system"),
    ("/usr/lib64", "the libraries of the system"),
    ("/lib", "the libraries of the system"),
    ("/lib64", "the libraries of the system"),
    ("/usr/bin", "the programs of the system"),
    ("/usr/sbin", "the programs of the system"),
    ("/bin", "the programs of the system"),
    ("/usr/local/bin", "the programs of the administrator"),
    ("/usr/share", "the shared data of the system"),
    ("/etc/ssl", "the TLS certificates of the system"),
    ("/etc/pki", "the TLS certificates of the system"),
    ("/etc/ca-certificates", "the TLS certificates of the system"),
    ("/etc/passwd", "the list of the users of the system"),
    ("/etc/group", "the list of the groups of the system"),
    (
        "/etc/shadow",
        "the password hashes of the system (a secret)",
    ),
    ("/etc/hosts", "the static host names of the system"),
    ("/etc/resolv.conf", "the name servers of the system"),
    ("/etc", "the settings of the system"),
    ("/proc", "the process data of the kernel"),
    ("/sys", "the device data of the kernel"),
    ("/dev", "the devices of the system"),
];

/// The known domains. An entry covers the name and each name below it.
/// The longest match wins.
const DOMAINS: &[(&str, &str)] = &[
    ("crates.io", "the registry of Rust crates"),
    (
        "static.rust-lang.org",
        "the downloads of the Rust toolchains",
    ),
    ("registry.npmjs.org", "the registry of npm packages"),
    (
        "registry.yarnpkg.com",
        "the registry of npm packages (Yarn)",
    ),
    ("pypi.org", "the Python package index"),
    (
        "files.pythonhosted.org",
        "the files of the Python package index",
    ),
    ("proxy.golang.org", "the module proxy of Go"),
    ("sum.golang.org", "the checksum database of Go"),
    ("rubygems.org", "the registry of Ruby gems"),
    ("repo.maven.apache.org", "the central repository of Maven"),
    ("repo1.maven.org", "the central repository of Maven"),
    ("docker.io", "the registry of Docker images"),
    ("cache.nixos.org", "the binary cache of Nix"),
    ("github.com", "GitHub: the hosting of git repositories"),
    ("api.github.com", "the API of GitHub"),
    ("githubusercontent.com", "the file hosting of GitHub"),
    ("gitlab.com", "GitLab: the hosting of git repositories"),
    ("api.anthropic.com", "the API of Anthropic (Claude)"),
    ("api.openai.com", "the API of OpenAI"),
];

/// The known ports on the loopback of the host.
const PORTS: &[(u16, &str)] = &[
    (5432, "the usual port of PostgreSQL"),
    (3306, "the usual port of MySQL"),
    (6379, "the usual port of Redis"),
    (27017, "the usual port of MongoDB"),
    (11434, "the usual port of Ollama"),
    (9222, "the usual debug port of Chrome"),
];

/// The description of the place of `request`, or `None` for a place that
/// pent does not know. `home` is the home directory of the user, when it
/// is known. Show the text through [`crate::safe`].
#[must_use]
pub fn describe_place(request: &Request, home: Option<&Path>) -> Option<String> {
    match request {
        Request::File { path, .. } => describe_path(path.as_path(), home),
        Request::UnixSocket(path) => {
            let text = path.as_path().to_string_lossy();
            match known_socket(&text) {
                Some("Docker") => {
                    Some("the socket of the Docker daemon: it can run programs as root".to_string())
                }
                Some(name) => Some(format!("the socket of {name}")),
                None => describe_path(path.as_path(), home),
            }
        }
        Request::Domain(name) => longest(DOMAINS, |entry| {
            let name = name.as_str();
            name == entry
                || name
                    .strip_suffix(entry)
                    .is_some_and(|head| head.ends_with('.'))
        })
        .map(ToString::to_string),
        Request::Localhost(port) => PORTS
            .iter()
            .find(|(p, _)| *p == port.get())
            .map(|(_, text)| (*text).to_string()),
    }
}

/// The description of a file that the guard list names as a credential and
/// that the table does not describe.
const CREDENTIAL: &str = "a credential store of the user (a secret)";

/// The words that tell that a description names a secret.
const SECRET_WORDS: &[&str] = &["secret", "credential", "key", "token", "password", "login"];

/// The description of `path`. A credential of the guard list always gets a
/// text that names a secret: never "the settings of NAME" for
/// `~/.config/gh/hosts.yml`.
fn describe_path(path: &Path, home: Option<&Path>) -> Option<String> {
    let text = describe_path_plainly(path, home);
    let names_secret = |t: &str| SECRET_WORDS.iter().any(|w| t.contains(w));
    if text.as_deref().is_some_and(names_secret) {
        return text;
    }
    let credential = home.is_some_and(|h| {
        crate::guard::guard_rules(h).iter().any(|rule| {
            rule.class == crate::guard::CREDENTIAL
                && rule.matches(path, crate::guard::GuardAccess::Read)
        })
    });
    if !credential {
        return text;
    }
    Some(match home.and_then(|h| tool_of(path, h)) {
        Some(tool) => format!("a credential file of {tool} (a secret)"),
        None => CREDENTIAL.to_string(),
    })
}

/// The name of the tool of `path` in a directory of [`HOME_TOOL_PLACES`]:
/// `gh` for `~/.config/gh/hosts.yml`.
fn tool_of(path: &Path, home: &Path) -> Option<String> {
    let rest = path.strip_prefix(home).ok()?;
    HOME_TOOL_PLACES.iter().find_map(|(dir, _)| {
        let below = rest.strip_prefix(dir).ok()?;
        let tool = below.components().next()?;
        Some(tool.as_os_str().to_string_lossy().into_owned())
    })
}

/// The description of `path` from the tables alone.
fn describe_path_plainly(path: &Path, home: Option<&Path>) -> Option<String> {
    let name = path.file_name().map(|n| n.to_string_lossy());
    if name.is_some_and(|n| n == ".env" || n.starts_with(".env.")) {
        return Some("an environment file; it often holds secrets".to_string());
    }
    if let Some(rest) = home.and_then(|h| path.strip_prefix(h).ok()) {
        if let Some(text) = longest(HOME_PLACES, |entry| rest.starts_with(entry)) {
            return Some(text.to_string());
        }
        if let Some(tool) = home.and_then(|h| tool_of(path, h)) {
            let text = HOME_TOOL_PLACES
                .iter()
                .find(|(dir, _)| rest.starts_with(dir))
                .map_or("", |(_, text)| *text);
            return Some(format!("{text} {tool}"));
        }
        if rest.as_os_str().is_empty() {
            return Some("the home directory of the user".to_string());
        }
        return None;
    }
    longest(SYSTEM_PLACES, |entry| path.starts_with(entry)).map(ToString::to_string)
}

/// The text of the longest entry of `table` that `matches` accepts.
fn longest(table: &[(&str, &'static str)], matches: impl Fn(&str) -> bool) -> Option<&'static str> {
    table
        .iter()
        .filter(|(entry, _)| matches(entry))
        .max_by_key(|(entry, _)| entry.len())
        .map(|(_, text)| *text)
}

/// Return the name of a common Unix socket, or `None` for a socket that
/// pent does not know.
///
/// The name tells the user what the rule gives. A program that reaches the
/// socket of an agent can use the key of that agent.
pub(crate) fn known_socket(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if lower.contains("ssh-agent")
        || name.starts_with("agent.")
        || lower.ends_with("/keyring/ssh")
        || lower.ends_with("/gcr/ssh")
    {
        return Some("ssh-agent");
    }
    if lower.contains("gpg-agent") {
        return Some("gpg-agent");
    }
    if name == "bus" || name.ends_with("_bus_socket") || lower.contains("dbus") {
        return Some("D-Bus");
    }
    if name == "docker.sock" || name == "podman.sock" {
        return Some("Docker");
    }
    None
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
