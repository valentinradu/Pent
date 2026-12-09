//! The rules: the answers that pent keeps for the next run.
//!
//! A rule is one answer of the human or of the model: a target (a file width,
//! a domain width, a Unix socket or a port on localhost) and a decision. The
//! rules of one root program form a [`RuleSet`], and [`RuleSet::decide`] tells
//! whether a rule answers one access.
//!
//! When more than one rule matches, the most specific rule wins: an exact
//! path before a subtree, a deeper subtree before a shallower one, an exact
//! domain before a wildcard. On a tie, `Deny` wins.
//!
//! See `docs/design/pent.md`, sections 5 to 7 and 12.

use std::fmt;
use std::num::NonZeroU16;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::psl;

/// The maximum length of a rule key.
const MAX_KEY_LEN: usize = 64;

/// The maximum length of a domain name.
const MAX_DOMAIN_LEN: usize = 253;

/// An invalid rule key, path or domain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// The key is empty.
    #[error("the key is empty")]
    EmptyKey,
    /// The key is too long.
    #[error("the key {0:?} has more than 64 characters")]
    KeyTooLong(String),
    /// The key has a character that is not permitted.
    #[error("the key {0:?} can contain only letters, digits and '.', '_', '-', '+', '@', '~', and it cannot start with '.'")]
    InvalidKey(String),
    /// The command has no file name, so pent cannot make a key.
    #[error("cannot make a key from the command {0:?}; use --key")]
    NoBasename(String),
    /// The path is not absolute.
    #[error("the path {0:?} is not absolute")]
    RelativePath(PathBuf),
    /// The path has a `.` or `..` component.
    #[error("the path {0:?} has a '.' or '..' component")]
    PathNotNormal(PathBuf),
    /// The path has a NUL byte, so no system call can take it.
    #[error("the path {0:?} has a NUL byte")]
    PathHasNul(PathBuf),
    /// The domain name or the domain width is not valid.
    #[error(transparent)]
    InvalidDomain(#[from] DomainNameError),
}

// ── The key ─────────────────────────────────────────────────────────────────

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

// ── Paths and domains ───────────────────────────────────────────────────────

/// An absolute path with no `.` and no `..` component and no NUL byte, in one
/// normal form: `//a//b/` becomes `/a/b`. Thus one path has one text, in a
/// question and in a rule file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "PathBuf", into = "PathBuf")]
pub struct RulePath(PathBuf);

impl TryFrom<PathBuf> for RulePath {
    type Error = RuleError;

    fn try_from(path: PathBuf) -> Result<Self, Self::Error> {
        Self::new(path)
    }
}

impl From<RulePath> for PathBuf {
    fn from(path: RulePath) -> Self {
        path.0
    }
}

impl RulePath {
    /// Check `path` and give it the normal form.
    ///
    /// # Errors
    /// Returns an error if the path is relative, if it has a `..`
    /// component, or if it has a NUL byte. A `.` component in the middle
    /// is not an error: the normal form drops it, as the kernel does.
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, RuleError> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(RuleError::RelativePath(path));
        }
        if path.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(RuleError::PathHasNul(path));
        }
        if path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        {
            return Err(RuleError::PathNotNormal(path));
        }
        // `components` drops a repeated `/`, a `.` in the middle and a final
        // `/`, so the collected path is the normal form.
        Ok(Self(path.components().collect()))
    }

    /// The path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// The number of normal components, used to rank two subtrees.
    fn depth(&self) -> usize {
        self.0
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .count()
    }
}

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

    /// The number of labels, used to rank two wildcards.
    fn labels(&self) -> usize {
        self.0.split('.').count()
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

// ── Accesses ────────────────────────────────────────────────────────────────

/// The kind of a file access. "See" (`stat`, an existence check) is free and
/// never needs a rule, so it is not in this list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    /// Learn the names in a directory (`readdir`).
    List,
    /// Read the content.
    Read,
    /// Create, write, make a directory, rename or delete.
    Write,
    /// Run a program.
    Exec,
}

/// The kind of a rule that an operation of the sandbox needs: a create and
/// a delete are writes.
impl From<crate::FsOp> for FileKind {
    fn from(op: crate::FsOp) -> Self {
        match op {
            crate::FsOp::List => Self::List,
            crate::FsOp::Read => Self::Read,
            crate::FsOp::Write | crate::FsOp::Create | crate::FsOp::Delete => Self::Write,
            crate::FsOp::Exec => Self::Exec,
        }
    }
}

impl FileKind {
    /// The name of the kind, as the rule file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Read => "read",
            Self::Write => "write",
            Self::Exec => "exec",
        }
    }

    /// Return true if a rule of this kind also permits an access of the kind
    /// `access`. A read, write or exec rule includes the listings inside its
    /// width, and a write or exec rule includes reads. This is the rule of an
    /// allow; a deny of a kind refuses the kinds that cover it (see
    /// `Rule::matches`).
    #[must_use]
    pub const fn covers(self, access: Self) -> bool {
        matches!(
            (self, access),
            (Self::List, Self::List)
                | (Self::Read, Self::List | Self::Read)
                | (Self::Write, Self::List | Self::Read | Self::Write)
                | (Self::Exec, Self::List | Self::Read | Self::Exec)
        )
    }
}

/// One access of the program that pent must decide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access<'a> {
    /// A file access on an absolute, normal path.
    File {
        /// The kind of the access.
        kind: FileKind,
        /// The path.
        path: &'a RulePath,
    },
    /// A connection to a domain (a DNS query or a proxy request).
    Domain(&'a DomainName),
    /// A connection to a Unix socket with a path.
    UnixSocket(&'a RulePath),
    /// A TCP connection to a port on the loopback of the host.
    Localhost(NonZeroU16),
}

// ── Rules ───────────────────────────────────────────────────────────────────

/// The paths that a file rule covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PathWidth {
    /// The path itself. For a listing, the names of this directory only.
    Exact(RulePath),
    /// The directory and everything below it.
    Subtree(RulePath),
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

/// What a rule covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// File accesses of one kind within a width.
    File {
        /// The kind that the rule permits or refuses.
        kind: FileKind,
        /// The paths.
        width: PathWidth,
    },
    /// Connections to domains.
    Domain(DomainWidth),
    /// Connections to one Unix socket. A socket rule is always exact.
    UnixSocket(RulePath),
    /// Connections to one port on the loopback of the host.
    Localhost(NonZeroU16),
}

/// The text of a target, as `read /home/u/.cargo/**`: a subtree ends with
/// `/**`. The text holds the path or the name as it is, so a caller that
/// prints it escapes it.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { kind, width } => match width {
                PathWidth::Exact(p) => write!(f, "{} {}", kind.name(), p.as_path().display()),
                PathWidth::Subtree(base) => {
                    let base = base.as_path().display().to_string();
                    let sep = if base.ends_with('/') { "" } else { "/" };
                    write!(f, "{} {base}{sep}**", kind.name())
                }
            },
            Self::Domain(width) => write!(f, "domain {width}"),
            Self::UnixSocket(p) => write!(f, "unix-socket {}", p.as_path().display()),
            Self::Localhost(port) => write!(f, "localhost {port}"),
        }
    }
}

/// The decision of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    /// Permit the access.
    Allow,
    /// Refuse the access.
    Deny,
}

impl Decision {
    /// The name of the decision, as the rule file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Who made a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The human, in `pent monitor` or with `pent allow`.
    Human,
    /// The advisor model.
    Model,
    /// The agent in the sandbox, through `agent.sock`. It can only deny,
    /// for one run, so pentd never writes a rule with this source.
    Agent,
}

impl Source {
    /// The name of the source, as the rule file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Model => "model",
            Self::Agent => "agent",
        }
    }
}

/// One answer that pent keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// What the rule covers.
    pub target: Target,
    /// Allow or deny.
    pub decision: Decision,
    /// Who made the rule.
    pub source: Source,
    /// When the rule was made.
    pub created: SystemTime,
    /// The workspace where the rule holds (`docs/design/pent.md`, section
    /// 12), or `None` for each workspace.
    pub workspace: Option<RulePath>,
}

impl Rule {
    /// Return true if the rule holds for a run in the workspace
    /// `workspace`: a rule with no workspace holds for each run, and a rule
    /// with a workspace only for a run in the same one. A run with no
    /// workspace gets only the rules with none.
    #[must_use]
    pub fn holds_in(&self, workspace: Option<&RulePath>) -> bool {
        match &self.workspace {
            None => true,
            Some(own) => workspace == Some(own),
        }
    }
}

/// How specific a match is. A larger value wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    /// 1 for an exact match, 0 for a subtree or a wildcard.
    exact: u8,
    /// The depth of the subtree, or the number of labels of the wildcard.
    depth: usize,
}

impl Rule {
    /// Return true if this rule covers `access`, at any rank.
    #[must_use]
    pub fn covers(&self, access: &Access<'_>) -> bool {
        self.matches(access).is_some()
    }

    /// Return the rank of the match if this rule covers `access`.
    fn matches(&self, access: &Access<'_>) -> Option<Rank> {
        match (&self.target, access) {
            (Target::File { kind, width }, Access::File { kind: want, path }) => {
                // An allow of a kind permits the narrower kinds too: a
                // write includes a read. A deny of a kind refuses the wider
                // kinds too: a write or an exec reads the file, so a deny
                // of the read refuses them. A deny of a write does not
                // refuse a read.
                let kind_fits = match self.decision {
                    Decision::Allow => kind.covers(*want),
                    Decision::Deny => want.covers(*kind),
                };
                if !kind_fits {
                    return None;
                }
                match width {
                    PathWidth::Exact(p) => (p == *path).then_some(Rank {
                        exact: 1,
                        depth: p.depth(),
                    }),
                    PathWidth::Subtree(base) => {
                        path.as_path().starts_with(base.as_path()).then(|| Rank {
                            exact: 0,
                            depth: base.depth(),
                        })
                    }
                }
            }
            (Target::Domain(width), Access::Domain(name)) => domain_rank(width, name),
            (Target::UnixSocket(p), Access::UnixSocket(want)) => (p == *want).then_some(Rank {
                exact: 1,
                depth: p.depth(),
            }),
            (Target::Localhost(port), Access::Localhost(want)) => {
                (port == want).then_some(Rank { exact: 1, depth: 0 })
            }
            _ => None,
        }
    }
}

/// Return the rank if the domain width covers `name`.
fn domain_rank(width: &DomainWidth, name: &DomainName) -> Option<Rank> {
    width.covers(name).then(|| match width {
        DomainWidth::Exact(d) => Rank {
            exact: 1,
            depth: d.labels(),
        },
        DomainWidth::OneLabel(base) | DomainWidth::AnyDepth(base) => Rank {
            exact: 0,
            depth: base.labels(),
        },
    })
}

/// The rules of one root program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    /// The key: the file name of the root program.
    pub key: RuleKey,
    /// The rules, in no particular order.
    pub rules: Vec<Rule>,
}

impl RuleSet {
    /// An empty set for `key`.
    #[must_use]
    pub const fn new(key: RuleKey) -> Self {
        Self {
            key,
            rules: Vec::new(),
        }
    }

    /// Return the decision of the most specific rule that covers `access`,
    /// or `None` when no rule covers it. On a tie, `Deny` wins.
    #[must_use]
    pub fn decide(&self, access: &Access<'_>) -> Option<Decision> {
        self.decide_where(access, |_| true)
    }

    /// Return the decision of the most specific rule that `keep` takes and
    /// that covers `access`, or `None` when no such rule covers it. On a
    /// tie, `Deny` wins.
    #[must_use]
    pub fn decide_where(
        &self,
        access: &Access<'_>,
        keep: impl Fn(&Rule) -> bool,
    ) -> Option<Decision> {
        self.rules
            .iter()
            .filter(|rule| keep(rule))
            .filter_map(|rule| rule.matches(access).map(|rank| (rank, rule.decision)))
            .max_by(|(ra, da), (rb, db)| {
                ra.cmp(rb)
                    .then_with(|| (*da == Decision::Deny).cmp(&(*db == Decision::Deny)))
            })
            .map(|(_, decision)| decision)
    }

    /// Return true if `rule` is an allow rule that holds on its whole width
    /// against the deny rules of the set. A static layer (Landlock, the
    /// list of the proxy) cannot make a hole in a grant, so a caller that
    /// gives the rules to such a layer gives only the whole rules, and the
    /// other allow rules wait for a question. `rule` need not be in the set: a
    /// caller can ask this of a rule of another kind on the same width.
    #[must_use]
    pub fn is_whole(&self, rule: &Rule) -> bool {
        rule.decision == Decision::Allow && !self.has_hole(rule)
    }

    /// Return true if a deny rule of the set wins over `allow` at a point
    /// inside the width of `allow`.
    ///
    /// The check takes one deny rule at a time, with `allow` alone: another
    /// allow rule can win at one point and not below it. The rank of a rule
    /// is the same at each point of its width. Thus a deny rule that wins
    /// somewhere inside the width wins at the top point of the overlap: the
    /// exact path, or the deeper of the two bases. For a domain wildcard,
    /// one name below the base stands for each name.
    fn has_hole(&self, allow: &Rule) -> bool {
        self.rules
            .iter()
            .filter(|rule| rule.decision == Decision::Deny)
            .any(|deny| {
                // A deny wins over the allow at a point when both cover it
                // and its rank is not lower: a deny wins a tie.
                let wins_at = |access: &Access<'_>| {
                    matches!(
                        (allow.matches(access), deny.matches(access)),
                        (Some(ra), Some(rd)) if rd >= ra
                    )
                };
                match (&allow.target, &deny.target) {
                    (Target::File { width: wa, .. }, Target::File { width: wd, .. }) => {
                        let (PathWidth::Exact(a) | PathWidth::Subtree(a)) = wa;
                        let (PathWidth::Exact(d) | PathWidth::Subtree(d)) = wd;
                        // The deeper of the two paths is the top of the overlap.
                        let point = if d.as_path().starts_with(a.as_path()) {
                            d
                        } else {
                            a
                        };
                        [
                            FileKind::List,
                            FileKind::Read,
                            FileKind::Write,
                            FileKind::Exec,
                        ]
                        .into_iter()
                        .any(|kind| wins_at(&Access::File { kind, path: point }))
                    }
                    (Target::Domain(wa), Target::Domain(wd)) => domain_points(wa)
                        .iter()
                        .chain(domain_points(wd).iter())
                        .any(|name| wins_at(&Access::Domain(name))),
                    (Target::UnixSocket(a), Target::UnixSocket(_)) => {
                        wins_at(&Access::UnixSocket(a))
                    }
                    (Target::Localhost(a), Target::Localhost(_)) => wins_at(&Access::Localhost(*a)),
                    _ => false,
                }
            })
    }
}

/// The names that stand for the width: the name itself, or one name of one
/// more label below the base of a wildcard. A name that is not valid gives
/// no point.
fn domain_points(width: &DomainWidth) -> Vec<DomainName> {
    match width {
        DomainWidth::Exact(name) => vec![name.clone()],
        DomainWidth::OneLabel(base) | DomainWidth::AnyDepth(base) => {
            format!("pent-point.{base}").parse().into_iter().collect()
        }
    }
}

#[cfg(test)]
mod tests;
