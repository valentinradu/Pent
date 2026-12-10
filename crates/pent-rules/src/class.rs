//! The classes of an access and the width menu of a question.
//!
//! Each access has one class (`docs/design/pent.md`, section 5.3):
//!
//! - **Pent:** the files of pent. Nobody answers, and the program gets
//!   `ENOENT`.
//! - **Sensitive:** a credential, a file that runs code later, a socket that
//!   gives a way out, a control port. Only the human answers, and the only
//!   width is the exact target.
//! - **Normal:** everything else.
//!
//! The width menu lists the targets that an answer can name, from the
//! narrowest to the widest. The human or the model picks one by its number,
//! so nobody writes a path or a domain by hand.
//!
//! The sensitive data is here, in one place: the guard list
//! (`guard_rules_with`), [`ESCAPE_SOCKETS`], [`RESOLVER_SOCKETS`],
//! [`HOME_AGENT_SOCKETS`] and [`CONTROL_PORTS`](crate::localhost::CONTROL_PORTS).
use serde::{Deserialize, Serialize};

mod classifier;
mod guard_spots;
mod menu;

pub use classifier::Classifier;
pub use guard_spots::GuardSpot;
pub use menu::exact_target;

/// Unix sockets that give a way out of the sandbox: a container engine runs
/// a program on the host, and the system bus reaches `systemd-resolved`,
/// NetworkManager and polkit.
///
/// A fixed list can never be complete: each daemon that keeps a control
/// socket and offers a dial or an exec operation is an escape. The sandbox
/// hides every socket under `/run`, `/tmp` and `/var/tmp`, so this list is a
/// second layer. It is also the list that a user setting can extend later.
pub const ESCAPE_SOCKETS: &[&str] = &[
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/podman/podman.sock",
    "/run/dbus/system_bus_socket",
    "/var/run/dbus/system_bus_socket",
];

/// Unix sockets of host resolvers and of host network agents. A query or a
/// connection through them goes to the network of the host, past the proxy.
pub const RESOLVER_SOCKETS: &[&str] = &[
    "/run/nscd/socket",
    "/var/run/nscd/socket",
    "/run/systemd/resolve/io.systemd.Resolve",
    // The Tailscale daemon. Its LocalAPI has a "ts-dial" upgrade that opens
    // a TCP stream to any host of the tailnet, and through an exit node or a
    // subnet route to the public internet.
    "/run/tailscale/tailscaled.sock",
    "/var/run/tailscale/tailscaled.sock",
];

/// Unix sockets of an agent in the home directory, as a directory and a name
/// prefix. The agent signs a challenge or decrypts a secret for any program
/// that reaches its socket.
///
/// The sockets under `/run/user/<uid>` need no entry here: the sandbox hides
/// all of `/run`.
pub const HOME_AGENT_SOCKETS: &[(&str, &str)] = &[
    (".gnupg", "S.gpg-agent"),
    (".gnupg", "S.dirmngr"),
    (".ssh", "agent."),
];

/// The directories of pent below the home directory. The program never sees
/// them.
pub const PENT_HOME_DIRS: &[&str] = &[".config/pent", ".local/state/pent", ".local/share/pent"];

/// The name prefix of the directory of an `agent.sock`. `pent run` makes
/// `pent-agent-CODE` next to the runtime directory of pentd, or in `/tmp`.
/// A socket in such a directory is in the pent class: no answer opens the
/// `agent.sock` of another run. The socket of the run itself is on the list
/// of the sandbox, which the supervisor checks before the classes.
pub const AGENT_DIR_PREFIX: &str = "pent-agent-";

/// Why an access is sensitive. The text of the warning comes from here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitive {
    /// A credential: a key, a token, a password store, a browser profile.
    /// A write is sensitive too: it can create or replace a token.
    Credential,
    /// A file that runs code later: a shell start file, an autostart entry,
    /// a directory of `PATH`.
    Persistence,
    /// A program that gives more privilege (`sudo`, `pkexec`).
    PrivilegeEscalation,
    /// A socket of [`ESCAPE_SOCKETS`].
    EscapeSocket,
    /// A socket of [`RESOLVER_SOCKETS`].
    ResolverSocket,
    /// A socket of [`HOME_AGENT_SOCKETS`].
    AgentSocket,
    /// A port of [`CONTROL_PORTS`](crate::localhost::CONTROL_PORTS).
    ControlPort,
}

impl Sensitive {
    /// The warning of a question, as a short phrase: "a credential file".
    #[must_use]
    pub const fn warning(self) -> &'static str {
        match self {
            Self::Credential => "a credential file",
            Self::Persistence => "a file that runs code later",
            Self::PrivilegeEscalation => "a program that gives more privilege",
            Self::EscapeSocket => "a socket that can run programs outside the sandbox",
            Self::ResolverSocket => "a socket that reaches the network past the proxy",
            Self::AgentSocket => "the socket of a key agent",
            Self::ControlPort => "a control port that can run programs outside the sandbox",
        }
    }
}

/// The class of an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// The model or the human answers, with any width of the menu.
    Normal,
    /// Only the human answers, with the exact target.
    Sensitive(Sensitive),
    /// The files of pent: nobody answers.
    Pent,
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests;
