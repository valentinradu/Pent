//! The verdict for an access that no rule names: the default of each area.

use serde::{Deserialize, Serialize};

/// What pent does with an access that no rule of its area names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultVerdict {
    /// Permit the access with no question.
    Allow,
    /// Ask the human.
    Ask,
    /// Refuse the access with no question.
    Deny,
}

impl DefaultVerdict {
    /// The name of the verdict, as a policy file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }

    /// The verdict with the name `name`, or `None` for another name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Allow, Self::Ask, Self::Deny]
            .into_iter()
            .find(|v| v.name() == name)
    }
}

/// An area of a policy: one kind of target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Area {
    /// Files and directories.
    Files,
    /// Domains, through the proxy and DNS.
    Network,
    /// Ports on the loopback of the host.
    Localhost,
    /// Unix sockets.
    Sockets,
}

impl Area {
    /// Each area, in the order of a policy file.
    pub const ALL: [Self; 4] = [Self::Files, Self::Network, Self::Localhost, Self::Sockets];

    /// The name of the area, as a policy file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Network => "network",
            Self::Localhost => "localhost",
            Self::Sockets => "sockets",
        }
    }

    /// The area with the name `name`, or `None` for another name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }
}

/// The default verdict of each area. `None` is no default: the next layer
/// decides, and at the end pent asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Defaults {
    /// The default for files.
    pub files: Option<DefaultVerdict>,
    /// The default for domains.
    pub network: Option<DefaultVerdict>,
    /// The default for ports on localhost.
    pub localhost: Option<DefaultVerdict>,
    /// The default for Unix sockets.
    pub sockets: Option<DefaultVerdict>,
}

impl Defaults {
    /// No default in any area.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            files: None,
            network: None,
            localhost: None,
            sockets: None,
        }
    }

    /// The default of `area`.
    #[must_use]
    pub const fn get(&self, area: Area) -> Option<DefaultVerdict> {
        match area {
            Area::Files => self.files,
            Area::Network => self.network,
            Area::Localhost => self.localhost,
            Area::Sockets => self.sockets,
        }
    }

    /// Set the default of `area`.
    pub fn set(&mut self, area: Area, verdict: Option<DefaultVerdict>) {
        let slot = match area {
            Area::Files => &mut self.files,
            Area::Network => &mut self.network,
            Area::Localhost => &mut self.localhost,
            Area::Sockets => &mut self.sockets,
        };
        *slot = verdict;
    }
}
