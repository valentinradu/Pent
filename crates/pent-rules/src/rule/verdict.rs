//! The verdict of a policy, the default of each area, and the `only` lists.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::Target;

/// What a policy says about an access. The order is the order of
/// strictness: `Allow` < `Ask` < `Deny`, so the strictest layer is the
/// largest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyVerdict {
    /// Permit the access with no question.
    Allow,
    /// Ask the human.
    Ask,
    /// Refuse the access with no question.
    Deny,
}

impl PolicyVerdict {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    pub files: Option<PolicyVerdict>,
    /// The default for domains.
    pub network: Option<PolicyVerdict>,
    /// The default for ports on localhost.
    pub localhost: Option<PolicyVerdict>,
    /// The default for Unix sockets.
    pub sockets: Option<PolicyVerdict>,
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
    pub const fn get(&self, area: Area) -> Option<PolicyVerdict> {
        match area {
            Area::Files => self.files,
            Area::Network => self.network,
            Area::Localhost => self.localhost,
            Area::Sockets => self.sockets,
        }
    }

    /// Set the default of `area`.
    pub fn set(&mut self, area: Area, verdict: Option<PolicyVerdict>) {
        let slot = match area {
            Area::Files => &mut self.files,
            Area::Network => &mut self.network,
            Area::Localhost => &mut self.localhost,
            Area::Sockets => &mut self.sockets,
        };
        *slot = verdict;
    }
}

/// The `only` lists of a set: for each area that has one, the targets
/// outside of which each access is a deny. An area with no list has no
/// filter; an empty list refuses each access of the area.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OnlyLists(BTreeMap<Area, Vec<Target>>);

impl OnlyLists {
    /// No list in any area.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// The areas that can have an `only` list. A file area has none: the
    /// sandbox already gives no file outside the base.
    pub const AREAS: [Area; 3] = [Area::Network, Area::Localhost, Area::Sockets];

    /// The list of `area`, or `None` when the area has no filter.
    #[must_use]
    pub fn get(&self, area: Area) -> Option<&[Target]> {
        self.0.get(&area).map(Vec::as_slice)
    }

    /// Set the list of `area`, or remove it with `None`.
    pub fn set(&mut self, area: Area, list: Option<Vec<Target>>) {
        match list {
            Some(list) => {
                self.0.insert(area, list);
            }
            None => {
                self.0.remove(&area);
            }
        }
    }

    /// Return true if no area has a list.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
