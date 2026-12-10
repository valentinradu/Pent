//! The network of `pent run`: the network mode, the domains of the proxy
//! and the ports on the loopback of the host.

use std::num::NonZeroU16;

use pent_rules::LocalhostPorts;
use pent_sandbox::NetworkMode;

use crate::cli::NetworkModeArg;
use crate::ui;

/// Return true when the user closed the network with `--network blocked`.
/// The ports on localhost then close too. A network that is blocked only
/// because no rule allows a domain keeps the ports of the rules.
pub(super) fn blocks_localhost(decision: NetworkDecision) -> bool {
    decision.source == NetworkSource::NetworkFlag && decision.choice == NetworkChoice::Blocked
}

/// Name the source of the ports that `--network blocked` closes, or `None`
/// when no source has a port.
pub(super) fn closed_ports_source(
    rules: &[NonZeroU16],
    flags: &[NonZeroU16],
) -> Option<&'static str> {
    match (rules.is_empty(), flags.is_empty()) {
        (true, true) => None,
        (false, true) => Some("the localhost rules"),
        (true, false) => Some("the --localhost flags"),
        (false, false) => Some("the localhost rules and the --localhost flags"),
    }
}

/// The ports of `--localhost` that the sandbox can open: a port in the pent
/// class (the port of the advisor) stays closed, with a warning.
pub(super) fn open_flag_ports(
    flags: &[NonZeroU16],
    classes: Option<&crate::daemon::classes::Classes>,
) -> Vec<NonZeroU16> {
    flags
        .iter()
        .copied()
        .filter(|port| {
            let pent = classes.is_some_and(|c| {
                c.decide(&pent_rules::Request::Localhost(*port)).0 == pent_rules::Class::Pent
            });
            if pent {
                ui::warn(format!(
                    "--localhost {port} has no effect: it is the port of the advisor"
                ));
            }
            !pent
        })
        .collect()
}

/// The ports of the rules and of `--localhost`, without duplicates.
pub(super) fn merge_ports(rules: &[NonZeroU16], flags: &[NonZeroU16]) -> LocalhostPorts {
    rules.iter().chain(flags).copied().collect()
}

/// Return the status line for the ports on the loopback of the host, if the
/// run opens one. With `--network unrestricted` the command reaches each
/// port anyway, so the line says nothing new.
pub(super) fn localhost_status(network: &NetworkMode, ports: &LocalhostPorts) -> Option<String> {
    if *network == NetworkMode::Unrestricted {
        return None;
    }
    if ports.is_empty() {
        return None;
    }
    Some(format!(
        "{} {}",
        if ports.len() == 1 { "port" } else { "ports" },
        ports
            .as_slice()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// The domains of the rules and of `--allow`, without duplicates.
pub(super) fn merge_domains(rules: &[String], allow: &[String]) -> Vec<String> {
    let mut domains = rules.to_vec();
    for d in allow {
        if !domains.contains(d) {
            domains.push(d.clone());
        }
    }
    domains
}

/// The ports on the loopback of the host for the run: the ports of the
/// rules and of `--localhost`, or none with `--network blocked`.
pub(super) fn run_ports(
    decision: NetworkDecision,
    rules: &[NonZeroU16],
    flags: &[NonZeroU16],
) -> LocalhostPorts {
    if blocks_localhost(decision) {
        if let Some(source) = closed_ports_source(rules, flags) {
            ui::warn(format!(
                "{source} have no effect: --network blocked closes the ports on localhost too"
            ));
        }
        LocalhostPorts::default()
    } else {
        merge_ports(rules, flags)
    }
}

// ── Network mode resolution ──────────────────────────────────────────────────

/// The network mode that the user asks for, before pent starts a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NetworkChoice {
    Unrestricted,
    Proxy,
    Blocked,
}

impl NetworkChoice {
    /// The value of `--network` that selects this mode.
    const fn flag_value(self) -> &'static str {
        match self {
            Self::Unrestricted => "unrestricted",
            Self::Proxy => "proxy",
            Self::Blocked => "blocked",
        }
    }
}

/// The input that decided the network mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkSource {
    /// An explicit `--network` flag.
    NetworkFlag,
    /// One or more `--allow` flags.
    AllowFlag,
    /// A rule allows a domain.
    RuleDomains,
    /// No input; pent uses the default: the proxy, which asks.
    Default,
}

/// The resolved network mode and the input that decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NetworkDecision {
    /// The mode.
    pub choice: NetworkChoice,
    /// The input that decided the mode.
    pub source: NetworkSource,
}

/// Resolve the network mode.
///
/// The precedence, from high to low:
/// 1. An explicit `--network` flag.
/// 2. `--allow` (this implies proxy mode).
/// 3. A rule that allows a domain (this implies proxy mode).
/// 4. The default: proxy mode, where DNS and the proxy ask a question for a
///    name that no rule answers.
///
/// `rule_domains` must not contain the `--allow` values.
pub(super) fn resolve_network(
    network_flag: Option<NetworkModeArg>,
    allow_flags: &[String],
    rule_domains: &[String],
) -> NetworkDecision {
    let decide = |choice, source| NetworkDecision { choice, source };
    if let Some(flag) = network_flag {
        let choice = match flag {
            NetworkModeArg::Unrestricted => NetworkChoice::Unrestricted,
            NetworkModeArg::Blocked => NetworkChoice::Blocked,
        };
        return decide(choice, NetworkSource::NetworkFlag);
    }
    if !allow_flags.is_empty() {
        return decide(NetworkChoice::Proxy, NetworkSource::AllowFlag);
    }
    if !rule_domains.is_empty() {
        return decide(NetworkChoice::Proxy, NetworkSource::RuleDomains);
    }
    decide(NetworkChoice::Proxy, NetworkSource::Default)
}

/// The network mode for a choice without a proxy.
pub(crate) const fn base_network_mode(choice: NetworkChoice) -> NetworkMode {
    match choice {
        NetworkChoice::Unrestricted => NetworkMode::Unrestricted,
        NetworkChoice::Blocked => NetworkMode::Blocked,
        // Pent starts the proxy for this choice; the proxy gives the mode.
        // Without a proxy, nothing may go out.
        NetworkChoice::Proxy => NetworkMode::Blocked,
    }
}

/// Return the warnings to show for a network decision.
pub(crate) fn network_warnings(decision: NetworkDecision, allow_flags: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    if decision.source == NetworkSource::NetworkFlag
        && decision.choice != NetworkChoice::Proxy
        && !allow_flags.is_empty()
    {
        warnings.push(format!(
            "--allow has no effect: --network {} has precedence",
            decision.choice.flag_value()
        ));
    }
    warnings
}

/// Return the status line for the network mode, if there is one.
pub(crate) fn network_status(mode: &NetworkMode) -> Option<&'static str> {
    match mode {
        // The proxy is the expected mode.
        NetworkMode::ProxyOnly { .. } => None,
        NetworkMode::Blocked => Some("blocked"),
        NetworkMode::LocalhostOnly => Some("localhost only"),
        NetworkMode::Unrestricted => Some("unrestricted"),
    }
}
