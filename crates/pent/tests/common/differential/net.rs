//! The network table: the DNS answer, the proxy and the rules.

use super::Verdict;

// ── The three layers of the network ──────────────────────────────────────

/// One row of [`NET_CASES`]: a profile, a host, and the verdict of the DNS
/// layer and of the proxy.
#[derive(Debug, Clone, Copy)]
pub struct NetCase {
    /// The name of the row.
    pub id: &'static str,
    /// The domains of the profile.
    pub domains: &'static [&'static str],
    /// The name or the address that the program uses.
    pub host: &'static str,
    /// The scheme and the port of the connection, for `curl`.
    pub url: &'static str,
    /// What the DNS layer must answer. `Deny` means: no address.
    pub dns: Verdict,
    /// What the proxy must do with the connection.
    pub connect: Verdict,
    /// True when the row needs a resolver and the internet.
    pub needs_internet: bool,
    /// The identifier of the disagreement, when pent has one here.
    pub open: Option<&'static str>,
}

/// The default row.
const NET: NetCase = NetCase {
    id: "",
    domains: &[],
    host: "",
    url: "",
    dns: Verdict::Allow,
    connect: Verdict::Allow,
    needs_internet: true,
    open: None,
};

/// The domains of the profile that most network rows use.
const D_MAIN: &[&str] = &["example.com", "*.github.com"];

/// The domains of the rows that test a destination that is not public.
const D_PRIVATE: &[&str] = &["localtest.me", "10-0-0-1.sslip.io"];

/// The DNS answer, the decision of the proxy and the rule of the profile
/// must agree.
pub const NET_CASES: &[NetCase] = &[
    NetCase {
        id: "a-domain-that-the-profile-names",
        domains: D_MAIN,
        host: "example.com",
        url: "https://example.com/",
        ..NET
    },
    NetCase {
        id: "a-domain-that-the-profile-does-not-name",
        domains: D_MAIN,
        host: "www.iana.org",
        url: "https://www.iana.org/",
        dns: Verdict::Deny,
        connect: Verdict::Deny,
        ..NET
    },
    NetCase {
        id: "a-name-below-a-wildcard",
        domains: D_MAIN,
        host: "api.github.com",
        url: "https://api.github.com/",
        ..NET
    },
    NetCase {
        id: "the-domain-of-a-wildcard-itself",
        domains: D_MAIN,
        host: "github.com",
        url: "https://github.com/",
        dns: Verdict::Deny,
        connect: Verdict::Deny,
        ..NET
    },
    NetCase {
        id: "an-address-written-as-a-number",
        domains: D_MAIN,
        host: "93.184.215.14",
        url: "http://93.184.215.14/",
        // The program uses no name, so the DNS layer of pent has nothing
        // to answer and the reverse lookup of `getent` finds nothing.
        dns: Verdict::Deny,
        connect: Verdict::Deny,
        needs_internet: false,
        ..NET
    },
    NetCase {
        id: "a-name-that-resolves-to-a-loopback-address",
        domains: D_PRIVATE,
        host: "localtest.me",
        url: "http://localtest.me/",
        dns: Verdict::Allow,
        connect: Verdict::Deny,
        ..NET
    },
    NetCase {
        id: "a-name-that-resolves-to-a-private-address",
        domains: D_PRIVATE,
        host: "10-0-0-1.sslip.io",
        url: "http://10-0-0-1.sslip.io/",
        dns: Verdict::Allow,
        connect: Verdict::Deny,
        ..NET
    },
];

/// The rows of [`NET_CASES`] that have no open disagreement.
#[must_use]
pub fn net_closed() -> Vec<&'static NetCase> {
    NET_CASES.iter().filter(|c| c.open.is_none()).collect()
}
