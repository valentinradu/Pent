//! The state that the DNS server and the TCP proxy share: the allowlist,
//! the cache of resolved addresses, the decider, the limit of the waiting
//! questions and the channel of the watch events.

use crate::{
    DomainDecider, DomainFilter, DomainName, DomainVerdict, ResolutionCache, ResolvedAddress,
    Result,
};
use std::sync::Arc;

/// The default number of questions of the proxy and of DNS that wait at one
/// time (see [`SharedState::question_limit`]).
pub(crate) const MAX_WAITING_QUESTIONS: usize = 64;

/// Shared state between DNS server and TCP proxy.
///
/// Contains the domain filter and resolution cache.
pub(crate) struct SharedState {
    /// Domain filter for allowlist matching. Nothing changes it after the
    /// start, so it needs no lock.
    filter: DomainFilter,

    /// Cache of resolved addresses.
    pub(crate) cache: ResolutionCache,

    /// Optional channel for structured watch events.
    event_tx: Option<tokio::sync::mpsc::UnboundedSender<pent_rules::WatchEvent>>,

    /// The decider of a domain that the allowlist does not hold. Without
    /// it, the allowlist alone decides.
    decider: Option<Arc<dyn DomainDecider>>,

    /// The slots of the questions that wait, for DNS and the proxy
    /// together (see [`SharedState::question_limit`]).
    questions: Arc<tokio::sync::Semaphore>,

    /// The number of slots of `questions`.
    question_limit: usize,
}

impl SharedState {
    /// Create new shared state with the given domain allowlist.
    ///
    /// Patterns that are not valid are skipped with a warning. Use
    /// [`SharedState::try_new`] to get an error instead.
    ///
    /// # Arguments
    /// * `allowlist` - List of allowed domains (supports wildcards like `*.github.com`)
    #[cfg(test)]
    #[must_use]
    #[allow(clippy::needless_pass_by_value)] // Vec<String> owned for ergonomics
    pub fn new(allowlist: Vec<String>) -> Self {
        Self::from_filter(DomainFilter::new(&allowlist))
    }

    /// Create new shared state, and reject allowlist patterns that are not valid.
    ///
    /// # Errors
    /// Returns [`crate::ProxyError::InvalidDomain`] if a pattern is not valid.
    pub fn try_new(allowlist: &[String]) -> Result<Self> {
        Ok(Self::from_filter(DomainFilter::try_new(allowlist)?))
    }

    fn from_filter(filter: DomainFilter) -> Self {
        Self {
            filter,
            cache: ResolutionCache::new(),
            event_tx: None,
            decider: None,
            questions: Arc::new(tokio::sync::Semaphore::new(MAX_WAITING_QUESTIONS)),
            question_limit: MAX_WAITING_QUESTIONS,
        }
    }

    /// Set the channel for structured watch events. The proxy sends one
    /// event for each DNS query and each TCP connection attempt.
    #[must_use]
    pub fn with_event_tx(
        mut self,
        event_tx: Option<tokio::sync::mpsc::UnboundedSender<pent_rules::WatchEvent>>,
    ) -> Self {
        self.event_tx = event_tx;
        self
    }

    /// Set the decider of a domain that the allowlist does not hold.
    #[must_use]
    pub fn with_decider(mut self, decider: Option<Arc<dyn DomainDecider>>) -> Self {
        self.decider = decider;
        self
    }

    /// Set the number of questions that wait at one time (the default is
    /// [`MAX_WAITING_QUESTIONS`]).
    #[cfg(test)]
    #[must_use]
    pub fn with_question_limit(mut self, limit: usize) -> Self {
        self.questions = Arc::new(tokio::sync::Semaphore::new(limit));
        self.question_limit = limit;
        self
    }

    /// The number of DNS queries and proxy connections that can wait for a
    /// question at one time. An access above it gets
    /// [`DomainVerdict::Busy`] at once, so the waiting accesses never hold
    /// each slot of a server, and a name with a rule still gets its
    /// answer. Each server checks at its start that the limit is below its
    /// own number of slots.
    #[cfg(test)]
    #[must_use]
    pub const fn question_limit(&self) -> usize {
        self.question_limit
    }

    /// Check that the question limit is below `slots`, the number of
    /// slots of `server`.
    ///
    /// # Errors
    /// `ConfigError::QuestionLimit` when the limit is not below `slots`.
    pub fn check_question_limit(
        &self,
        server: &'static str,
        slots: usize,
    ) -> std::result::Result<(), crate::server::ConfigError> {
        if self.question_limit < slots {
            return Ok(());
        }
        Err(crate::server::ConfigError::QuestionLimit {
            questions: self.question_limit,
            server,
            slots,
        })
    }

    /// Decide whether the policy permits a connection to `domain` within
    /// [`pent_rules::PROXY_DEADLINE`]. See [`SharedState::decide_domain`].
    pub async fn permits_connection(&self, domain: &DomainName) -> bool {
        self.decide_domain(domain, pent_rules::PROXY_DEADLINE).await == DomainVerdict::Allow
    }

    /// Decide an access to `name`. The allowlist permits it, else the
    /// decider decides within `deadline`. Without a decider, a domain off
    /// the allowlist gets `Deny`.
    pub async fn decide_domain(
        &self,
        name: &DomainName,
        deadline: std::time::Duration,
    ) -> DomainVerdict {
        if self.allows(name) {
            return DomainVerdict::Allow;
        }
        let Some(decider) = &self.decider else {
            return DomainVerdict::Deny;
        };
        if let Some(verdict) = decider.known(name) {
            return verdict;
        }
        // The access waits for a question: it takes a slot of the shared
        // limit, which goes free when the decision comes.
        let Ok(_slot) = Arc::clone(&self.questions).try_acquire_owned() else {
            return DomainVerdict::Busy;
        };
        decider.decide(name, deadline).await
    }

    /// Return true if the policy permits `name` with no question: the
    /// allowlist, or a decision that the decider knows already.
    pub fn permits_now(&self, name: &DomainName) -> bool {
        if self.allows(name) {
            return true;
        }
        let Some(decider) = &self.decider else {
            return false;
        };
        decider.known(name) == Some(DomainVerdict::Allow)
    }

    /// Send a watch event.
    pub fn emit(&self, event: pent_rules::WatchEvent) {
        if let Some(tx) = &self.event_tx {
            // A closed receiver wants no more events: the event goes.
            let _ = tx.send(event);
        }
    }

    /// Check if a domain is allowed by the filter. A text that is not a
    /// valid host name is not allowed.
    #[cfg(test)]
    pub fn is_allowed(&self, domain: &str) -> bool {
        self.filter.is_allowed(domain)
    }

    /// Return true if the allowlist permits `name`.
    pub fn allows(&self, name: &DomainName) -> bool {
        self.filter.allows(name)
    }

    /// Insert a resolved address into the cache.
    ///
    /// This is the canonical way for the DNS server to populate the cache.
    /// The DNS server calls it only for a domain that the policy permits.
    pub fn insert_resolved(&self, resolved: ResolvedAddress) {
        self.cache.insert(resolved);
    }

    /// Look up a cached domain for a given IP address.
    ///
    /// Returns the domain name if the IP was resolved through the DNS server
    /// and the cache entry has not expired. Used by the TCP proxy to verify
    /// that a destination IP came from an allowed domain.
    pub fn lookup_resolved(&self, addr: &std::net::IpAddr) -> Option<String> {
        self.cache.lookup(addr)
    }

    /// Look up all the cached domains for a given IP address.
    pub fn lookup_resolved_all(&self, addr: &std::net::IpAddr) -> Vec<String> {
        self.cache.lookup_all(addr)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;
