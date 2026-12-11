//! The state that the DNS server and the TCP proxy share: the allowlist,
//! the cache of resolved addresses, the decider, the limit of the waiting
//! questions and the channel of the watch events.

use crate::{
    DomainDecider, DomainFilter, DomainName, DomainVerdict, ResolutionCache, ResolvedAddress,
    Result,
};
use std::collections::HashMap;
use std::sync::{Arc, Weak};

use tokio::sync::OwnedSemaphorePermit;

/// The default number of names of the proxy and of DNS that wait for a
/// question at one time (see [`SharedState::question_limit`]).
pub(crate) const MAX_WAITING_QUESTIONS: usize = 64;

/// The most accesses (DNS queries and proxy connections) that wait for a
/// question at one time, of all names together. It is below the slots of
/// each server, so the waits never hold all of them; a client can still
/// open many connections to one name (npm, pip), and each of them waits.
pub(crate) const MAX_WAITS: usize = 128;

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

    /// The number of slots of `questions`, for the tests.
    #[cfg(test)]
    question_limit: usize,

    /// The slots of the accesses that wait, of all names together (see
    /// [`MAX_WAITS`]).
    waits: Arc<tokio::sync::Semaphore>,

    /// The number of slots of `waits`.
    wait_limit: usize,

    /// The slot of each name that waits. All the waits for one name share
    /// one slot, which goes free when the last of them ends: a resolver
    /// that sends each try with a new ID takes one slot, not one for each
    /// try.
    waiting_names: std::sync::Mutex<HashMap<DomainName, Weak<OwnedSemaphorePermit>>>,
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
            #[cfg(test)]
            question_limit: MAX_WAITING_QUESTIONS,
            waits: Arc::new(tokio::sync::Semaphore::new(MAX_WAITS)),
            wait_limit: MAX_WAITS,
            waiting_names: std::sync::Mutex::new(HashMap::new()),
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
        let waits = limit.saturating_mul(4);
        self.waits = Arc::new(tokio::sync::Semaphore::new(waits));
        self.wait_limit = waits;
        self
    }

    /// The number of names that can wait for a question at one time. The
    /// waits for one name share one slot. An access above it, or above
    /// [`MAX_WAITS`] waits of all names, gets [`DomainVerdict::Busy`] at
    /// once, so the waiting accesses never hold each slot of a server, and
    /// a name with a rule still gets its answer. Each server checks at its
    /// start that [`MAX_WAITS`] is below its own number of slots.
    #[cfg(test)]
    #[must_use]
    pub const fn question_limit(&self) -> usize {
        self.question_limit
    }

    /// Check that the limit of the waits is below `slots`, the number of
    /// slots of `server`.
    ///
    /// # Errors
    /// `ConfigError::QuestionLimit` when the limit is not below `slots`.
    pub fn check_question_limit(
        &self,
        server: &'static str,
        slots: usize,
    ) -> std::result::Result<(), crate::server::ConfigError> {
        if self.wait_limit < slots {
            return Ok(());
        }
        Err(crate::server::ConfigError::QuestionLimit {
            questions: self.wait_limit,
            server,
            slots,
        })
    }

    /// Decide whether the policy permits a connection to `domain`. See
    /// [`SharedState::decide_domain`].
    #[cfg(test)]
    pub async fn permits_connection(&self, domain: &DomainName) -> bool {
        self.decide_domain(domain).await == DomainVerdict::Allow
    }

    /// Decide an access to `name`. The allowlist permits it, else the
    /// decider decides, with no deadline. Without a decider, a domain off
    /// the allowlist gets `Deny`.
    #[cfg(test)]
    pub async fn decide_domain(&self, name: &DomainName) -> DomainVerdict {
        // `pending` never ends, so the decision always comes; `Busy` is
        // only the type of the branch that cannot happen.
        self.decide_domain_until(name, std::future::pending())
            .await
            .unwrap_or(DomainVerdict::Busy)
    }

    /// Decide an access to `name`. The allowlist permits it, else the
    /// decider decides, with no deadline; without a decider, a domain off
    /// the allowlist gets `Deny`. The wait for a question ends when `gone`
    /// ends (the client closed its connection): then `None`.
    /// Only the wait for the question races with `gone`; the allowlist and
    /// a known decision answer at once, so a client that half-closes its
    /// socket still gets them.
    pub(crate) async fn decide_domain_until(
        &self,
        name: &DomainName,
        gone: impl std::future::Future<Output = ()>,
    ) -> Option<DomainVerdict> {
        if self.allows(name) {
            return Some(DomainVerdict::Allow);
        }
        let Some(decider) = &self.decider else {
            return Some(DomainVerdict::Deny);
        };
        if let Some(verdict) = decider.known(name) {
            return Some(verdict);
        }
        // The access waits for a question: it takes a place of the waits,
        // and the slot of its name, which goes free when the last wait for
        // the name ends.
        let Ok(_wait) = Arc::clone(&self.waits).try_acquire_owned() else {
            return Some(DomainVerdict::Busy);
        };
        let Some(_slot) = self.slot_of(name) else {
            return Some(DomainVerdict::Busy);
        };
        tokio::select! {
            verdict = decider.decide(name) => Some(verdict),
            () = gone => None,
        }
    }

    /// The slot of the shared limit for a wait for `name`: the slot of
    /// another wait for the same name, or a new one. `None` when the limit
    /// has no free slot.
    fn slot_of(&self, name: &DomainName) -> Option<Arc<OwnedSemaphorePermit>> {
        let mut names = self
            .waiting_names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = names.get(name).and_then(Weak::upgrade) {
            return Some(slot);
        }
        // A name whose waits all ended has no slot: it goes, so the map
        // holds at most the names that wait, and one more.
        names.retain(|_, slot| slot.strong_count() > 0);
        let slot = Arc::new(Arc::clone(&self.questions).try_acquire_owned().ok()?);
        names.insert(name.clone(), Arc::downgrade(&slot));
        Some(slot)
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
