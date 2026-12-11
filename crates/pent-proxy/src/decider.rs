//! The decider of a domain that the allowlist does not hold. `pent run`
//! gives the decider, and the DNS server and the TCP proxy wait for its
//! verdict.

/// The decision of a [`DomainDecider`] about a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainVerdict {
    /// Permit the access.
    Allow,
    /// Refuse the access: a rule, an answer, or no pentd.
    Deny,
    /// The limit of the wait came first: only a test of `pent run` gives
    /// a question a limit. The access gets the error of a refusal, and the
    /// question stays open, so a later try can get the answer.
    Deadline,
    /// Too many questions wait already (see
    /// `SharedState::question_limit`). The access gets the error of a
    /// refusal at once, and no question goes to pentd.
    Busy,
}

/// The future of a decision of a [`DomainDecider`].
pub type DecisionFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = DomainVerdict> + Send + 'a>>;

/// Decides an access to a domain that the allowlist does not hold: a DNS
/// query or a connection.
///
/// `pent run` gives its chain of deciders, which can ask pentd. The proxy
/// waits for the decision with no deadline: a client that stops to wait
/// closes its connection, or sends its query again.
pub trait DomainDecider: Send + Sync + std::fmt::Debug {
    /// The decision about `name` with no question (a rule, a flag, an
    /// answer of this run), or `None` when only a question can decide it.
    fn known(&self, name: &pent_rules::DomainName) -> Option<DomainVerdict>;

    /// Decide an access to `name`. The future waits until the answer; a
    /// drop of the future stops the wait, and the question stays open.
    fn decide<'a>(&'a self, name: &'a pent_rules::DomainName) -> DecisionFuture<'a>;
}
