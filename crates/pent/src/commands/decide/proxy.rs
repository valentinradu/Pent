//! The chain of deciders as the decider of the proxy.

use std::time::Duration;

use pent_rules::{DecidedBy, Decision, Request};
use pent_sandbox::Caller;

use super::Decider;

/// The chain of deciders as the decider of the proxy. The proxy does not
/// know the process of a connection, so a question names the key as the
/// program, and its context has only the earlier connections of the run.
pub(crate) struct ProxyDecider {
    /// The chain of the run.
    pub decider: std::sync::Arc<Decider>,
    /// The limit of the wait of a question: `None` in use (see
    /// [`super::question_limit`]).
    pub limit: Option<Duration>,
}

impl std::fmt::Debug for ProxyDecider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ProxyDecider")
            .field(self.decider.key())
            .finish()
    }
}

impl pent_proxy::DomainDecider for ProxyDecider {
    fn known(&self, name: &pent_rules::DomainName) -> Option<pent_proxy::DomainVerdict> {
        self.decider
            .known(&Request::Domain(name.clone()))
            .map(|decided_by| match decided_by.decision() {
                Decision::Allow => pent_proxy::DomainVerdict::Allow,
                Decision::Deny => pent_proxy::DomainVerdict::Deny,
            })
    }

    fn decide<'a>(&'a self, name: &'a pent_rules::DomainName) -> pent_proxy::DecisionFuture<'a> {
        Box::pin(async move {
            let caller = Caller::named(self.decider.key().to_string());
            let decided_by = self
                .decider
                .decide(&caller, Request::Domain(name.clone()), self.limit)
                .await;
            match decided_by {
                DecidedBy::Deadline { .. } => pent_proxy::DomainVerdict::Deadline,
                d => match d.decision() {
                    Decision::Allow => pent_proxy::DomainVerdict::Allow,
                    Decision::Deny => pent_proxy::DomainVerdict::Deny,
                },
            }
        })
    }
}
