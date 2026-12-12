//! The events of the static layers: the cause of each decision that the
//! proxy, the supervisor or Landlock made, and the event for pentd.

use std::num::NonZeroU16;

use pent_rules::{
    CauseLine, Class, DecidedBy, Decision, Event, FileKind, LayerName, LayerSource, Outcome,
    PolicyCause, PolicyVerdict, Request, RuleKey, RulePath, SessionId, Timestamp, WatchEvent, Why,
};

use super::Decider;

impl Decider {
    /// Send the event of a decision to pentd. pentd puts the number of the
    /// session in it.
    pub(super) fn report(&self, program: &str, request: Request, decided_by: DecidedBy) {
        if decided_by.is_refusal() {
            self.refusals
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record(program, &request, decided_by);
        }
        self.recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(program, &request, decided_by.decision());
        let Some(session) = &self.session else {
            return;
        };
        let cause = if decided_by == DecidedBy::Rule(Decision::Deny) {
            self.cause(&request)
        } else {
            None
        };
        session.send_event(Event {
            session: SessionId(0),
            time: Timestamp::now(),
            program: program.to_string(),
            request,
            decided_by,
            cause,
        });
    }

    /// Send the event of an access that a static layer decided: the proxy,
    /// the supervisor or Landlock. The cause is the hook decision of the
    /// same request and decision, when one waits, else the chain. An access that the program cannot name as
    /// a request (an IP address, an abstract socket) gives no event.
    pub(crate) fn report_watch(&self, event: &WatchEvent) {
        let Some((program, request, decision)) = request_of(event, self.key()) else {
            tracing::debug!("no event for {event:?}: it is not a request");
            return;
        };
        let decided_by = self
            .take_hooked(&request, decision)
            .unwrap_or_else(|| self.static_cause(&request, decision));
        self.report(&program, request, decided_by);
    }

    /// The layer and the line of the policy that refuses `request`, or
    /// `None` when no layer of the policy refuses it, or when the flags
    /// refuse it.
    pub(super) fn cause(&self, request: &Request) -> Option<PolicyCause> {
        let sensitive = matches!(self.class(request), Some(Class::Sensitive(_)));
        let found = self.policy.verdict(&request.as_access(), sensitive)?;
        if found.verdict != PolicyVerdict::Deny {
            return None;
        }
        let layer = match &found.layer.source {
            LayerSource::Flags => return None,
            LayerSource::Global => LayerName::Global,
            LayerSource::Project(dir) => LayerName::Project(RulePath::new(dir.clone()).ok()?),
        };
        let line = match found.why {
            Why::Rule(_) => CauseLine::Rule(found.rule()?.target.clone()),
            Why::Only(area) => CauseLine::Only(area),
            Why::Default(area) => CauseLine::Default(area),
        };
        Some(PolicyCause { layer, line })
    }

    /// What made a static layer give `decision` to `request`: the layer of
    /// the chain with the same decision, else the base.
    fn static_cause(&self, request: &Request, decision: Decision) -> DecidedBy {
        match self.known(request) {
            Some(known) if known.is_refusal() == (decision == Decision::Deny) => known,
            _ => DecidedBy::Base(decision),
        }
    }
}

/// The program, the request and the decision of a static event. The proxy
/// does not know the process, so a network event names the key.
pub(super) fn request_of(event: &WatchEvent, key: &RuleKey) -> Option<(String, Request, Decision)> {
    let decision = |outcome: Outcome| match outcome {
        Outcome::Allowed => Decision::Allow,
        Outcome::Denied => Decision::Deny,
    };
    match event {
        WatchEvent::Fs {
            op,
            path,
            process,
            outcome,
        } => {
            let kind = FileKind::from(*op);
            let path = RulePath::new(path.clone()).ok()?;
            Some((
                process.name.clone(),
                Request::File { kind, path },
                decision(*outcome),
            ))
        }
        WatchEvent::UnixConnect {
            target,
            process,
            outcome,
        } => Some((
            process.name.clone(),
            Request::UnixSocket(RulePath::new(target.as_str()).ok()?),
            decision(*outcome),
        )),
        WatchEvent::Dns { name, outcome, .. } => Some((
            key.to_string(),
            Request::Domain(name.parse().ok()?),
            decision(*outcome),
        )),
        WatchEvent::LocalhostConnect {
            port,
            process,
            outcome,
        } => Some((
            process.name.clone(),
            Request::Localhost(NonZeroU16::new(*port)?),
            decision(*outcome),
        )),
        WatchEvent::Connect {
            host,
            port,
            outcome,
            ..
        } => {
            let address = host.parse::<std::net::IpAddr>().ok();
            // The shared checks: an IPv4-mapped loopback and a name below
            // `localhost` reach the loopback too.
            let loopback =
                pent_rules::is_localhost_name(host) || address.is_some_and(pent_rules::is_loopback);
            let request = if loopback {
                Request::Localhost(NonZeroU16::new(*port)?)
            } else if address.is_some() {
                // A rule names a domain, never an address.
                return None;
            } else {
                Request::Domain(host.parse().ok()?)
            };
            Some((key.to_string(), request, decision(*outcome)))
        }
    }
}
