//! DNS server with domain filtering.
//!
//! Intercepts DNS queries from sandboxed processes and only resolves
//! domains that are on the allowlist. Blocked domains receive REFUSED.
//!
//! # Protocol Support
//!
//! - UDP DNS (standard port 53 or custom)
//! - All query types. The server forwards the query type of the client to
//!   the upstream server (A, AAAA, CNAME, TXT, MX, HTTPS, SVCB and others)
//!   and returns the upstream answer. Zone transfers (AXFR, IXFR) get
//!   NOTIMP.
//! - Exactly one question per query. Other queries get FORMERR.
//!
//! # Resolution Flow
//!
//! ```text
//! Client Query
//!      |
//!      v
//! DomainFilter::matches(domain)?
//!      |
//!      +-- yes --> Forward the query (same QTYPE) to upstream DNS
//!      |                 |
//!      |                 v
//!      |           Clamp TTLs; cache A/AAAA answers in ResolutionCache
//!      |                 |
//!      |                 v
//!      |           Return the upstream answer
//!      |
//!      +-- no --> Return REFUSED (SERVFAIL at the deadline of a question)
//! ```
//!

mod config;
mod serve;
mod upstream;
mod wire;

pub use config::DnsServerConfig;

use crate::{DomainName, ProxyError, Result, SharedState};
use pent_rules::{Outcome, WatchEvent};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;
use wire::{
    build_error_response, qtype_name, rcode, read_question, read_u16, rtype, Pointers, Question,
    CLASS_IN, FLAG_QR, FLAG_RA, FLAG_RD, FLAG_TC, HEADER_LEN,
};

/// The receive buffer size for client queries and upstream responses.
const UDP_BUFFER_LEN: usize = 4096;

/// DNS server that filters queries by domain allowlist.
///
/// Only resolves domains that match the configured allowlist.
/// All other domains receive REFUSED responses.
pub struct DnsServer {
    /// Server configuration.
    config: DnsServerConfig,

    /// Shared state with domain filter and resolution cache.
    state: Arc<SharedState>,

    /// The upstream servers, read once at creation.
    upstreams: Arc<[SocketAddr]>,
}

impl DnsServer {
    /// Create a new DNS server.
    ///
    /// Reads the upstream servers once (see [`DnsServerConfig::get_upstream`]).
    ///
    /// # Arguments
    /// * `config` - Server configuration
    /// * `state` - Shared state containing domain filter and cache
    ///
    /// # Errors
    /// `ProxyError::Config` when the question limit of `state` is not below
    /// `max_concurrent_queries` (see [`SharedState::question_limit`]).
    pub fn new(config: DnsServerConfig, state: Arc<SharedState>) -> Result<Self> {
        state.check_question_limit("DNS queries", config.max_concurrent_queries)?;
        let upstreams = config.get_upstream().into();
        Ok(Self {
            config,
            state,
            upstreams,
        })
    }

    /// Build a SERVFAIL response for internal errors.
    pub(super) fn build_servfail_response(query: &[u8]) -> Vec<u8> {
        let question_end = read_question(query, Pointers::Forbidden)
            .ok()
            .map(|q| q.end);
        build_error_response(query, question_end, rcode::SERVFAIL)
    }

    /// Handle a single DNS query.
    ///
    /// # Arguments
    /// * `query` - The DNS query to handle
    ///
    /// # Returns
    /// * DNS response bytes to send back to client
    ///
    /// # Behavior
    /// * Answers FORMERR if the query does not have exactly one valid question
    /// * Checks the domain against the policy
    /// * Sends one watch event for each query with a valid question that the
    ///   server does not reject as not implemented
    /// * If allowed: forwards the query type to upstream, caches A/AAAA
    ///   answers, returns the upstream answer
    /// * If blocked: returns REFUSED; at the deadline of a question,
    ///   SERVFAIL
    async fn handle_query(&self, query: &[u8]) -> Result<Vec<u8>> {
        self.handle_query_until(query, std::future::pending()).await
    }

    /// [`DnsServer::handle_query`], but a wait for a question ends when
    /// `gone` ends (the TCP client closed the connection): then
    /// [`ProxyError::ClientGone`]. Only the wait for the question races
    /// with `gone`, so the upstream answer of an allowed name still goes
    /// to a client that half-closed its socket.
    async fn handle_query_until(
        &self,
        query: &[u8],
        gone: impl std::future::Future<Output = ()>,
    ) -> Result<Vec<u8>> {
        // Validate minimum DNS header size
        if query.len() < HEADER_LEN {
            return Err(ProxyError::Internal("DNS query too short".to_string()));
        }
        let flags = query.get(2).copied().unwrap_or(0);
        let opcode = (flags >> 3) & 0x0F;
        if opcode != 0 {
            return Ok(build_error_response(query, None, rcode::NOTIMP));
        }
        if read_u16(query, 4).ok() != Some(1) {
            return Ok(build_error_response(query, None, rcode::FORMERR));
        }
        let question = match read_question(query, Pointers::Forbidden) {
            Ok(q) => q,
            Err(e) => {
                debug!(error = %e, "malformed DNS question");
                return Ok(build_error_response(query, None, rcode::FORMERR));
            }
        };
        let respond = |code| build_error_response(query, Some(question.end), code);
        let type_name = qtype_name(question.qtype);

        if question.qclass != CLASS_IN
            || question.qtype == rtype::AXFR
            || question.qtype == rtype::IXFR
        {
            return Ok(respond(rcode::NOTIMP));
        }

        // Check the domain against the policy (ASCII case-insensitive). The
        // server forwards the same normalized name that it checks, and
        // nothing goes upstream before the policy permits the name.
        //
        // A refusal is REFUSED, never NXDOMAIN: pent never says that a name
        // that exists does not exist. A question has no deadline: the query
        // waits for the answer, and the resolver of the client sends it
        // again or stops on its own timeout. The question stays open, so a
        // later try gets the answer.
        let name = match question.name.parse::<DomainName>() {
            Ok(name) => name,
            Err(_) => {
                // The name is not valid, thus it has no normalized form. The
                // event uses the lowercase name without the trailing dot.
                let raw = question.name.trim_end_matches('.').to_ascii_lowercase();
                self.emit_dns(raw, type_name, Outcome::Denied);
                return Ok(respond(rcode::REFUSED));
            }
        };
        let Some(verdict) = self.state.decide_domain_until(&name, gone).await else {
            return Err(ProxyError::ClientGone);
        };
        // The server forwards the text of the name that it checked.
        let name = String::from(name);
        match verdict {
            crate::DomainVerdict::Allow => {}
            crate::DomainVerdict::Deny => {
                self.emit_dns(name, type_name, Outcome::Denied);
                return Ok(respond(rcode::REFUSED));
            }
            // Only a test gives a question a limit.
            crate::DomainVerdict::Deadline => {
                self.emit_dns(name, type_name, Outcome::Denied);
                return Ok(respond(rcode::SERVFAIL));
            }
            // "Cannot answer now": the C library tries again later.
            crate::DomainVerdict::Busy => {
                self.emit_dns(name, type_name, Outcome::Denied);
                return Ok(respond(rcode::SERVFAIL));
            }
        }
        // The event records the policy decision. An upstream failure after
        // this point does not change the outcome.
        self.emit_dns(name.clone(), type_name, Outcome::Allowed);

        let reply = self.query_upstream(&name, question.qtype).await?;

        // Cache the addresses with the same TTL that the client gets.
        if let Some(ttl) = reply.address_ttl {
            self.state.insert_resolved(crate::ResolvedAddress {
                domain: name,
                addresses: reply.addresses.clone(),
                expires_at: std::time::Instant::now()
                    .checked_add(Duration::from_secs(u64::from(ttl)))
                    .unwrap_or_else(std::time::Instant::now),
            });
        }

        Ok(Self::finish_response(query, &question, reply.message))
    }

    /// Send a watch event for one DNS query.
    fn emit_dns(&self, name: String, qtype: String, outcome: Outcome) {
        self.state.emit(WatchEvent::Dns {
            name,
            qtype,
            outcome,
        });
    }

    /// Change an upstream response into the response for the client.
    fn finish_response(query: &[u8], question: &Question, mut message: Vec<u8>) -> Vec<u8> {
        // ID of the client.
        if let (Some(dst), Some(src)) = (message.get_mut(..2), query.get(..2)) {
            dst.copy_from_slice(src);
        }
        // QR=1, opcode 0, AA=0, RD from the client, RA=1, rcode from
        // upstream.
        //
        // The truncation bit of the upstream answer stays. An earlier
        // version cleared it, with the reason that pent served no DNS over
        // TCP. Pent serves DNS over TCP now, so a client that sees the bit
        // asks again over TCP and gets the whole answer. Without the bit
        // the client takes a part of the answer for the whole one.
        let rd = query.get(2).map_or(0, |f| f & FLAG_RD);
        if let Some(flags) = message.get_mut(2) {
            *flags = FLAG_QR | rd | (*flags & FLAG_TC);
        }
        if let Some(flags) = message.get_mut(3) {
            *flags = FLAG_RA | (*flags & 0x0F);
        }
        // Copy the question of the client, so that the case of the name is
        // the same as in the query. The names have the same length, thus
        // the compression pointers in the answers stay correct.
        let client_question = query.get(HEADER_LEN..question.end);
        let upstream_question = message.get_mut(HEADER_LEN..question.end);
        if let (Some(dst), Some(src)) = (upstream_question, client_question) {
            if dst.eq_ignore_ascii_case(src) {
                dst.copy_from_slice(src);
            }
        }
        message
    }

    /// Build a REFUSED response for a blocked domain.
    ///
    /// # Arguments
    /// * `query` - The original query (for copying ID and question)
    #[cfg(test)]
    fn build_refused_response(query: &[u8]) -> Vec<u8> {
        let question_end = read_question(query, Pointers::Forbidden)
            .ok()
            .map(|q| q.end);
        build_error_response(query, question_end, rcode::REFUSED)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// test infrastructure: parse on known-good literals
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)] // the generator uses only literals
mod wire_properties;
