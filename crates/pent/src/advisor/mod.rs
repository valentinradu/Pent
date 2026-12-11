//! The advisor of pentd (`docs/design/pent.md`, section 8).
//!
//! The advisor is a model behind a local llama.cpp server (`llama-server`,
//! for example under `llama-swap`), which pentd reaches over loopback. The
//! server runs the model on the GPU when the machine has one, and it loads
//! and unloads the model itself. pent gives the server a case and a GBNF
//! grammar, and it checks each answer again with its own parser
//! ([`advice`]).
//!
//! The backend is [`server::ServerAdvisor`]. The prompts, the grammars and
//! the parsers are in [`advice`]; the hub (an advice for each question)
//! knows the advisor only through the trait [`Advisor`], so its tests use a
//! fake advisor. The advisor never decides: it gives an opinion, and only a
//! key of the human accepts it (the decisions of 2026-11-29 and
//! 2026-12-11).

pub(crate) mod advice;
pub(crate) mod content;
pub(crate) mod http;
mod peer;
#[cfg(test)]
mod quality;
pub(crate) mod server;

use std::sync::Arc;

/// An error of the advisor.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AdvisorError {
    /// The connection to the server failed, or it gave no reply in time.
    #[error("the advisor server {server} does not answer: {source}")]
    Io {
        /// The URL of the server.
        server: String,
        /// The error of the connection.
        source: std::io::Error,
    },
    /// The server answered with an error.
    #[error("the advisor server answers with the status {status}: {message}")]
    Status {
        /// The HTTP status.
        status: u16,
        /// The message of the server, cut and made safe for a terminal.
        message: String,
    },
    /// The reply of the server is not one that pent reads.
    #[error("the advisor server sends a reply that pent cannot read: {0}")]
    Reply(&'static str),
    /// The reply of the server is not HTTP/1 that pent reads.
    #[error("the advisor server sends a reply that pent cannot read: {0}")]
    Http(#[from] http::HttpReplyError),
    /// Another user owns the server on the port of the advisor, or pentd
    /// cannot find its owner: pentd sends it nothing.
    #[error("pentd does not trust the advisor server: {0}")]
    Owner(String),
    /// The file of the API key is not usable.
    #[error("the API key file {} of the advisor: {reason}", path.display())]
    Key {
        /// The file.
        path: std::path::PathBuf,
        /// What is wrong.
        reason: String,
    },
    /// The text of the model is no annotation that pent shows.
    #[error("the answer of the advisor does not fit: {0}")]
    Infer(String),
}

/// The advisor settings of the global `pent.toml`, or the default (no advisor)
/// when the file is missing. pentd reads only the global file.
///
/// # Errors
/// Returns the error of the settings file as text.
pub(crate) fn settings() -> Result<pent_settings::AdvisorSettings, String> {
    pent_settings::ConfigLoader::load_global(pent_settings::PentDirs::from_env().as_ref())
        .map(|config| config.map(|c| c.advisor).unwrap_or_default())
        .map_err(|e| e.to_string())
}

/// Give `hub` the advisor of `settings`, the global settings that pentd read
/// at its start, before pentd accepts a connection: a run that asks at once
/// must find its advisor. pentd does not wait for the server: the server can
/// start later, and each question that finds no server goes to the human.
/// A key file that pentd cannot read gives an error in the log, and pentd
/// runs without an advisor.
pub(crate) fn configure(
    hub: &Arc<crate::daemon::hub::Hub>,
    settings: &pent_settings::AdvisorSettings,
) {
    match server::from_settings(settings) {
        Ok(Some(advisor)) => {
            tracing::info!(
                "the advisor is {} on {}; it recommends, and the human decides",
                settings
                    .model
                    .as_ref()
                    .map_or("the model of the server", |m| m.as_str()),
                settings.server.as_ref().map_or("", |s| s.url()),
            );
            hub.set_advisor(Arc::new(advisor));
        }
        Ok(None) => tracing::debug!("no advisor server in the settings; the human answers"),
        Err(e) => tracing::error!("{e}; pentd runs without an advisor"),
    }
}

/// An advisor that annotates a case: the server ([`server::ServerAdvisor`]), or
/// a fake one in the tests of the hub.
pub(crate) trait Advisor: Send + Sync {
    /// The opinion and the annotation of one question (see
    /// [`advice::Case`]): what the access is, what the file holds, why the
    /// program can need it, and allow or deny. The call blocks: the hub runs
    /// it outside the threads of the runtime.
    ///
    /// # Errors
    /// Returns `AdvisorError::Infer` when the text is no annotation. The
    /// server also returns `Io` (no connection, or no reply in time),
    /// `Owner` (another user owns the server), `Status` (an HTTP error),
    /// `Http` and `Reply` (a reply that pent cannot read).
    fn annotate(&self, case: &advice::Case<'_>) -> Result<advice::Opinion, AdvisorError>;
}
