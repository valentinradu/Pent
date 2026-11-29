//! The judge of pentd (`docs/design/pent.md`, section 8).
//!
//! The judge is a model behind a local llama.cpp server (`llama-server`,
//! for example under `llama-swap`), which pentd reaches over loopback. The
//! server runs the model on the GPU when the machine has one, and it loads
//! and unloads the model itself. pent gives the server a case and a GBNF
//! grammar, and it checks each answer again with its own parser
//! ([`advice`]).
//!
//! The backend is [`server::ServerJudge`]. The prompts, the grammars and
//! the parsers are in [`advice`]; the hub (an advice for each question,
//! the decisions of the mode `auto`, the predictions and the proposals
//! before a run) knows the judge only through the trait [`Advisor`], so
//! its tests use a fake judge.

pub(crate) mod advice;
pub(crate) mod server;

use std::sync::Arc;

/// An error of the judge.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JudgeError {
    /// The connection to the server failed, or it gave no reply in time.
    #[error("the judge server {server} does not answer: {source}")]
    Io {
        /// The URL of the server.
        server: String,
        /// The error of the connection.
        source: std::io::Error,
    },
    /// The server answered with an error.
    #[error("the judge server answers with the status {status}: {message}")]
    Status {
        /// The HTTP status.
        status: u16,
        /// The message of the server, cut and made safe for a terminal.
        message: String,
    },
    /// The reply of the server is not one that pent reads.
    #[error("the judge server sends a reply that pent cannot read: {0}")]
    Reply(&'static str),
    /// The reply of the server is not HTTP/1 that pent reads.
    #[error("the judge server sends a reply that pent cannot read: {0}")]
    Http(#[from] pent_proxy::HttpReplyError),
    /// The file of the API key is not usable.
    #[error("the API key file {} of the judge: {reason}", path.display())]
    Key {
        /// The file.
        path: std::path::PathBuf,
        /// What is wrong.
        reason: String,
    },
    /// The answer of the model does not fit the menu or the mode.
    #[error("the answer of the judge does not fit: {0}")]
    Infer(String),
}

/// The judge settings of the global `pent.toml`, or the default (no judge)
/// when the file is missing. pentd reads only the global file.
///
/// # Errors
/// Returns the error of the settings file as text.
pub(crate) fn settings() -> Result<pent_settings::JudgeSettings, String> {
    pent_settings::ConfigLoader::load_global(pent_settings::PentDirs::from_env().as_ref())
        .map(|config| config.map(|c| c.judge).unwrap_or_default())
        .map_err(|e| e.to_string())
}

/// Give `hub` the judge of the global settings, before pentd accepts a
/// connection: a run that asks at once must find its judge. pentd does not
/// wait for the server: the server can start later, and each question that
/// finds no server goes to the human. A settings file or a key file that
/// pentd cannot read gives an error in the log, and pentd runs without a
/// judge.
pub(crate) fn configure(hub: &Arc<crate::daemon::hub::Hub>) {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(e) => {
            tracing::error!("pentd cannot read the judge settings: {e}; it runs without a judge");
            return;
        }
    };
    match server::from_settings(&settings) {
        Ok(Some(judge)) => {
            tracing::info!(
                "the judge is {} on {} (mode {})",
                settings
                    .model
                    .as_ref()
                    .map_or("the model of the server", |m| m.as_str()),
                settings.server.as_ref().map_or("", |s| s.url()),
                settings.mode().name()
            );
            hub.set_judge(crate::daemon::hub::JudgeHandle {
                advisor: Arc::new(judge),
                mode: settings.mode(),
            });
        }
        Ok(None) => tracing::debug!("no judge server in the settings; the human answers"),
        Err(e) => tracing::error!("{e}; pentd runs without a judge"),
    }
}

/// A judge that answers a case: the server ([`server::ServerJudge`]), or a
/// fake one in the tests of the hub.
pub(crate) trait Advisor: Send + Sync {
    /// Advise on one question (see [`advice::Case`]). The call blocks: the
    /// hub runs it outside the threads of the runtime.
    ///
    /// # Errors
    /// Returns `JudgeError::Infer` when no answer fits.
    fn advise(
        &self,
        case: &advice::Case<'_>,
        mode: pent_settings::JudgeMode,
    ) -> Result<advice::Answer, JudgeError>;

    /// Predict the grants before a run (see [`advice::Prediction`]). The
    /// call blocks, as [`Advisor::advise`] does.
    ///
    /// # Errors
    /// Returns `JudgeError::Infer` when the judge fails.
    fn predict(
        &self,
        prediction: &advice::Prediction<'_>,
    ) -> Result<Vec<pent_profile::ProposedTarget>, JudgeError>;
}
