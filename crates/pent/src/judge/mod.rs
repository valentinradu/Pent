//! The judge of pentd (`docs/design/pent.md`, section 8).
//!
//! The judge is a model behind a local llama.cpp server (`llama-server`,
//! for example under `llama-swap`), which pentd reaches over loopback. The
//! server runs the model on the GPU when the machine has one, and it loads
//! and unloads the model itself. pent gives the server a case and a GBNF
//! grammar, and it checks each answer again with its own parser
//! ([`advice`]).
//!
//! **The backend is not here yet** (PLAN.md, step 7.1b): until it comes,
//! pentd has no judge, and each question goes to the human. The rest is
//! ready and tested with a fake judge: the prompts, the grammars and the
//! parsers ([`advice`]), the trait [`Advisor`], and the hub (an advice for
//! each question, the decisions of the mode `auto`, the predictions and
//! the proposals before a run).

// The backend of step 7.1b uses the prompts, the grammars and the parsers;
// until then only parts of them have a user (the tests, the hub).
#[allow(dead_code)]
pub(crate) mod advice;

use std::sync::Arc;

/// An error of the judge.
// The backend of step 7.1b makes it; until then nothing does.
#[allow(dead_code)]
#[derive(Debug, thiserror::Error)]
pub(crate) enum JudgeError {
    /// The judge gave no answer that fits the grammar, or it failed.
    #[error("the judge cannot answer: {0}")]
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
/// connection: a run that asks at once must find its judge. With no
/// backend yet (step 7.1b), there is no judge.
pub(crate) async fn configure(hub: &Arc<crate::daemon::hub::Hub>) {
    // The backend of the server gives the hub its judge here (step 7.1b).
    let _ = hub;
    match settings() {
        Ok(_) => tracing::debug!("pentd has no judge backend yet; the human answers"),
        Err(e) => tracing::warn!("pentd cannot read the judge settings: {e}"),
    }
}

/// A judge that answers a case: the server (step 7.1b), or a fake one in
/// the tests of the hub.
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
