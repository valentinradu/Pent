//! The judge model of pentd (`docs/design/pent.md`, section 8).
//!
//! The judge is a local GGUF model that llama.cpp runs in the process of
//! pentd, on the CPU, with no network. Without `[judge] model` in the
//! global `pent.toml` there is no judge.
//!
//! - **The size limit comes first.** [`check_model`] reads only the header
//!   of the file ([`pent_profile::gguf`]) and counts the elements of each
//!   tensor. A model above [`MAX_PARAMETERS`] is refused before llama.cpp
//!   reads anything.
//! - **One backend** for the process: llama.cpp starts once, and its logs
//!   go to `tracing`, not to stderr.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use llama_cpp_2::llama_backend::LlamaBackend;
use llama_cpp_2::model::params::LlamaModelParams;
use llama_cpp_2::model::LlamaModel;
use pent_profile::gguf::{GgufError, GgufSummary};

/// The most parameters of a judge model. The design names models of at
/// most 3B parameters; a model of that class has a little more than 3
/// billion (for example 3.2 billion), so the limit leaves room for it and
/// refuses the next class (for example 3.8 billion).
pub(crate) const MAX_PARAMETERS: u64 = 3_500_000_000;

/// An error of the judge model.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JudgeError {
    /// The file cannot be opened, or it is not a regular file.
    #[error("the judge model {path}: {source}")]
    Open {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The header of the file is not valid GGUF.
    #[error("the judge model {path}: {source}")]
    Header {
        /// The file.
        path: PathBuf,
        /// The error of the header.
        source: GgufError,
    },
    /// The model has too many parameters.
    #[error(
        "the judge model {path} has {} parameters; the limit is {}",
        billions(*parameters),
        billions(MAX_PARAMETERS)
    )]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The count of the parameters.
        parameters: u64,
    },
    /// llama.cpp could not start.
    #[error("llama.cpp cannot start: {0}")]
    Backend(String),
    /// llama.cpp could not load the model.
    #[error("llama.cpp cannot load the judge model {path}: {reason}")]
    Load {
        /// The file.
        path: PathBuf,
        /// The error of llama.cpp.
        reason: String,
    },
}

/// A count of parameters as text: `3.2 billion`.
pub(crate) fn billions(parameters: u64) -> String {
    let tenths = parameters / 100_000_000;
    format!("{}.{} billion", tenths / 10, tenths % 10)
}

/// Check the model at `path` without llama.cpp: a regular file with a
/// valid GGUF header and at most [`MAX_PARAMETERS`] parameters.
///
/// # Errors
/// Returns `JudgeError::Open`, `JudgeError::Header` or
/// `JudgeError::TooLarge`.
pub(crate) fn check_model(path: &Path) -> Result<GgufSummary, JudgeError> {
    let open = |source| JudgeError::Open {
        path: path.to_path_buf(),
        source,
    };
    let file = std::fs::File::open(path).map_err(open)?;
    let meta = file.metadata().map_err(open)?;
    if !meta.is_file() {
        return Err(open(std::io::Error::other("not a regular file")));
    }
    let summary =
        pent_profile::gguf::read_summary(std::io::BufReader::new(file)).map_err(|source| {
            JudgeError::Header {
                path: path.to_path_buf(),
                source,
            }
        })?;
    if summary.parameters > MAX_PARAMETERS {
        return Err(JudgeError::TooLarge {
            path: path.to_path_buf(),
            parameters: summary.parameters,
        });
    }
    Ok(summary)
}

/// The judge settings of the global `pent.toml`, or the default (no judge)
/// when the file is missing. pentd reads only the global file.
///
/// # Errors
/// Returns the error of the settings file as text.
pub(crate) fn settings() -> Result<pent_settings::JudgeSettings, String> {
    let Some(path) = pent_settings::ConfigLoader::global_config_path(
        pent_settings::PentDirs::from_env().as_ref(),
    ) else {
        return Ok(pent_settings::JudgeSettings::default());
    };
    match pent_settings::ConfigLoader::load_file(&path) {
        Ok(config) => Ok(config.map(|c| c.judge).unwrap_or_default()),
        Err(e) => Err(e.to_string()),
    }
}

/// Load the judge of the global settings, for pentd. Without a model there
/// is no judge. A model that pent refuses, or that llama.cpp cannot load,
/// gives an error in the log, and pentd runs without a judge: the
/// questions then go to the human.
pub(crate) fn load_configured() -> Option<Judge> {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(e) => {
            tracing::error!("pentd cannot read the judge settings: {e}; it runs without a judge");
            return None;
        }
    };
    let path = settings.model_path()?;
    match Judge::load(&path) {
        Ok(judge) => {
            tracing::info!(
                "the judge is {} ({} parameters, mode {:?})",
                judge.path().display(),
                billions(judge.summary().parameters),
                settings.mode()
            );
            Some(judge)
        }
        Err(e) => {
            tracing::error!("{e}; pentd runs without a judge");
            None
        }
    }
}

/// A loaded judge model.
pub(crate) struct Judge {
    /// The model. Step 7.2 asks it.
    #[allow(dead_code)] // step 7.2 reads the model; until then pentd only holds it
    model: LlamaModel,
    path: PathBuf,
    summary: GgufSummary,
}

impl std::fmt::Debug for Judge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Judge")
            .field("path", &self.path)
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

impl Judge {
    /// Check the model at `path` ([`check_model`]), then load it with
    /// llama.cpp. The load blocks: call it outside the threads of the
    /// runtime.
    ///
    /// # Errors
    /// Returns the errors of [`check_model`], `JudgeError::Backend` and
    /// `JudgeError::Load`.
    pub(crate) fn load(path: &Path) -> Result<Self, JudgeError> {
        let summary = check_model(path)?;
        let backend = backend()?;
        let model = LlamaModel::load_from_file(backend, path, &LlamaModelParams::default())
            .map_err(|e| JudgeError::Load {
                path: path.to_path_buf(),
                reason: e.to_string(),
            })?;
        Ok(Self {
            model,
            path: path.to_path_buf(),
            summary,
        })
    }

    /// The file of the model.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The header of the model.
    pub(crate) const fn summary(&self) -> GgufSummary {
        self.summary
    }
}

/// The backend of llama.cpp for this process. It starts once, and its logs
/// go to `tracing`.
fn backend() -> Result<&'static LlamaBackend, JudgeError> {
    static BACKEND: OnceLock<Result<LlamaBackend, String>> = OnceLock::new();
    BACKEND
        .get_or_init(|| {
            llama_cpp_2::send_logs_to_tracing(llama_cpp_2::LogOptions::default());
            LlamaBackend::init().map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| JudgeError::Backend(e.clone()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
    use super::*;

    /// A GGUF header with one tensor of `elements` parameters and no data.
    fn header(elements: u64) -> Vec<u8> {
        let mut out = b"GGUF".to_vec();
        out.extend_from_slice(&3_u32.to_le_bytes());
        out.extend_from_slice(&1_u64.to_le_bytes());
        out.extend_from_slice(&0_u64.to_le_bytes());
        out.extend_from_slice(&4_u64.to_le_bytes());
        out.extend_from_slice(b"blk0");
        out.extend_from_slice(&1_u32.to_le_bytes());
        out.extend_from_slice(&elements.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u64.to_le_bytes());
        out
    }

    /// A model above the limit is refused from its header alone, before
    /// llama.cpp starts; a model at the limit passes the check.
    #[test]
    fn a_model_above_the_limit_is_refused_before_llama_reads_it() {
        let tmp = tempfile::tempdir().unwrap();
        let big = tmp.path().join("big.gguf");
        std::fs::write(&big, header(MAX_PARAMETERS + 1)).unwrap();
        let refused = Judge::load(&big);
        assert!(
            matches!(&refused, Err(JudgeError::TooLarge { parameters, .. }) if *parameters == MAX_PARAMETERS + 1),
            "{refused:?}"
        );
        assert!(refused
            .unwrap_err()
            .to_string()
            .contains("has 3.5 billion parameters; the limit is 3.5 billion"));
        let fits = tmp.path().join("fits.gguf");
        std::fs::write(&fits, header(MAX_PARAMETERS)).unwrap();
        assert_eq!(check_model(&fits).unwrap().parameters, MAX_PARAMETERS);
    }

    #[test]
    fn a_missing_file_a_directory_or_another_format_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(matches!(
            check_model(&tmp.path().join("none.gguf")),
            Err(JudgeError::Open { .. })
        ));
        assert!(matches!(
            check_model(tmp.path()),
            Err(JudgeError::Open { .. })
        ));
        let text = tmp.path().join("model.gguf");
        std::fs::write(&text, "not a model").unwrap();
        assert!(matches!(
            check_model(&text),
            Err(JudgeError::Header {
                source: GgufError::NotGguf,
                ..
            })
        ));
    }

    /// A valid header with no real model passes the check, and llama.cpp
    /// refuses it with an error, not a crash.
    #[test]
    fn llama_refuses_a_header_with_no_model_with_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let empty = tmp.path().join("empty.gguf");
        std::fs::write(&empty, header(16)).unwrap();
        assert!(matches!(Judge::load(&empty), Err(JudgeError::Load { .. })));
    }

    /// A real model loads. The test needs a GGUF file of at most 3B
    /// parameters in `PENT_TEST_JUDGE_MODEL`, so it does not run by default.
    #[test]
    #[ignore = "needs a GGUF model in PENT_TEST_JUDGE_MODEL"]
    fn a_real_model_loads() {
        let path = PathBuf::from(std::env::var_os("PENT_TEST_JUDGE_MODEL").unwrap());
        let judge = Judge::load(&path).unwrap();
        assert!(judge.summary().parameters > 0);
        assert_eq!(judge.path(), path);
    }
}
