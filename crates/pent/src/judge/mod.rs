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

pub(crate) mod advice;

use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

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
        grouped(*parameters),
        grouped(MAX_PARAMETERS)
    )]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The count of the parameters.
        parameters: u64,
    },
    /// The model is split into more than one file. llama.cpp would load
    /// each file, and pent checks only one.
    #[error(
        "the judge model {path} is split into {splits} files; pent takes a model in one file \
         (merge it with llama-gguf-split --merge)"
    )]
    Split {
        /// The first file.
        path: PathBuf,
        /// The number of files.
        splits: u64,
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
    /// The inference failed, or the answer did not fit the grammar.
    #[error("the judge cannot answer: {0}")]
    Infer(String),
}

/// A count of parameters as text, to one decimal: `3.2 billion`.
pub(crate) fn billions(parameters: u64) -> String {
    let tenths = parameters / 100_000_000;
    format!("{}.{} billion", tenths / 10, tenths % 10)
}

/// A count with a comma for each group of three digits: `3,500,000,000`.
fn grouped(count: u64) -> String {
    let digits = count.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && digits.len().saturating_sub(i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Open the model at `path` and check it without llama.cpp: a regular file
/// in one piece, with a valid GGUF header and at most [`MAX_PARAMETERS`]
/// parameters. The open does not block on a FIFO or a device
/// (`O_NONBLOCK`), and the check reads the open file, so the caller can
/// give llama.cpp the same file.
fn open_model(path: &Path) -> Result<(std::fs::File, GgufSummary), JudgeError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let open = |source| JudgeError::Open {
        path: path.to_path_buf(),
        source,
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(open)?;
    let meta = file.metadata().map_err(open)?;
    if !meta.is_file() {
        return Err(open(std::io::Error::other("not a regular file")));
    }
    let summary = pent_profile::gguf::read_summary(&file).map_err(|source| JudgeError::Header {
        path: path.to_path_buf(),
        source,
    })?;
    if summary.splits != 1 {
        return Err(JudgeError::Split {
            path: path.to_path_buf(),
            splits: summary.splits,
        });
    }
    if summary.parameters > MAX_PARAMETERS {
        return Err(JudgeError::TooLarge {
            path: path.to_path_buf(),
            parameters: summary.parameters,
        });
    }
    Ok((file, summary))
}

/// Check the model at `path` without llama.cpp (see [`Judge::load`]).
///
/// # Errors
/// Returns `JudgeError::Open`, `JudgeError::Header`, `JudgeError::Split`
/// or `JudgeError::TooLarge`.
pub(crate) fn check_model(path: &Path) -> Result<GgufSummary, JudgeError> {
    open_model(path).map(|(_, summary)| summary)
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

/// Load the judge of the global settings in a thread of its own, for
/// pentd, and give it to `hub` when it is loaded: pentd answers at once,
/// and its exit does not wait for a long load. A panic in the load gives
/// an error in the log, and pentd runs without a judge.
pub(crate) fn load_in_background(hub: Arc<crate::daemon::hub::Hub>) {
    // The hub asks the judge in tasks of the runtime of pentd.
    let runtime = tokio::runtime::Handle::current();
    let spawned = std::thread::Builder::new()
        .name("pentd-judge".to_string())
        .spawn(move || match std::panic::catch_unwind(load_configured) {
            Ok(Some((judge, mode))) => {
                let _inside = runtime.enter();
                hub.set_judge(crate::daemon::hub::JudgeHandle {
                    advisor: Arc::new(judge),
                    mode,
                });
            }
            Ok(None) => {}
            Err(_) => tracing::error!("the load of the judge panicked; pentd runs without a judge"),
        });
    if let Err(e) = spawned {
        tracing::error!("pentd cannot start the load of the judge: {e}; it runs without a judge");
    }
}

/// Load the judge of the global settings, for pentd. Without a model there
/// is no judge. A model that pent refuses, or that llama.cpp cannot load,
/// gives an error in the log, and pentd runs without a judge: the
/// questions then go to the human.
pub(crate) fn load_configured() -> Option<(Judge, pent_settings::JudgeMode)> {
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
                "the judge is {} ({} parameters, mode {})",
                judge.path().display(),
                billions(judge.summary().parameters),
                settings.mode().name()
            );
            Some((judge, settings.mode()))
        }
        Err(e) => {
            tracing::error!("{e}; pentd runs without a judge");
            None
        }
    }
}

/// A judge that answers a case: the model, or a fake one in the tests of
/// the hub.
pub(crate) trait Advisor: Send + Sync {
    /// See [`Judge::advise`].
    ///
    /// # Errors
    /// Returns `JudgeError::Infer` when no answer fits.
    fn advise(
        &self,
        case: &advice::Case<'_>,
        mode: pent_settings::JudgeMode,
    ) -> Result<advice::Answer, JudgeError>;
}

impl Advisor for Judge {
    fn advise(
        &self,
        case: &advice::Case<'_>,
        mode: pent_settings::JudgeMode,
    ) -> Result<advice::Answer, JudgeError> {
        Judge::advise(self, case, mode)
    }
}

/// A loaded judge model.
pub(crate) struct Judge {
    /// The model.
    model: LlamaModel,
    path: PathBuf,
    summary: GgufSummary,
    /// One inference at a time.
    busy: std::sync::Mutex<()>,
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
        let (file, summary) = open_model(path)?;
        let backend = backend()?;
        // llama.cpp opens the file that pent checked, through its open
        // descriptor: a change of the path after the check (a link, a
        // download that goes on) cannot give it another file.
        let checked = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        let model = LlamaModel::load_from_file(backend, &checked, &LlamaModelParams::default())
            .map_err(|e| JudgeError::Load {
                path: path.to_path_buf(),
                reason: e.to_string(),
            })?;
        drop(file);
        Ok(Self {
            model,
            path: path.to_path_buf(),
            summary,
            busy: std::sync::Mutex::new(()),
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
            .contains("has 3,500,000,001 parameters; the limit is 3,500,000,000"));
        let fits = tmp.path().join("fits.gguf");
        std::fs::write(&fits, header(MAX_PARAMETERS)).unwrap();
        assert_eq!(check_model(&fits).unwrap().parameters, MAX_PARAMETERS);
    }

    /// A split model is refused: llama.cpp would load each file, and the
    /// limit counts only the first one.
    #[test]
    fn a_split_model_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut bytes = b"GGUF".to_vec();
        bytes.extend_from_slice(&3_u32.to_le_bytes());
        bytes.extend_from_slice(&0_u64.to_le_bytes());
        bytes.extend_from_slice(&1_u64.to_le_bytes());
        bytes.extend_from_slice(&11_u64.to_le_bytes());
        bytes.extend_from_slice(b"split.count");
        bytes.extend_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&20_u16.to_le_bytes());
        let split = tmp.path().join("model-00001-of-00020.gguf");
        std::fs::write(&split, bytes).unwrap();
        assert!(matches!(
            Judge::load(&split),
            Err(JudgeError::Split { splits: 20, .. })
        ));
    }

    /// A FIFO is no model, and the check does not wait for a writer.
    #[test]
    fn a_fifo_is_refused_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("model.gguf");
        let name = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `name` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(matches!(check_model(&fifo), Err(JudgeError::Open { .. })));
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
    /// parameters in `PENT_TEST_JUDGE_MODEL`; CI downloads one (see
    /// `.github/workflows/ci.yml`). Without it the test skips, and with
    /// `PENT_REQUIRE_ALL_TESTS` a skip is a failure.
    #[test]
    fn a_real_model_loads() {
        let Some(path) = std::env::var_os("PENT_TEST_JUDGE_MODEL").map(PathBuf::from) else {
            let reason = "no GGUF model in PENT_TEST_JUDGE_MODEL";
            assert!(
                std::env::var_os("PENT_REQUIRE_ALL_TESTS").is_none(),
                "the test does not run, and PENT_REQUIRE_ALL_TESTS is set: {reason}"
            );
            eprintln!("skip: {reason}");
            return;
        };
        let judge = Judge::load(&path).unwrap();
        assert!(judge.summary().parameters > 0);
        assert_eq!(judge.path(), path);
    }
}
