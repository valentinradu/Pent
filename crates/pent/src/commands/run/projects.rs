//! The project layers of a run: the `.pent.toml` of the workspace and of
//! each parent folder below the home directory (`docs/design/pent.md`,
//! section 12). A layer applies only with a valid signature of a trusted
//! key.
//!
//! A file with no valid signature makes the run wait at its start: pentd
//! asks the human in `pent monitor`, who signs the file or declines it.
//! With `--policy=verified`, with no pentd, and after a decline, the run
//! uses the last signed copy of the folder, and with no copy it ignores
//! the file. A program in the sandbox can write the file, so a change, a
//! removal or a file that is not valid never removes a signed restriction
//! and never stops a run.

use std::path::Path;

use pent_rules::{
    project_policy, safe, Layer, LayerSource, PolicyAsk, PolicyBody, PolicyChoice, RuleKey,
    RulePath, PROJECT_FILE,
};
use pent_settings::sign::{self, SignDirs, Trust, Verified};

use crate::cli::PolicyModeArg;
use crate::daemon::client::Session;
use crate::error::CliError;
use crate::ui;

/// The text of the place of `dir`, for a message.
fn place(dir: &Path) -> String {
    safe(&dir.join(PROJECT_FILE).display().to_string()).into_owned()
}

/// How the run gets an answer for a file with no valid signature.
pub(super) struct Approval<'a> {
    /// The mode of `--policy`.
    pub(super) mode: PolicyModeArg,
    /// The hold on pentd, or `None`.
    pub(super) session: Option<&'a Session>,
}

/// The project layers of a run of `key` in `workspace`.
///
/// # Errors
/// Returns an error when a file of pent (the allowed signers, the state of
/// the projects) cannot be read or written.
pub(super) async fn project_layers(
    key: &RuleKey,
    workspace: Option<&RulePath>,
    approval: &Approval<'_>,
) -> Result<Vec<Layer>, CliError> {
    let (Some(workspace), Some(dirs)) = (workspace, pent_settings::PentDirs::from_env()) else {
        return Ok(Vec::new());
    };
    let home = dirs::home_dir();
    let sign_dirs = SignDirs::new(&dirs);
    let mut layers = Vec::new();
    for dir in pent_settings::project_dirs(workspace.as_path(), home.as_deref()) {
        let fallback = match pent_settings::load_project_policy(&dir, home.as_deref()) {
            Ok(Some(policy)) => {
                let (problem, verified) = match sign::check_project(&sign_dirs, &dir, &policy.text)?
                {
                    Trust::Signed { signer, .. } => {
                        signed(&dir, &signer);
                        layers.push(layer(key, &dir, policy.body));
                        continue;
                    }
                    Trust::Copy { problem, verified } => (problem, Some(verified)),
                    Trust::Unsigned { problem } => (problem, None),
                };
                let ask = PolicyAsk {
                    folder: match RulePath::new(dir.clone()) {
                        Ok(folder) => folder,
                        Err(_) => {
                            layers.extend(copy_layer(
                                key,
                                &dir,
                                &problem,
                                verified,
                                home.as_deref(),
                            ));
                            continue;
                        }
                    },
                    text: policy.text.clone(),
                    verified: verified.as_ref().map(|v| v.text.clone()),
                    problem: problem.clone(),
                };
                if ask_human(approval, &dir, ask).await == Some(PolicyChoice::Signed) {
                    if let Trust::Signed { signer, .. } =
                        sign::check_project(&sign_dirs, &dir, &policy.text)?
                    {
                        signed(&dir, &signer);
                        layers.push(layer(key, &dir, policy.body));
                        continue;
                    }
                }
                // A decline, or a signature that is not valid after all:
                // the state can hold a newer copy now.
                let verified = sign_dirs.state.load(&dir)?.or(verified);
                Some((problem, verified))
            }
            Ok(None) => sign_dirs
                .state
                .load(&dir)?
                .map(|v| ("the file is missing".to_string(), Some(v))),
            Err(e) => sign_dirs
                .state
                .load(&dir)?
                .map(|v| (e.to_string(), Some(v))),
        };
        if let Some((problem, verified)) = fallback {
            layers.extend(copy_layer(key, &dir, &problem, verified, home.as_deref()));
        }
    }
    Ok(layers)
}

/// Tell the user that the policy of `dir` is signed.
fn signed(dir: &Path, signer: &str) {
    ui::status(
        "project",
        format!("{} (signed by {})", place(dir), safe(signer)),
    );
}

/// Ask the human about the policy `ask` of `dir` through pentd, and wait
/// for the choice. `None` with `--policy=verified` or with no pentd.
async fn ask_human(approval: &Approval<'_>, dir: &Path, ask: PolicyAsk) -> Option<PolicyChoice> {
    if approval.mode == PolicyModeArg::Verified {
        return None;
    }
    let session = approval.session?;
    ui::status(
        "project",
        format!(
            "{} has no valid signature ({}); the run waits for an answer in \
             `pent monitor` (or run with --policy=verified)",
            place(dir),
            safe(&ask.problem)
        ),
    );
    session.ask_policy(ask).await
}

/// The layer of the last signed copy of `dir`, with a warning, or `None`
/// with a warning when pent has no copy or cannot read it.
fn copy_layer(
    key: &RuleKey,
    dir: &Path,
    problem: &str,
    verified: Option<Verified>,
    home: Option<&Path>,
) -> Option<Layer> {
    let Some(verified) = verified else {
        ui::warn(format!(
            "pent ignores {}: {}; run `pent policy sign {}`",
            place(dir),
            safe(problem),
            safe(&dir.display().to_string())
        ));
        return None;
    };
    let Ok(body) = project_policy(&verified.text, dir, home) else {
        ui::warn(format!(
            "pent cannot read the last signed copy of {}; run `pent policy sign`",
            place(dir)
        ));
        return None;
    };
    ui::warn(format!(
        "{} has no valid signature ({}); pent uses its last signed copy",
        place(dir),
        safe(problem)
    ));
    Some(layer(key, dir, body))
}

/// The project layer of `dir` with the rules `body`.
fn layer(key: &RuleKey, dir: &Path, body: PolicyBody) -> Layer {
    Layer {
        source: LayerSource::Project(dir.to_path_buf()),
        set: body.into_set(key.clone()),
    }
}
