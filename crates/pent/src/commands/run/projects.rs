//! The project layers of a run: the `.pent.toml` of the workspace and of
//! each parent folder below the home directory (`docs/design/pent.md`,
//! section 12). A layer applies only with a valid signature of a trusted
//! key. Else the run uses the last signed copy of the folder, and with no
//! copy it ignores the file. A program in the sandbox can write the file,
//! so a change, a removal or a file that is not valid never removes a
//! signed restriction and never stops a run.

use std::path::Path;

use pent_rules::{project_policy, safe, Layer, LayerSource, RuleKey, RulePath, PROJECT_FILE};
use pent_settings::sign::{self, SignDirs, Trust};

use crate::error::CliError;
use crate::ui;

/// The text of the place of `dir`, for a message.
fn place(dir: &Path) -> String {
    safe(&dir.join(PROJECT_FILE).display().to_string()).into_owned()
}

/// The project layers of a run of `key` in `workspace`.
///
/// # Errors
/// Returns an error when a file of pent (the allowed signers, the state of
/// the projects) cannot be read or written.
pub(super) fn project_layers(
    key: &RuleKey,
    workspace: Option<&RulePath>,
) -> Result<Vec<Layer>, CliError> {
    let (Some(workspace), Some(dirs)) = (workspace, pent_settings::PentDirs::from_env()) else {
        return Ok(Vec::new());
    };
    let home = dirs::home_dir();
    let sign_dirs = SignDirs::new(&dirs);
    let mut layers = Vec::new();
    for dir in pent_settings::project_dirs(workspace.as_path(), home.as_deref()) {
        let text = match pent_settings::load_project_policy(&dir, home.as_deref()) {
            Ok(Some(policy)) => match sign::check_project(&sign_dirs, &dir, &policy.text)? {
                Trust::Signed { signer, .. } => {
                    ui::status(
                        "project",
                        format!("{} (signed by {})", place(&dir), safe(&signer)),
                    );
                    layers.push(layer(key, &dir, policy.body));
                    continue;
                }
                Trust::Copy { problem, verified } => Some((problem, verified)),
                Trust::Unsigned { problem } => {
                    ui::warn(format!(
                        "pent ignores {}: {problem}; run `pent policy sign {}`",
                        place(&dir),
                        safe(&dir.display().to_string())
                    ));
                    continue;
                }
            },
            Ok(None) => sign_dirs
                .state
                .load(&dir)?
                .map(|v| ("the file is missing".to_string(), v)),
            Err(e) => sign_dirs.state.load(&dir)?.map(|v| (e.to_string(), v)),
        };
        let Some((problem, verified)) = text else {
            continue;
        };
        let Ok(body) = project_policy(&verified.text, &dir, home.as_deref()) else {
            ui::warn(format!(
                "pent cannot read the last signed copy of {}; run `pent policy sign`",
                place(&dir)
            ));
            continue;
        };
        ui::warn(format!(
            "{} has no valid signature ({}); pent uses its last signed copy",
            place(&dir),
            safe(&problem)
        ));
        layers.push(layer(key, &dir, body));
    }
    Ok(layers)
}

/// The project layer of `dir` with the rules `body`.
fn layer(key: &RuleKey, dir: &Path, body: pent_rules::PolicyBody) -> Layer {
    Layer {
        source: LayerSource::Project(dir.to_path_buf()),
        set: body.into_set(key.clone()),
    }
}
