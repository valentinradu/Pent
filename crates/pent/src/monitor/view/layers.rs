//! The layers of the policy of a session, as one line: `global (files:
//! ask) · /p/app/.pent.toml (signed by me at ...; network: only a.com)`.

use pent_rules::{safe, LayerInfo, LayerName, SessionInfo, Target, Timestamp, PROJECT_FILE};

use crate::commands::answer::time_text;

/// The text of one value of an `only` list.
fn only_value(target: &Target) -> String {
    match target {
        Target::Domain(width) => width.to_string(),
        Target::UnixSocket(path) => path.as_path().display().to_string(),
        Target::Localhost(port) => port.to_string(),
        Target::File { .. } => target.to_string(),
    }
}

/// The text of one layer.
fn layer_text(info: &LayerInfo) -> String {
    let name = match &info.layer {
        LayerName::Global => "global".to_string(),
        LayerName::Project(dir) => dir.as_path().join(PROJECT_FILE).display().to_string(),
    };
    let mut notes = Vec::new();
    match (&info.layer, &info.signed) {
        (LayerName::Global, _) => {}
        (LayerName::Project(_), Some(signed)) => {
            let ms = i64::try_from(signed.time.saturating_mul(1000)).unwrap_or(i64::MAX);
            notes.push(format!(
                "signed by {} at {}",
                signed.signer,
                time_text(Timestamp(ms))
            ));
        }
        (LayerName::Project(_), None) => notes.push("the last signed copy".to_string()),
    }
    for (area, verdict) in &info.defaults {
        notes.push(format!("{}: {}", area.name(), verdict.name()));
    }
    for (area, list) in &info.only {
        let values: Vec<String> = list.iter().map(only_value).collect();
        let values = if values.is_empty() {
            "nothing".to_string()
        } else {
            values.join(", ")
        };
        notes.push(format!("{}: only {values}", area.name()));
    }
    if notes.is_empty() {
        name
    } else {
        format!("{name} ({})", notes.join("; "))
    }
}

/// The layers of `session` as one line, or `None` when the run sent none.
/// The text is escaped.
pub(crate) fn layers_text(session: &SessionInfo) -> Option<String> {
    if session.layers.is_empty() {
        return None;
    }
    let parts: Vec<String> = session.layers.iter().map(layer_text).collect();
    Some(safe(&parts.join(" · ")).into_owned())
}
