use std::path::PathBuf;

use pent_proxy::{ProxyConfig, ProxyServer};
use pent_sandbox::check_availability;
use pent_settings::{ConfigLoader, ProfileStore};

use crate::error::CliError;
use crate::ui;

pub(crate) async fn check(cwd: PathBuf) -> Result<(), CliError> {
    let mut all_ok = true;

    // 1. Platform info
    ui::status(
        "platform",
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
    );

    // 2. Sandbox availability
    match check_availability() {
        Ok(()) => ui::ok("sandbox"),
        Err(e) => {
            ui::error(format!("sandbox: {e}"));
            all_ok = false;
        }
    }

    // The sandbox, the network containment and watch mode need unprivileged
    // user namespaces.
    match pent_sandbox::check_user_namespaces() {
        Ok(()) => ui::ok("user namespaces"),
        Err(e) => {
            ui::error(format!("user namespaces: {e}"));
            all_ok = false;
        }
    }

    // The PID namespace and the private `/proc` go together, and a container
    // does not give them. Their absence is not a failure of the check: the
    // file rules and the network rules hold without them.
    match pent_sandbox::proc_isolation() {
        pent_sandbox::ProcIsolation::Private => {
            ui::ok("pid namespace and private /proc");
            ui::status("processes", "the command sees only its own processes");
        }
        isolation @ pent_sandbox::ProcIsolation::Shared(_) => {
            for line in isolation.warning_lines() {
                ui::warn(line);
            }
        }
    }

    // 3. Proxy smoke-test
    let proxy_config = ProxyConfig::default();
    match ProxyServer::new(proxy_config) {
        Ok(server) => match server.start().await {
            Ok(handle) => match handle.shutdown().await {
                Ok(()) => ui::ok("proxy"),
                Err(e) => {
                    ui::error(format!("proxy shutdown: {e}"));
                    all_ok = false;
                }
            },
            Err(e) => {
                ui::error(format!("proxy start: {e}"));
                all_ok = false;
            }
        },
        Err(e) => {
            ui::error(format!("proxy init: {e}"));
            all_ok = false;
        }
    }

    // 4. Config and profile paths
    match ConfigLoader::global_config_path(pent_settings::PentDirs::from_env().as_ref()) {
        Some(path) => {
            let found = if path.exists() { "found" } else { "not found" };
            ui::status("global", format!("{} ({found})", path.display()));
        }
        None => ui::status("global", "n/a (home directory not available)"),
    }
    match ProfileStore::open_default() {
        Ok(store) => {
            ui::status("profiles", store.dirs().config.join("profiles").display());
            ui::status("state", store.dirs().state.display());
        }
        Err(e) => {
            ui::error(format!("profiles: {e}"));
            all_ok = false;
        }
    }

    match ConfigLoader::load(&cwd, pent_settings::PentDirs::from_env().as_ref()) {
        Ok(_) => ui::ok("config"),
        Err(e) => {
            ui::error(format!("config: {e}"));
            all_ok = false;
        }
    }

    // The judge: the settings, the key file, and the list of models of the
    // server. A server that does not answer is only a warning: pentd then
    // sends each question to the human.
    match crate::judge::settings() {
        Ok(settings) => match crate::judge::server::from_settings(&settings) {
            Ok(None) => ui::status("judge", "none (no [judge] server in pent.toml)"),
            Ok(Some(judge)) => {
                if settings.mode.is_some() {
                    ui::warn(
                        "judge: `mode` has no effect now; remove it from [judge] in pent.toml",
                    );
                }
                check_judge(&settings, judge).await;
            }
            Err(e) => {
                ui::error(e.to_string());
                all_ok = false;
            }
        },
        Err(e) => {
            ui::error(format!("judge: {e}"));
            all_ok = false;
        }
    }

    if !all_ok {
        return Err(CliError::Other("one or more checks failed".to_string()));
    }

    Ok(())
}

/// Ask the server of the judge for its models, and say if the model of the
/// settings is on the list.
async fn check_judge(
    settings: &pent_settings::JudgeSettings,
    judge: crate::judge::server::ServerJudge,
) {
    let models = tokio::task::spawn_blocking(move || judge.models()).await;
    match models {
        Ok(Ok(models)) => match judge_line(settings, &models) {
            (true, line) => ui::ok(line),
            (false, line) => ui::warn(line),
        },
        Ok(Err(e)) => ui::warn(format!("judge: {e}; the human answers each question")),
        Err(e) => ui::warn(format!("judge: the check failed: {e}")),
    }
}

/// The line of `pent check` for the list `models` of the server, and true
/// when the model of the settings is on it (or the settings name none).
/// The names are compared as the server sends them, and shown only through
/// `pent_profile::safe`.
fn judge_line(settings: &pent_settings::JudgeSettings, models: &[String]) -> (bool, String) {
    let server = settings.server.as_ref().map_or("", |s| s.url());
    let list = models
        .iter()
        .map(|m| pent_profile::safe(m).into_owned())
        .collect::<Vec<_>>()
        .join(", ");
    match &settings.model {
        Some(model) => {
            let shown = pent_profile::safe(model.as_str());
            if models.iter().any(|m| m == model.as_str()) {
                (true, format!("judge {shown} on {server} (it advises; the human decides)"))
            } else {
                (
                    false,
                    format!("judge: the server {server} does not list the model {shown}; it lists: {list}"),
                )
            }
        }
        None => (
            true,
            format!("judge on {server} (it advises; the human decides), with the model of the server: {list}"),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
    use super::*;

    /// The model of the settings matches the name that the server sends,
    /// also with a format character in it, and the line shows each name
    /// only through `safe`.
    #[test]
    fn the_judge_line_compares_the_names_as_the_server_sends_them() {
        let settings = pent_settings::PentConfig::parse(
            "[judge]\nserver = \"http://127.0.0.1:8012\"\nmodel = \"qw\\u200ben\"\n",
        )
        .unwrap()
        .judge;
        let (ok, line) = judge_line(&settings, &["qw\u{200b}en".to_string()]);
        assert!(ok, "{line}");
        assert!(!line.contains('\u{200b}'), "{line}");
        let (ok, line) = judge_line(&settings, &["other\u{1b}[2J".to_string()]);
        assert!(!ok);
        assert!(!line.contains('\u{1b}'), "{line}");
    }
}
