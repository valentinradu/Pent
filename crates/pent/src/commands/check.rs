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
            Ok(Some(judge)) => check_judge(&settings, judge).await,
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
    let server = settings.server.as_ref().map_or("", |s| s.url());
    let mode = settings.mode().name();
    let models = tokio::task::spawn_blocking(move || judge.models()).await;
    match (models, &settings.model) {
        (Ok(Ok(models)), Some(model)) if models.iter().any(|m| m == model.as_str()) => {
            ui::ok(format!("judge {model} on {server} (mode {mode})"));
        }
        (Ok(Ok(models)), Some(model)) => ui::warn(format!(
            "judge: the server {server} does not list the model {}; it lists: {}",
            pent_profile::safe(model.as_str()),
            models.join(", ")
        )),
        (Ok(Ok(models)), None) => ui::ok(format!(
            "judge on {server} (mode {mode}), with the model of the server: {}",
            models.join(", ")
        )),
        (Ok(Err(e)), _) => ui::warn(format!("judge: {e}; the human answers each question")),
        (Err(e), _) => ui::warn(format!("judge: the check failed: {e}")),
    }
}
