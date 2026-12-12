use std::path::PathBuf;

use pent_proxy::{ProxyConfig, ProxyServer};
use pent_sandbox::check_availability;
use pent_settings::{ConfigLoader, PentDirs};

use crate::error::CliError;
use crate::ui;

pub(crate) async fn check(cwd: PathBuf) -> Result<(), CliError> {
    // Each check runs, also after a failure: `&=` does not stop early.
    let mut all_ok = check_system();
    all_ok &= check_proxy().await;
    all_ok &= check_paths(&cwd);

    if !all_ok {
        return Err(CliError::Other("one or more checks failed".to_string()));
    }

    Ok(())
}

/// Show the platform, and check the sandbox, the user namespaces and the PID
/// namespace. Return false when a check fails.
fn check_system() -> bool {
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

    // The sandbox and the network containment need unprivileged user
    // namespaces.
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
    all_ok
}

/// Start and stop the proxy one time. Return false when a step fails.
async fn check_proxy() -> bool {
    // 3. Proxy smoke-test
    let proxy_config = ProxyConfig::default();
    match ProxyServer::new(proxy_config) {
        Ok(server) => match server.start().await {
            Ok(handle) => match handle.shutdown().await {
                Ok(()) => {
                    ui::ok("proxy");
                    true
                }
                Err(e) => {
                    ui::error(format!("proxy shutdown: {e}"));
                    false
                }
            },
            Err(e) => {
                ui::error(format!("proxy start: {e}"));
                false
            }
        },
        Err(e) => {
            ui::error(format!("proxy init: {e}"));
            false
        }
    }
}

/// Show the paths of the configuration and of the rules, and load the
/// configuration of `cwd`. Return false when a step fails.
fn check_paths(cwd: &std::path::Path) -> bool {
    let mut all_ok = true;

    // 4. Config and rule paths
    match ConfigLoader::global_config_path(pent_settings::PentDirs::from_env().as_ref()) {
        Some(path) => {
            let found = if path.exists() { "found" } else { "not found" };
            ui::status("global", format!("{} ({found})", path.display()));
        }
        None => ui::status("global", "n/a (home directory not available)"),
    }
    match PentDirs::from_env() {
        Some(dirs) => {
            ui::status("rules", dirs.rules_dir().display());
            ui::status("profiles", dirs.profiles_dir().display());
            ui::status("state", dirs.state.display());
        }
        None => {
            ui::error(format!("rules: {}", pent_settings::StoreError::NoHome));
            all_ok = false;
        }
    }

    match ConfigLoader::load(cwd, pent_settings::PentDirs::from_env().as_ref()) {
        Ok(_) => ui::ok("config"),
        Err(e) => {
            ui::error(format!("config: {e}"));
            all_ok = false;
        }
    }
    all_ok
}
