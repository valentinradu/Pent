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
    all_ok &= check_advisor_settings().await;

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

/// Check the settings of the advisor, its protected paths and its server.
/// Return false when the settings or the server are not valid.
async fn check_advisor_settings() -> bool {
    // The advisor: the settings, the key file, and the list of models of the
    // server. A server that does not answer is only a warning: pentd then
    // sends each question to the human.
    match crate::advisor::settings() {
        Ok(settings) => {
            // The protected paths are in the pent class also with no server
            // or with a bad key file: their warnings come first.
            let home = dirs::home_dir();
            let areas = pent_sandbox::default_fuse_areas(home.as_deref());
            for line in protect_warnings(&settings, home.as_deref(), &areas) {
                ui::warn(line);
            }
            match crate::advisor::server::from_settings(&settings) {
                Ok(None) => {
                    ui::status("advisor", "none (no [advisor] server in pent.toml)");
                    true
                }
                Ok(Some(advisor)) => {
                    check_advisor(&settings, advisor).await;
                    true
                }
                Err(e) => {
                    ui::error(e.to_string());
                    false
                }
            }
        }
        Err(e) => {
            ui::error(format!("advisor: {e}"));
            false
        }
    }
}

/// The warnings for `[advisor] protect`, for the home directory `home` and the
/// FUSE areas `areas`:
///
/// - no path at all, when a server is set: pent cannot find the model files
///   by itself;
/// - a relative path, or a path that is `/`, the home directory or a parent
///   of it ([`crate::daemon::classes::hides_home`]): pent drops it;
/// - a path that does not exist;
/// - a path outside each FUSE area: it is in the base, so each sandbox can
///   read it (but none can change it).
fn protect_warnings(
    settings: &pent_settings::AdvisorSettings,
    home: Option<&std::path::Path>,
    areas: &[std::path::PathBuf],
) -> Vec<String> {
    if settings.protect.is_empty() {
        // With no server, an empty list is no fault.
        return settings
            .server
            .iter()
            .map(|_| {
                "advisor: no path in [advisor] protect; name the model files and the \
                 configuration of the server, so that no sandboxed program can change them"
                    .to_string()
            })
            .collect();
    }
    let mut lines = Vec::new();
    for path in settings.protect_paths(home) {
        let shown = pent_rules::safe(&path.to_string_lossy()).into_owned();
        let wide = path == std::path::Path::new("/")
            || home.is_some_and(|h| crate::daemon::classes::hides_home(&path, h));
        if !path.is_absolute() {
            lines.push(format!(
                "advisor: the protected path {shown} is not absolute; pent drops it"
            ));
        } else if wide {
            lines.push(format!(
                "advisor: the protected path {shown} would hide the whole home directory; pent drops it"
            ));
        } else if !path.exists() {
            lines.push(format!(
                "advisor: the protected path {shown} does not exist"
            ));
        } else if !areas.iter().any(|a| path.starts_with(a)) {
            lines.push(format!(
                "advisor: the protected path {shown} is in the base: each sandbox can read it, \
                 but none can change it"
            ));
        }
    }
    lines
}

/// Ask the server of the advisor for its models, and say if the model of the
/// settings is on the list.
async fn check_advisor(
    settings: &pent_settings::AdvisorSettings,
    advisor: crate::advisor::server::ServerAdvisor,
) {
    let models = tokio::task::spawn_blocking(move || advisor.models()).await;
    match models {
        Ok(Ok(models)) => match advisor_line(settings, &models) {
            (true, line) => ui::ok(line),
            (false, line) => ui::warn(line),
        },
        Ok(Err(e)) => ui::warn(format!("advisor: {e}; the human answers each question")),
        Err(e) => ui::warn(format!("advisor: the check failed: {e}")),
    }
}

/// The line of `pent check` for the list `models` of the server, and true
/// when the model of the settings is on it (or the settings name none).
/// The names are compared as the server sends them, and shown only through
/// `pent_rules::safe`.
fn advisor_line(settings: &pent_settings::AdvisorSettings, models: &[String]) -> (bool, String) {
    let server = settings.server.as_ref().map_or("", |s| s.url());
    let list = models
        .iter()
        .map(|m| pent_rules::safe(m).into_owned())
        .collect::<Vec<_>>()
        .join(", ");
    match &settings.model {
        Some(model) => {
            let shown = pent_rules::safe(model.as_str());
            if models.iter().any(|m| m == model.as_str()) {
                (true, format!("advisor {shown} on {server} (it advises; the human decides)"))
            } else {
                (
                    false,
                    format!("advisor: the server {server} does not list the model {shown}; it lists: {list}"),
                )
            }
        }
        None => (
            true,
            format!("advisor on {server} (it advises; the human decides), with the model of the server: {list}"),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // a test fails on a value that it must not get
mod tests {
    use super::*;

    /// `pent check` warns about an empty list of protected paths, and about
    /// a path with no effect or too wide.
    #[test]
    fn the_protected_paths_of_the_advisor_get_warnings() {
        let tmp = tempfile::tempdir().unwrap();
        let advisor = |toml: &str| pent_settings::PentConfig::parse(toml).unwrap().advisor;
        let none = protect_warnings(
            &advisor("[advisor]\nserver = \"http://127.0.0.1:8012\"\n"),
            None,
            &[],
        );
        assert!(
            matches!(&none[..], [w] if w.contains("no path in [advisor] protect")),
            "{none:?}"
        );
        // With no server, an empty list is no fault, but a bad path is.
        assert!(protect_warnings(&advisor("[advisor]\n"), None, &[]).is_empty());
        let alone = protect_warnings(&advisor("[advisor]\nprotect = [\"rel\"]\n"), None, &[]);
        assert!(
            matches!(&alone[..], [w] if w.contains("is not absolute")),
            "{alone:?}"
        );
        let home = tmp.path().join("home");
        let models = home.join("models");
        std::fs::create_dir_all(&models).unwrap();
        let base = tmp.path().join("etc");
        std::fs::create_dir(&base).unwrap();
        let toml = format!(
            "[advisor]\nprotect = [\"rel\", \"/\", {:?}, {:?}, {:?}, \"~/models\", {:?}]\n",
            home.display().to_string(),
            tmp.path().display().to_string(),
            tmp.path().join("none").display().to_string(),
            base.display().to_string()
        );
        let areas = [home.clone()];
        let lines = protect_warnings(&advisor(&toml), Some(&home), &areas);
        assert_eq!(lines.len(), 6, "{lines:?}");
        assert!(lines[0].contains("is not absolute"), "{lines:?}");
        for wide in &lines[1..4] {
            assert!(
                wide.contains("would hide the whole home directory"),
                "{lines:?}"
            );
        }
        assert!(lines[4].contains("does not exist"), "{lines:?}");
        assert!(lines[5].contains("is in the base"), "{lines:?}");
    }

    /// The model of the settings matches the name that the server sends,
    /// and the line shows each name of the server only through `safe`.
    #[test]
    fn the_advisor_line_compares_the_names_as_the_server_sends_them() {
        let settings = pent_settings::PentConfig::parse(
            "[advisor]\nserver = \"http://127.0.0.1:8012\"\nmodel = \"qwen\"\n",
        )
        .unwrap()
        .advisor;
        let (ok, line) = advisor_line(&settings, &["qw\u{200b}en".to_string(), "qwen".to_string()]);
        assert!(ok, "{line}");
        let (ok, line) = advisor_line(&settings, &["qw\u{200b}en".to_string()]);
        assert!(!ok, "the names are compared as they are: {line}");
        assert!(!line.contains('\u{200b}'), "{line}");
        let (ok, line) = advisor_line(&settings, &["other\u{1b}[2J".to_string()]);
        assert!(!ok);
        assert!(!line.contains('\u{1b}'), "{line}");
    }
}
