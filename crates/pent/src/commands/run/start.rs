//! The start of `pent run`: the key, the workspace, the rules, the
//! settings, the environment, the classes, the chain of deciders, the hold
//! on pentd and `agent.sock`.

use std::collections::HashMap;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pent_rules::{RuleKey, RuleSet};
use pent_sandbox::build_env;
use pent_settings::{ConfigLoader, RuleStore};

use crate::cli::RunArgs;
use crate::commands::decide::{flag_warnings, Decider, FlagLists, Grants};
use crate::error::CliError;
use crate::ui;

/// The parts of a run that `pent run` makes before the static layers.
pub(super) struct Start {
    /// The canonical workspace of `-w`.
    pub(super) workspace: Option<PathBuf>,
    /// The settings of `pent.toml`.
    pub(super) settings: pent_settings::PentConfig,
    /// The environment of the program.
    pub(super) env_map: HashMap<String, String>,
    /// The home directory of the environment of the program.
    pub(super) run_home: Option<PathBuf>,
    /// The grants of the rules for the static layers.
    pub(super) grants: Grants,
    /// The ports of `--localhost` that the sandbox can open.
    pub(super) flag_ports: Vec<NonZeroU16>,
    /// The chain of deciders of the run.
    pub(super) decider: Arc<Decider>,
    /// The server of `agent.sock`, or `None`.
    pub(super) agent: Option<crate::agent::AgentServer>,
}

/// Read the rules and the settings of the run, and make the chain of
/// deciders, the hold on pentd and the server of `agent.sock`.
///
/// # Errors
/// Returns an error when the key, the workspace, the rules or the settings
/// are not valid.
pub(super) fn start(args: &RunArgs, cwd: &Path) -> Result<Start, CliError> {
    let key = run_key(args.key.as_deref(), &args.command)?;
    if let Some(warning) = generic_key_warning(&key, args.key.as_deref()) {
        ui::warn(warning);
    }
    let workspace = args
        .workspace
        .as_deref()
        .map(|dir| resolve_workspace(dir, cwd))
        .transpose()?;
    // The context of the rules (design, section 12).
    let rule_workspace = workspace_of_run(workspace.as_deref(), cwd);
    let (rules, profiles) = crate::commands::rules::run_rules(
        &RuleStore::open_default()?,
        &RuleStore::open_profiles()?,
        &key,
        rule_workspace.as_ref(),
    )?;
    let rules =
        crate::commands::rules::global_layer(rules, &global_policy()?, rule_workspace.as_ref());
    for (profile, count) in profiles {
        ui::status(
            "profile",
            format!("{profile}: {}", crate::commands::rules::count_text(count)),
        );
    }
    let settings = ConfigLoader::load(cwd, pent_settings::PentDirs::from_env().as_ref())?;
    let mut env_map = build_run_env(&args.env);
    // The home directory of the environment of the program: the FUSE area,
    // the classes and the questions in pentd use it.
    let run_home = pent_settings::child_home(env_map.get("HOME").map(String::as_str), cwd);
    // After the settings and the rules: a run that fails on them starts no
    // pentd.
    let classes = run_classes(dirs::home_dir().as_deref(), run_home.as_deref());
    if let Some(text) = no_classes_warning(classes.is_some(), args.no_sandbox) {
        ui::warn(text);
    }
    let flag_ports = args.localhost.clone();
    // The flag layer takes the workspace as the user wrote it, and the
    // canonical form too (see `FlagLists::rules`).
    let written_workspace = args
        .workspace
        .as_deref()
        .map(|dir| pent_settings::expand_and_join(dir, cwd));
    let projects = project_layers(&key, rule_workspace.as_ref())?;
    let decider = std::sync::Arc::new(
        make_decider(
            args,
            cwd,
            written_workspace.as_deref(),
            classes,
            rules,
            hold_pentd(
                &key,
                &args.command,
                other_home(dirs::home_dir().as_deref(), run_home.as_deref()),
                rule_workspace.as_ref(),
            ),
        )
        .with_projects(projects),
    );
    let grants = Grants::of(
        decider.policy(),
        crate::commands::decide::GLOBAL,
        decider.classes(),
        crate::commands::decide::PathKind::of,
    );
    // `agent.sock` (design, section 9): the agent reads the refusals of the
    // run, and it can deny or skip a question of the run. Without a sandbox
    // the program reaches pentd anyway, so it gets no socket.
    let agent = if args.no_sandbox {
        None
    } else {
        start_agent(&decider)
    };
    if let Some(agent) = &agent {
        env_map.insert(
            crate::agent::AGENT_SOCK_VAR.to_string(),
            agent.path().to_string_lossy().into_owned(),
        );
    }
    Ok(Start {
        workspace,
        settings,
        env_map,
        run_home,
        grants,
        flag_ports,
        decider,
        agent,
    })
}

/// The key of the run: `--key NAME`, else the file name of the command.
///
/// # Errors
/// Returns an error when the name is not a valid key. The message names
/// `--key`, so the user can give another one.
pub(super) fn run_key(flag: Option<&str>, command: &[String]) -> Result<RuleKey, CliError> {
    let result = match flag {
        Some(name) => name.parse::<RuleKey>(),
        None => {
            let first = command
                .first()
                .ok_or_else(|| CliError::Other("command list is empty".to_string()))?;
            RuleKey::from_command(first)
        }
    };
    result.map_err(|e| CliError::Other(format!("{e}; give a key with --key NAME")))
}

/// The warning for a key that comes from a generic command (a shell or an
/// interpreter), or `None`.
pub(super) fn generic_key_warning(key: &RuleKey, flag: Option<&str>) -> Option<String> {
    let generic = flag.is_none() && key.is_generic();
    generic.then(|| {
        format!(
            "the key \"{key}\" comes from a generic command: all programs that run \
             through {key} share its rules. Give each program its own key with --key NAME"
        )
    })
}

/// Hold pentd for this run, and start it when no pentd runs. The session
/// connects in the background, so the program starts at once.
///
/// A failure does not stop the run: without pentd, the rules still apply
/// (`docs/design/pent.md`, section 2), and each question gets the error of
/// a refusal.
fn hold_pentd(
    key: &RuleKey,
    command: &[String],
    home: Option<&Path>,
    workspace: Option<&pent_rules::RulePath>,
) -> Option<crate::daemon::client::Session> {
    let hold = pent_rules::Hold::Run {
        key: key.clone(),
        command: command.to_vec(),
        home: home.and_then(|h| pent_rules::RulePath::new(h.to_path_buf()).ok()),
        workspace: workspace.cloned(),
    };
    let runtime = pent_settings::RuntimeDir::from_env();
    match crate::daemon::client::Session::connect(&runtime, hold) {
        Ok(handle) => Some(handle),
        Err(e) => {
            tracing::debug!("pent runs without pentd: {e}");
            None
        }
    }
}

/// The workspace of the run for the rules (`docs/design/pent.md`, section
/// 12): the directory of `-w` (`workspace`, resolved), else the root of the
/// git repository above the working directory `cwd`, else `cwd`, with its
/// links resolved. `None` when the path is not a valid rule path.
pub(super) fn workspace_of_run(
    workspace: Option<&Path>,
    cwd: &Path,
) -> Option<pent_rules::RulePath> {
    let base = match workspace {
        Some(dir) => dir.to_path_buf(),
        None => {
            let real = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
            real.ancestors()
                .find(|dir| dir.join(".git").exists())
                .map_or_else(|| real.clone(), Path::to_path_buf)
        }
    };
    pent_rules::RulePath::new(base).ok()
}

/// The canonical path of the workspace of `-w=DIR`. A relative `dir`
/// resolves against `cwd`.
///
/// # Errors
/// `CliError::Workspace` when the path does not exist or is not a
/// directory.
pub(super) fn resolve_workspace(dir: &Path, cwd: &Path) -> Result<PathBuf, CliError> {
    let path = pent_settings::expand_and_join(dir, cwd);
    let fail = |source| CliError::Workspace {
        path: path.clone(),
        source,
    };
    let real = std::fs::canonicalize(&path).map_err(fail)?;
    if !real.is_dir() {
        return Err(fail(std::io::Error::from(
            std::io::ErrorKind::NotADirectory,
        )));
    }
    Ok(real)
}

/// The project layers of a run in `workspace`: the `.pent.toml` of the
/// workspace and of each parent folder below the home directory
/// (`docs/design/pent.md`, section 12). Each can only narrow.
///
/// # Errors
/// Returns an error when a file is not valid: a run does not start with a
/// policy that pent cannot read.
fn project_layers(
    key: &pent_rules::RuleKey,
    workspace: Option<&pent_rules::RulePath>,
) -> Result<Vec<pent_rules::Layer>, CliError> {
    let Some(workspace) = workspace else {
        return Ok(Vec::new());
    };
    let home = dirs::home_dir();
    let mut layers = Vec::new();
    for dir in pent_settings::project_dirs(workspace.as_path(), home.as_deref()) {
        let Some(project) = pent_settings::load_project_policy(&dir, home.as_deref())? else {
            continue;
        };
        ui::status(
            "project",
            format!(
                "{}: {}",
                pent_rules::safe(&dir.join(pent_rules::PROJECT_FILE).display().to_string()),
                crate::commands::rules::count_text(project.body.rules.len())
            ),
        );
        layers.push(pent_rules::Layer {
            source: pent_rules::LayerSource::Project(dir),
            set: project.body.into_set(key.clone()),
        });
    }
    Ok(layers)
}

/// The global policy of the user, or an empty policy when the file is
/// missing or the config directory is not known.
///
/// # Errors
/// Returns an error when the file is not valid: a run does not start with
/// a policy that pent cannot read.
fn global_policy() -> Result<pent_rules::GlobalPolicy, CliError> {
    let Some(dirs) = pent_settings::PentDirs::from_env() else {
        return Ok(pent_rules::GlobalPolicy::default());
    };
    let policy =
        pent_settings::load_global_policy(&dirs.global_policy(), dirs::home_dir().as_deref())?;
    Ok(policy)
}

/// The chain of deciders of the run: the flags (with the workspace of
/// `-w`), the rules `rules`, the classes of the user and the hold on pentd.
fn make_decider(
    args: &RunArgs,
    cwd: &Path,
    workspace: Option<&Path>,
    classes: Option<crate::daemon::classes::Classes>,
    rules: RuleSet,
    session: Option<crate::daemon::client::Session>,
) -> Decider {
    let flags = FlagLists {
        workspace,
        read: &args.read,
        write: &args.write,
        execute: &args.execute,
        allow: &args.allow,
        unix_sockets: &args.unix_socket,
        localhost: &args.localhost,
    }
    .rules(rules.key.clone(), cwd);
    if let Some(classes) = &classes {
        for line in flag_warnings(&flags, classes) {
            ui::warn(line);
        }
    }
    Decider::new(flags, rules, classes, session)
}

/// Start the server of `agent.sock` next to the runtime directory of pentd,
/// or in `/tmp` when that fails (a socket path has at most 108 bytes). Both
/// are private directories of the sandbox, so the program does not see the
/// file; the supervisor connects to it from the host. Without both, warn
/// and go on.
fn start_agent(
    decider: &std::sync::Arc<crate::commands::decide::Decider>,
) -> Option<crate::agent::AgentServer> {
    let runtime = pent_settings::RuntimeDir::from_env();
    let mut parents: Vec<&Path> = runtime.path().parent().into_iter().collect();
    parents.push(Path::new("/tmp"));
    let mut last = None;
    for parent in parents {
        match crate::agent::AgentServer::start(parent, std::sync::Arc::clone(decider)) {
            Ok(server) => return Some(server),
            Err(e) => last = Some(e),
        }
    }
    if let Some(e) = last {
        ui::warn(format!("the run has no agent.sock: {e}"));
    }
    None
}

/// The home directory of the run for its hold on pentd: only when it is
/// not the real home directory of the user (`pent run --env HOME=...`).
/// pentd classifies with the real home already, and a hold with no home
/// has the form of a line that a pentd of before this field also takes.
pub(super) fn other_home<'a>(real: Option<&Path>, run: Option<&'a Path>) -> Option<&'a Path> {
    run.filter(|run| Some(*run) != real)
}

/// The warning of a sandboxed run with no classes: no home directory is
/// known, so pent knows no class of a path (RN-35).
pub(super) fn no_classes_warning(has_classes: bool, no_sandbox: bool) -> Option<&'static str> {
    (!has_classes && !no_sandbox).then_some(
        "no home directory is known: this run knows no class of a path, \
         so each temporary file of a save asks as itself",
    )
}

/// The classes of a run: the real home directory of the user (`real`) and
/// the home directory of the environment of the program (`run`, the FUSE
/// area). Both keep their guards, and the strictest class wins. `None`
/// when no home directory is known.
pub(super) fn run_classes(
    real: Option<&Path>,
    run: Option<&Path>,
) -> Option<crate::daemon::classes::Classes> {
    let classes = crate::daemon::classes::Classes::of_user(real.or(run)?);
    Some(match run {
        Some(run) => classes.with_home(run),
        None => classes,
    })
}

/// Parse `KEY=VALUE` and bare `KEY` env entries; return a merged env map.
fn build_run_env(args_env: &[String]) -> HashMap<String, String> {
    let mut allowlist_keys: Vec<String> = Vec::new();
    let mut explicit_env: Vec<(String, String)> = Vec::new();
    for entry in args_env {
        if let Some((key, value)) = entry.split_once('=') {
            allowlist_keys.push(key.to_string());
            explicit_env.push((key.to_string(), value.to_string()));
        } else {
            allowlist_keys.push(entry.clone());
        }
    }
    let mut env_map: HashMap<String, String> = build_env(&allowlist_keys);
    for (k, v) in explicit_env {
        env_map.insert(k, v);
    }
    env_map
}
