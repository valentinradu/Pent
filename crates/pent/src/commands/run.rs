//! `pent run`: run a command in the sandbox with the rules of its key.
//!
//! The key is the file name of the command, or `--key NAME`. `pent run`
//! reads the rules of the key at the start and gives them to the static
//! layers (see [`crate::commands::decide`]). It sends an event to pentd for
//! each decision that it sees, so `pent denials` shows the refusals of the
//! run.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pent_rules::{LocalhostPorts, Outcome, RuleKey, RuleSet, WatchEvent};
use pent_sandbox::{build_env, check_availability, spawn_sandboxed, NetworkMode, SandboxConfig};
use pent_settings::{ConfigLoader, RuleStore};

use crate::cli::{NetworkModeArg, RunArgs};
use crate::commands::decide::{
    flag_warnings, Decider, FlagLists, Grants, ProxyDecider, SandboxDecider,
};
use crate::commands::session::{
    drain, exit_like_child, forward_std, forward_tokio, is_broad_workspace, start_proxy,
    wait_child, ForwardStop, ProxyChannels, SessionCleanup, SignalRelay,
};
use crate::error::CliError;
use crate::ui;

/// The longest time to wait for the last events after the child exits and
/// the forwarders stop.
const FINAL_DRAIN: Duration = Duration::from_secs(2);

/// One event of the run: a structured access event for pentd.
enum RunEvent {
    Access(WatchEvent),
}

/// The key of the run: `--key NAME`, else the file name of the command.
///
/// # Errors
/// Returns an error when the name is not a valid key. The message names
/// `--key`, so the user can give another one.
fn run_key(flag: Option<&str>, command: &[String]) -> Result<RuleKey, CliError> {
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
fn generic_key_warning(key: &RuleKey, flag: Option<&str>) -> Option<String> {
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

// The function is long because it lists the steps of one run in order. To
// split it would hide this order.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run(args: RunArgs, cwd: PathBuf) -> Result<(), CliError> {
    // ── Rules ────────────────────────────────────────────────────────────────
    let key = run_key(args.key.as_deref(), &args.command)?;
    if let Some(warning) = generic_key_warning(&key, args.key.as_deref()) {
        ui::warn(warning);
    }
    let workspace = args
        .workspace
        .as_deref()
        .map(|dir| resolve_workspace(dir, &cwd))
        .transpose()?;
    // The context of the rules (design, section 12).
    let rule_workspace = workspace_of_run(workspace.as_deref(), &cwd);
    let (rules, profiles) = super::rules::run_rules(
        &RuleStore::open_default()?,
        &RuleStore::open_profiles()?,
        &key,
        rule_workspace.as_ref(),
    )?;
    for (profile, count) in profiles {
        ui::status(
            "profile",
            format!("{profile}: {}", super::rules::count_text(count)),
        );
    }
    let settings = ConfigLoader::load(&cwd, pent_settings::PentDirs::from_env().as_ref())?;
    let mut env_map = build_run_env(&args.env);
    // The home directory of the environment of the program: the FUSE area,
    // the classes and the questions in pentd use it.
    let run_home = pent_settings::child_home(env_map.get("HOME").map(String::as_str), &cwd);
    // After the settings and the rules: a run that fails on them starts no
    // pentd.
    let classes = run_classes(
        dirs::home_dir().as_deref(),
        run_home.as_deref(),
        &settings.advisor,
    );
    if let Some(text) = no_classes_warning(classes.is_some(), args.no_sandbox) {
        ui::warn(text);
    }
    let grants = Grants::of(
        &rules,
        classes.as_ref(),
        crate::commands::decide::PathKind::of,
    );
    let flag_ports = open_flag_ports(&args.localhost, classes.as_ref());
    // The flag layer takes the workspace as the user wrote it, and the
    // canonical form too (see `FlagLists::rules`).
    let written_workspace = args
        .workspace
        .as_deref()
        .map(|dir| pent_settings::expand_and_join(dir, &cwd));
    let decider = std::sync::Arc::new(make_decider(
        &args,
        &cwd,
        written_workspace.as_deref(),
        classes,
        rules,
        hold_pentd(
            &key,
            &args.command,
            other_home(dirs::home_dir().as_deref(), run_home.as_deref()),
            rule_workspace.as_ref(),
        ),
    ));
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
    // In a FUSE area the chain of deciders applies each file rule, also one
    // that the static layers cannot hold, so such a rule needs no warning.
    // The sandbox gets the same list, with the home directory of its
    // environment, so the warnings and the areas agree.
    let areas = if args.no_sandbox {
        Vec::new()
    } else {
        pent_sandbox::default_fuse_areas(run_home.as_deref())
    };
    let in_area = |target: &pent_rules::Target| match target {
        pent_rules::Target::File { width, .. } => {
            let (pent_rules::PathWidth::Exact(base) | pent_rules::PathWidth::Subtree(base)) = width;
            areas.iter().any(|a| base.as_path().starts_with(a))
        }
        _ => false,
    };
    // A missing path needs no warning outside an area: Landlock skips it,
    // as it did before such a rule was held back.
    let warned = |(t, why): &&(pent_rules::Target, crate::commands::decide::HeldBack)| {
        !in_area(t) && *why != crate::commands::decide::HeldBack::Missing
    };
    for (target, why) in grants.held_back.iter().filter(warned) {
        ui::warn(format!(
            "this run does not apply the rule \"{}\": {}",
            pent_rules::safe(&target.to_string()),
            why.text()
        ));
    }

    let mut paths = grants.paths.clone();
    add_cli_paths(&mut paths, &args);
    // The agent runs `pent denials`, `pent deny` and `pent skip` with this
    // binary, and its first run must not ask.
    if agent.is_some() {
        if let Ok(exe) = std::env::current_exe() {
            paths.execute.push(exe.to_string_lossy().into_owned());
        }
    }
    paths.resolve_relative(&cwd);
    // The read_write paths must be exact filenames: pent does not support a
    // glob ('*') pattern there.
    paths.validate_no_rw_globs()?;

    // Decide the network mode before `--allow` merges into the domains of
    // the rules, so that the two sources stay separate.
    let decision = resolve_network(args.network, &args.allow, &grants.domains);
    let domains = merge_domains(&grants.domains, &args.allow);
    let localhost_ports = if blocks_localhost(decision) {
        if let Some(source) = closed_ports_source(&grants.ports, &flag_ports) {
            ui::warn(format!(
                "{source} have no effect: --network blocked closes the ports on localhost too"
            ));
        }
        LocalhostPorts::default()
    } else {
        merge_ports(&grants.ports, &flag_ports)
    };
    for warning in network_warnings(decision, &args.allow) {
        ui::warn(warning);
    }

    // ── Events ───────────────────────────────────────────────────────────────
    // All event sources send into one channel: the proxy, the FUSE server
    // and the supervisor of the sandbox.
    let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel::<RunEvent>();
    let stop = ForwardStop::default();

    // ── Proxy ────────────────────────────────────────────────────────────────
    let proxy = if decision.choice == NetworkChoice::Proxy {
        let (access_tx, access_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
        forward_tokio(access_rx, event_tx.clone(), RunEvent::Access, &stop);
        let channels = ProxyChannels {
            events: Some(access_tx),
        };
        Some(
            start_proxy(
                &settings.proxy,
                domains,
                localhost_ports.clone(),
                channels,
                Some(std::sync::Arc::new(ProxyDecider(std::sync::Arc::clone(
                    &decider,
                )))),
            )
            .await?,
        )
    } else {
        None
    };
    let resolved_network = proxy
        .as_ref()
        .map_or_else(|| base_network_mode(decision.choice), |p| p.network.clone());

    // `-w` gives the workspace read-write access. If it is `/` or the home
    // directory, the sandbox gives write access to almost all user files.
    if let Some(dir) = workspace
        .as_deref()
        .filter(|d| !args.no_sandbox && is_broad_workspace(d))
    {
        ui::warn(format!(
            "the workspace is {}; the sandboxed process can change all files below it",
            dir.display()
        ));
    }

    let mut sandbox_cfg =
        SandboxConfig::from_sandbox_settings(settings.sandbox, paths, workspace, cwd.clone())
            .with_network(resolved_network)
            .with_env(env_map);
    sandbox_cfg.file_areas = pent_sandbox::FuseAreas::Listed(areas);
    sandbox_cfg.unix_sockets = unix_socket_paths(&grants.unix_sockets, &args.unix_socket, &cwd);
    if let Some(agent) = &agent {
        sandbox_cfg.unix_sockets.push(agent.path().to_path_buf());
    }
    sandbox_cfg.localhost = localhost_ports;
    // A Unix socket or a port off the lists asks, except with
    // `--network blocked`: that flag refuses each such access with no
    // question.
    let sandbox_decider = std::sync::Arc::new(SandboxDecider {
        decider: std::sync::Arc::clone(&decider),
        runtime: tokio::runtime::Handle::current(),
        file_deadline: crate::commands::decide::file_deadline(),
    });
    if !blocks_localhost(decision) {
        sandbox_cfg.decider = Some(sandbox_decider.clone());
    }
    // A file access in a FUSE area that no rule, flag or `-w` gives asks,
    // also with `--network blocked`, which is about the network only.
    sandbox_cfg.file_decider = Some(sandbox_decider);

    if args.no_sandbox {
        sandbox_cfg = sandbox_cfg.with_no_enforcement();
    }

    // Validate sandbox availability before spawning (skipped in --no-sandbox mode).
    if !args.no_sandbox {
        check_availability()?;
    }

    // The command gets a private `/proc` only where the kernel gives one. A
    // container runtime hides a part of `/proc`, and the kernel then refuses
    // the mount. Pent goes on, and the user learns what the command can
    // see. See `ProcIsolation` in pent-sandbox.
    if !args.no_sandbox {
        for line in pent_sandbox::proc_isolation().warning_lines() {
            ui::warn(line);
        }
    }

    let (cmd, cmd_args) = args
        .command
        .split_first()
        .ok_or_else(|| CliError::Other("command list is empty".to_string()))?;

    // Print network mode hint BEFORE spawn so the user sees it even if spawn
    // takes time or stalls during namespace init.
    if let Some(line) = network_status(&sandbox_cfg.network) {
        ui::status("network", line);
    }
    if let Some(line) = localhost_status(&sandbox_cfg.network, &sandbox_cfg.localhost) {
        ui::status("localhost", line);
    }

    let mut signals = SignalRelay::install()?;

    let sandbox_child = spawn_sandboxed(&sandbox_cfg, cmd, cmd_args)?;

    let cleanup = SessionCleanup::new(sandbox_child.child.id());
    // The child made the proxy listeners in its network namespace. If the
    // proxy cannot use them, the error drops `cleanup`, which stops the
    // child.
    if let Some(proxy) = &proxy {
        proxy.attach(sandbox_child.proxy_listeners)?;
    }
    let child = sandbox_child.child;
    if let Some(rx) = sandbox_child.events {
        forward_std(rx, event_tx.clone(), RunEvent::Access);
    }

    // The denials come through `SandboxChild::events`. The recorder closes
    // the channel when the last process exits, so the late events need no
    // grace. `FINAL_DRAIN` covers the rest.
    //
    // Only the forwarders keep senders. When they stop, the channel closes.
    drop(event_tx);

    let mut denied = DeniedCount::default();
    let mut sink = |event: RunEvent| match event {
        RunEvent::Access(event) => {
            decider.report_watch(&event);
            denied.record(&event);
        }
    };
    let (exit_status, rest) = wait_child(child, &mut signals, Some(event_rx), &mut sink).await;

    // The child exited: the cleanup must not stop it.
    cleanup.finish();

    // Stop the forwarders, then read the rest of the events.
    stop.stop();
    if let Some(proxy) = proxy {
        proxy.shutdown().await;
    }
    drain(rest, FINAL_DRAIN, &mut sink).await;

    if let Some(message) = denied_message(denied.count()) {
        ui::warn(message);
    }
    // The events wait in the task of the session. Drop the decider only
    // after they leave: the drop of the session ends its task.
    decider.flush().await;

    // `exit_like_child` does not return, so no value drops after it: the
    // socket of the agent and its directory must go now.
    drop(agent);
    exit_like_child(exit_status)
}

/// The workspace of the run for the rules (`docs/design/pent.md`, section
/// 12): the directory of `-w` (`workspace`, resolved), else the root of the
/// git repository above the working directory `cwd`, else `cwd`, with its
/// links resolved. `None` when the path is not a valid rule path.
fn workspace_of_run(workspace: Option<&Path>, cwd: &Path) -> Option<pent_rules::RulePath> {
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
fn resolve_workspace(dir: &Path, cwd: &Path) -> Result<PathBuf, CliError> {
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

/// Add the paths of the CLI flags to the paths of the rules.
fn add_cli_paths(paths: &mut pent_settings::SandboxPaths, args: &RunArgs) {
    let strings = |list: &[PathBuf]| -> Vec<String> {
        list.iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    };
    paths.read.extend(strings(&args.read));
    paths.read_write.extend(strings(&args.write));
    paths.execute.extend(strings(&args.execute));
}

/// The Unix sockets of the rules (or of a profile) and of `--unix-socket`,
/// without duplicates.
///
/// A leading `~` expands to the home directory, as it does for the other
/// path lists. A relative path resolves against the workspace.
pub(crate) fn unix_socket_paths(
    granted: &[impl AsRef<Path>],
    flags: &[PathBuf],
    workspace: &Path,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |entry: &Path| {
        let path = pent_settings::expand_and_join(entry, workspace);
        if !out.contains(&path) {
            out.push(path);
        }
    };
    for entry in granted {
        add(entry.as_ref());
    }
    for entry in flags {
        add(entry);
    }
    out
}

/// Return true when the user closed the network with `--network blocked`.
/// The ports on localhost then close too. A network that is blocked only
/// because no rule allows a domain keeps the ports of the rules.
fn blocks_localhost(decision: NetworkDecision) -> bool {
    decision.source == NetworkSource::NetworkFlag && decision.choice == NetworkChoice::Blocked
}

/// Name the source of the ports that `--network blocked` closes, or `None`
/// when no source has a port.
fn closed_ports_source(rules: &[NonZeroU16], flags: &[NonZeroU16]) -> Option<&'static str> {
    match (rules.is_empty(), flags.is_empty()) {
        (true, true) => None,
        (false, true) => Some("the localhost rules"),
        (true, false) => Some("the --localhost flags"),
        (false, false) => Some("the localhost rules and the --localhost flags"),
    }
}

/// The ports of `--localhost` that the sandbox can open: a port in the pent
/// class (the port of the advisor) stays closed, with a warning.
fn open_flag_ports(
    flags: &[NonZeroU16],
    classes: Option<&crate::daemon::classes::Classes>,
) -> Vec<NonZeroU16> {
    flags
        .iter()
        .copied()
        .filter(|port| {
            let pent = classes.is_some_and(|c| {
                c.decide(&pent_rules::Request::Localhost(*port)).0 == pent_rules::Class::Pent
            });
            if pent {
                ui::warn(format!(
                    "--localhost {port} has no effect: it is the port of the advisor"
                ));
            }
            !pent
        })
        .collect()
}

/// The ports of the rules and of `--localhost`, without duplicates.
fn merge_ports(rules: &[NonZeroU16], flags: &[NonZeroU16]) -> LocalhostPorts {
    rules.iter().chain(flags).copied().collect()
}

/// Return the status line for the ports on the loopback of the host, if the
/// run opens one. With `--network unrestricted` the command reaches each
/// port anyway, so the line says nothing new.
fn localhost_status(network: &NetworkMode, ports: &LocalhostPorts) -> Option<String> {
    if *network == NetworkMode::Unrestricted {
        return None;
    }
    if ports.is_empty() {
        return None;
    }
    Some(format!(
        "{} {}",
        if ports.len() == 1 { "port" } else { "ports" },
        ports
            .as_slice()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// The domains of the rules and of `--allow`, without duplicates.
fn merge_domains(rules: &[String], allow: &[String]) -> Vec<String> {
    let mut domains = rules.to_vec();
    for d in allow {
        if !domains.contains(d) {
            domains.push(d.clone());
        }
    }
    domains
}

/// The home directory of the run for its hold on pentd: only when it is
/// not the real home directory of the user (`pent run --env HOME=...`).
/// pentd classifies with the real home already, and a hold with no home
/// has the form of a line that a pentd of before this field also takes.
fn other_home<'a>(real: Option<&Path>, run: Option<&'a Path>) -> Option<&'a Path> {
    run.filter(|run| Some(*run) != real)
}

/// The warning of a sandboxed run with no classes: no home directory is
/// known, so pent knows no class of a path (RN-35).
fn no_classes_warning(has_classes: bool, no_sandbox: bool) -> Option<&'static str> {
    (!has_classes && !no_sandbox).then_some(
        "no home directory is known: this run knows no class of a path, \
         so each temporary file of a save asks as itself",
    )
}

/// The classes of a run: the real home directory of the user (`real`) and
/// the home directory of the environment of the program (`run`, the FUSE
/// area). Both keep their guards, and the strictest class wins. `None`
/// when no home directory is known.
fn run_classes(
    real: Option<&Path>,
    run: Option<&Path>,
    advisor: &pent_settings::AdvisorSettings,
) -> Option<crate::daemon::classes::Classes> {
    let classes = crate::daemon::classes::Classes::of_user(real.or(run)?, advisor);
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

// ── Denied accesses ──────────────────────────────────────────────────────────

/// Counts the distinct refusals of this run.
#[derive(Default)]
struct DeniedCount {
    seen: HashSet<String>,
}

impl DeniedCount {
    /// Count `event` if the sandbox or the proxy refused it.
    fn record(&mut self, event: &WatchEvent) {
        if event.outcome() == Outcome::Allowed {
            return;
        }
        if let Ok(line) = event.to_json_line() {
            self.seen.insert(line);
        }
    }

    /// The number of distinct refusals.
    fn count(&self) -> usize {
        self.seen.len()
    }
}

/// The message for `count` refusals.
fn denied_message(count: usize) -> Option<String> {
    match count {
        0 => None,
        1 => Some("1 access denied; see it: pent denials".to_string()),
        n => Some(format!("{n} accesses denied; see them: pent denials")),
    }
}

// ── Network mode resolution ──────────────────────────────────────────────────

/// The network mode that the user asks for, before pent starts a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkChoice {
    Unrestricted,
    Proxy,
    Blocked,
}

impl NetworkChoice {
    /// The value of `--network` that selects this mode.
    const fn flag_value(self) -> &'static str {
        match self {
            Self::Unrestricted => "unrestricted",
            Self::Proxy => "proxy",
            Self::Blocked => "blocked",
        }
    }
}

/// The input that decided the network mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkSource {
    /// An explicit `--network` flag.
    NetworkFlag,
    /// One or more `--allow` flags.
    AllowFlag,
    /// A rule allows a domain.
    RuleDomains,
    /// No input; pent uses the default: the proxy, which asks.
    Default,
}

/// The resolved network mode and the input that decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NetworkDecision {
    /// The mode.
    pub choice: NetworkChoice,
    /// The input that decided the mode.
    pub source: NetworkSource,
}

/// Resolve the network mode.
///
/// The precedence, from high to low:
/// 1. An explicit `--network` flag.
/// 2. `--allow` (this implies proxy mode).
/// 3. A rule that allows a domain (this implies proxy mode).
/// 4. The default: proxy mode, where DNS and the proxy ask a question for a
///    name that no rule answers.
///
/// `rule_domains` must not contain the `--allow` values.
pub(crate) fn resolve_network(
    network_flag: Option<NetworkModeArg>,
    allow_flags: &[String],
    rule_domains: &[String],
) -> NetworkDecision {
    let decide = |choice, source| NetworkDecision { choice, source };
    if let Some(flag) = network_flag {
        let choice = match flag {
            NetworkModeArg::Unrestricted => NetworkChoice::Unrestricted,
            NetworkModeArg::Blocked => NetworkChoice::Blocked,
        };
        return decide(choice, NetworkSource::NetworkFlag);
    }
    if !allow_flags.is_empty() {
        return decide(NetworkChoice::Proxy, NetworkSource::AllowFlag);
    }
    if !rule_domains.is_empty() {
        return decide(NetworkChoice::Proxy, NetworkSource::RuleDomains);
    }
    decide(NetworkChoice::Proxy, NetworkSource::Default)
}

/// The network mode for a choice without a proxy.
pub(crate) const fn base_network_mode(choice: NetworkChoice) -> NetworkMode {
    match choice {
        NetworkChoice::Unrestricted => NetworkMode::Unrestricted,
        NetworkChoice::Blocked => NetworkMode::Blocked,
        // Pent starts the proxy for this choice; the proxy gives the mode.
        // Without a proxy, nothing may go out.
        NetworkChoice::Proxy => NetworkMode::Blocked,
    }
}

/// Return the warnings to show for a network decision.
pub(crate) fn network_warnings(decision: NetworkDecision, allow_flags: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    if decision.source == NetworkSource::NetworkFlag
        && decision.choice != NetworkChoice::Proxy
        && !allow_flags.is_empty()
    {
        warnings.push(format!(
            "--allow has no effect: --network {} has precedence",
            decision.choice.flag_value()
        ));
    }
    warnings
}

/// Return the status line for the network mode, if there is one.
pub(crate) fn network_status(mode: &NetworkMode) -> Option<&'static str> {
    match mode {
        // The proxy is the expected mode.
        NetworkMode::ProxyOnly { .. } => None,
        NetworkMode::Blocked => Some("blocked"),
        NetworkMode::LocalhostOnly => Some("localhost only"),
        NetworkMode::Unrestricted => Some("unrestricted"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // ── resolve_workspace ────────────────────────────────────────────────────

    #[test]
    fn the_workspace_of_a_run_is_the_flag_the_git_root_or_the_directory() {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        let repo = base.join("repo");
        let deep = repo.join("src/lib");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir(repo.join(".git")).unwrap();
        let plain = base.join("plain");
        std::fs::create_dir(&plain).unwrap();
        let ws = |flag: Option<&Path>, cwd: &Path| {
            workspace_of_run(flag, cwd).map(|w| w.as_path().to_path_buf())
        };
        assert_eq!(ws(None, &deep), Some(repo.clone()));
        assert_eq!(ws(None, &plain), Some(plain.clone()));
        // The flag wins over the git root.
        assert_eq!(ws(Some(&deep), &deep), Some(deep.clone()));
        // A link to the directory gives the directory.
        let link = base.join("link");
        std::os::unix::fs::symlink(&deep, &link).unwrap();
        assert_eq!(ws(None, &link), Some(repo));
    }

    #[test]
    fn the_workspace_resolves_against_the_cwd_and_must_be_a_directory(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let root = std::fs::canonicalize(temp.path())?;
        assert!(std::fs::create_dir(root.join("ws")).is_ok());
        assert!(std::fs::write(root.join("file"), "x").is_ok());
        assert_eq!(
            resolve_workspace(Path::new("."), &root.join("ws")).ok(),
            Some(root.join("ws"))
        );
        assert_eq!(
            resolve_workspace(Path::new("../ws"), &root.join("ws")).ok(),
            Some(root.join("ws"))
        );
        assert!(matches!(
            resolve_workspace(Path::new("missing"), &root),
            Err(CliError::Workspace { .. })
        ));
        assert!(matches!(
            resolve_workspace(Path::new("file"), &root),
            Err(CliError::Workspace { .. })
        ));
        Ok(())
    }

    // ── resolve_network ──────────────────────────────────────────────────────

    fn domains() -> Vec<String> {
        vec!["example.com".to_string()]
    }

    #[test]
    fn network_flag_wins_over_everything() {
        let flags = [
            (NetworkModeArg::Unrestricted, NetworkChoice::Unrestricted),
            (NetworkModeArg::Blocked, NetworkChoice::Blocked),
        ];
        for (flag, expected) in flags {
            for allow in [vec![], domains()] {
                for rules in [vec![], domains()] {
                    let d = resolve_network(Some(flag), &allow, &rules);
                    assert_eq!(
                        d,
                        NetworkDecision {
                            choice: expected,
                            source: NetworkSource::NetworkFlag
                        },
                        "flag {expected:?}, allow {allow:?}, rules {rules:?}"
                    );
                }
            }
        }
    }

    /// The hold names the home of the run only when it is another home.
    #[test]
    fn the_hold_names_only_another_home() {
        let (real, alt) = (Path::new("/home/u"), Path::new("/srv/alt"));
        assert_eq!(other_home(Some(real), Some(real)), None);
        assert_eq!(other_home(Some(real), None), None);
        assert_eq!(other_home(Some(real), Some(alt)), Some(alt));
        assert_eq!(other_home(None, Some(alt)), Some(alt));
    }

    /// The classes of a run guard the home of its environment (the FUSE
    /// area) and the real home directory of the user.
    #[test]
    fn the_classes_of_a_run_guard_both_homes() -> Result<(), Box<dyn std::error::Error>> {
        let advisor = pent_settings::AdvisorSettings::default();
        let classes = run_classes(
            Some(Path::new("/home/u")),
            Some(Path::new("/srv/alt")),
            &advisor,
        )
        .ok_or("no classes")?;
        for path in ["/srv/alt/.ssh/id_ed25519", "/home/u/.ssh/id_ed25519"] {
            let request = pent_rules::Request::File {
                kind: pent_rules::FileKind::Read,
                path: pent_rules::RulePath::new(path)?,
            };
            assert!(
                matches!(classes.decide(&request).0, pent_rules::Class::Sensitive(_)),
                "{path} is not sensitive"
            );
        }
        assert!(run_classes(None, None, &advisor).is_none());
        // A sandboxed run with no classes says so.
        assert!(no_classes_warning(false, false).is_some());
        assert!(no_classes_warning(true, false).is_none());
        assert!(no_classes_warning(false, true).is_none());
        Ok(())
    }

    #[test]
    fn allow_flag_wins_over_the_rules() {
        for rules in [vec![], domains()] {
            let d = resolve_network(None, &domains(), &rules);
            assert_eq!(d.choice, NetworkChoice::Proxy);
            assert_eq!(d.source, NetworkSource::AllowFlag);
        }
    }

    #[test]
    fn rule_domains_imply_proxy() {
        let d = resolve_network(None, &[], &domains());
        assert_eq!(d.choice, NetworkChoice::Proxy);
        assert_eq!(d.source, NetworkSource::RuleDomains);
    }

    #[test]
    fn the_default_is_the_proxy_which_asks() {
        let d = resolve_network(None, &[], &[]);
        assert_eq!(d.choice, NetworkChoice::Proxy);
        assert_eq!(d.source, NetworkSource::Default);
        assert_eq!(
            base_network_mode(NetworkChoice::Proxy),
            NetworkMode::Blocked
        );
    }

    #[test]
    fn merge_domains_keeps_order_without_duplicates() {
        let merged = merge_domains(
            &["a.com".to_string(), "b.com".to_string()],
            &["b.com".to_string(), "c.com".to_string()],
        );
        assert_eq!(merged, vec!["a.com", "b.com", "c.com"]);
    }

    // ── network_warnings ─────────────────────────────────────────────────────

    fn decision(choice: NetworkChoice, source: NetworkSource) -> NetworkDecision {
        NetworkDecision { choice, source }
    }

    #[test]
    fn warns_when_allow_is_ignored() {
        let d = decision(NetworkChoice::Blocked, NetworkSource::NetworkFlag);
        let w = network_warnings(d, &domains());
        assert_eq!(w.len(), 1);
        assert!(w.iter().any(|m| m.contains("--allow has no effect")));
    }

    #[test]
    fn no_warning_for_proxy_mode() {
        let d = decision(NetworkChoice::Proxy, NetworkSource::RuleDomains);
        assert!(network_warnings(d, &[]).is_empty());
    }

    #[test]
    fn the_status_names_each_mode_but_the_proxy() {
        assert_eq!(network_status(&NetworkMode::Blocked), Some("blocked"));
        assert_eq!(
            network_status(&NetworkMode::Unrestricted),
            Some("unrestricted")
        );
        assert_eq!(
            network_status(&base_network_mode(NetworkChoice::Proxy)),
            Some("blocked")
        );
    }

    // ── denied accesses ──────────────────────────────────────────────────────

    #[test]
    fn denied_message_names_pent_denials() {
        assert_eq!(denied_message(0), None);
        assert_eq!(
            denied_message(3).as_deref(),
            Some("3 accesses denied; see them: pent denials")
        );
        assert_eq!(
            denied_message(1).as_deref(),
            Some("1 access denied; see it: pent denials")
        );
    }

    #[test]
    fn the_denied_count_counts_distinct_refusals_only() {
        let connect = |host: &str, outcome| WatchEvent::Connect {
            host: host.to_string(),
            port: 443,
            protocol: pent_rules::NetProtocol::HttpConnect,
            outcome,
        };
        let mut count = DeniedCount::default();
        count.record(&connect("ok.com", Outcome::Allowed));
        assert_eq!(count.count(), 0);
        count.record(&connect("evil.com", Outcome::Denied));
        count.record(&connect("evil.com", Outcome::Denied));
        count.record(&connect("bad.com", Outcome::Denied));
        assert_eq!(count.count(), 2);
    }

    #[test]
    fn a_key_comes_from_the_flag_or_the_command() {
        let cmd = |w: &[&str]| w.iter().map(ToString::to_string).collect::<Vec<_>>();
        let key = run_key(None, &cmd(&["/home/u/.local/bin/claude", "--resume"]));
        assert!(key.is_ok_and(|k| k.as_str() == "claude"));
        let key = run_key(Some("train"), &cmd(&["python3", "train.py"]));
        let Ok(key) = key else {
            return assert!(key.is_ok(), "{key:?}");
        };
        assert_eq!(key.as_str(), "train");
        assert_eq!(generic_key_warning(&key, Some("train")), None);
        let bad = run_key(Some("a/b"), &cmd(&["x"]));
        assert!(
            matches!(&bad, Err(e) if e.to_string().contains("--key NAME")),
            "{bad:?}"
        );
        let bash = run_key(None, &cmd(&["bash", "-c", "npm test"])).unwrap();
        let warning = generic_key_warning(&bash, None).unwrap_or_default();
        assert!(warning.contains("\"bash\""), "{warning}");
        assert!(warning.contains("--key NAME"), "{warning}");
    }

    #[test]
    fn the_localhost_status_names_the_ports() {
        let port = |n: u16| NonZeroU16::MIN.saturating_add(n - 1);
        let blocked = NetworkMode::Blocked;
        assert_eq!(localhost_status(&blocked, &LocalhostPorts::default()), None);
        assert_eq!(
            localhost_status(&blocked, &LocalhostPorts::new([port(5432)])),
            Some("port 5432".to_string())
        );
        assert_eq!(
            localhost_status(&blocked, &LocalhostPorts::new([port(6379), port(5432)])),
            Some("ports 5432, 6379".to_string())
        );
        assert_eq!(
            localhost_status(
                &NetworkMode::Unrestricted,
                &LocalhostPorts::new([port(5432)])
            ),
            None
        );
        assert_eq!(
            merge_ports(&[port(3), port(2)], &[port(2), port(1)]),
            LocalhostPorts::new([port(1), port(2), port(3)])
        );
        // `--localhost` does not open the port of the advisor.
        let classes = crate::daemon::classes::Classes::new(Path::new("/home/u"), &[])
            .with_pent_ports(&[port(8012)]);
        assert_eq!(
            open_flag_ports(&[port(8012), port(3000)], Some(&classes)),
            vec![port(3000)]
        );
        let flag = resolve_network(Some(NetworkModeArg::Blocked), &[], &[]);
        assert!(blocks_localhost(flag));
        let default = resolve_network(None, &[], &[]);
        assert_eq!(default.choice, NetworkChoice::Proxy);
        assert!(!blocks_localhost(default));
        assert_eq!(closed_ports_source(&[], &[]), None);
        assert_eq!(
            closed_ports_source(&[port(1)], &[]),
            Some("the localhost rules")
        );
        assert_eq!(
            closed_ports_source(&[], &[port(1)]),
            Some("the --localhost flags")
        );
    }
}
