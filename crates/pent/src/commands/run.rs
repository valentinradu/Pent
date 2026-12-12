//! `pent run`: run a command in the sandbox with the rules of its key.
//!
//! The key is the file name of the command, or `--key NAME`. `pent run`
//! reads the rules of the key at the start and gives them to the static
//! layers (see [`crate::commands::decide`]). It sends an event to pentd for
//! each decision that it sees, so `pent denials` shows the refusals of the
//! run.
mod denied;
mod narrow;
mod network;
mod paths;
mod projects;
mod start;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pent_rules::{LocalhostPorts, WatchEvent};
use pent_sandbox::{check_availability, spawn_sandboxed, SandboxConfig};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

use crate::cli::RunArgs;
use crate::commands::decide::{Decider, ProxyDecider, SandboxDecider};
use crate::commands::session::{
    drain, exit_like_child, forward_std, forward_tokio, is_broad_workspace, start_proxy,
    wait_child, ForwardStop, ProxyChannels, ProxySession, SessionCleanup, SignalRelay,
};
use crate::error::CliError;
use crate::ui;
use denied::{denied_message, DeniedCount};
use network::{
    base_network_mode, blocks_localhost, localhost_status, merge_domains, network_status,
    network_warnings, resolve_network, run_ports, NetworkChoice,
};
use paths::{static_paths, unix_socket_paths, warn_held_back};
use start::{start, Start};

/// The longest time to wait for the last events after the child exits and
/// the forwarders stop.
const FINAL_DRAIN: Duration = Duration::from_secs(2);

/// One event of the run: a structured access event for pentd.
enum RunEvent {
    Access(WatchEvent),
}

/// The channel of the events of a run, and the stop of its forwarders.
struct RunEvents {
    /// The sender for the forwarders. Only the forwarders keep a copy.
    tx: UnboundedSender<RunEvent>,
    /// The receiver of all events of the run.
    rx: UnboundedReceiver<RunEvent>,
    /// The stop of the tokio forwarders.
    stop: ForwardStop,
}

pub(crate) async fn run(mut args: RunArgs, cwd: PathBuf) -> Result<(), CliError> {
    // ── Rules ────────────────────────────────────────────────────────────────
    let mut start = start(&args, &cwd).await?;
    // The sandbox gets the same list of FUSE areas as the warnings, with the
    // home directory of its environment, so the warnings and the areas agree.
    let mut areas = if args.no_sandbox {
        Vec::new()
    } else {
        pent_sandbox::default_fuse_areas(start.run_home.as_deref())
    };
    // A flag or a workspace that a project narrows stays out of the static
    // grants: the chain decides each access there (`narrow`).
    narrow::narrow_flags(&mut args, start.decider.policy(), &cwd);
    if let Some(dir) = start
        .workspace
        .take_if(|dir| !args.no_sandbox && narrow::workspace_narrowed(start.decider.policy(), dir))
    {
        ui::warn(format!(
            "a project policy narrows the workspace {}; pent decides each access there",
            pent_rules::safe(&dir.display().to_string())
        ));
        narrow::add_area(&mut areas, &dir);
    }
    warn_held_back(&start.grants.held_back, &areas);
    let paths = static_paths(&start.grants, &args, start.agent.is_some(), &cwd)?;

    // Decide the network mode before `--allow` merges into the domains of
    // the rules, so that the two sources stay separate.
    let decision = resolve_network(args.network, &args.allow, &start.grants.domains);
    let domains = merge_domains(&start.grants.domains, &args.allow);
    // `args.localhost` holds only the ports that no project narrows
    // (`narrow_flags` ran above).
    let localhost_ports = run_ports(decision, &start.grants.ports, &args.localhost);
    for warning in network_warnings(decision, &args.allow) {
        ui::warn(warning);
    }

    // ── Events ───────────────────────────────────────────────────────────────
    // All event sources send into one channel: the proxy, the FUSE server
    // and the supervisor of the sandbox.
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<RunEvent>();
    let events = RunEvents {
        tx,
        rx,
        stop: ForwardStop::default(),
    };

    // ── Proxy ────────────────────────────────────────────────────────────────
    let proxy = if decision.choice == NetworkChoice::Proxy {
        Some(start_run_proxy(&start, domains, &localhost_ports, &events).await?)
    } else {
        None
    };
    let resolved_network = proxy
        .as_ref()
        .map_or_else(|| base_network_mode(decision.choice), |p| p.network.clone());

    // `-w` gives the workspace read-write access. If it is `/` or the home
    // directory, the sandbox gives write access to almost all user files.
    if let Some(dir) = start
        .workspace
        .as_deref()
        .filter(|d| !args.no_sandbox && is_broad_workspace(d))
    {
        ui::warn(format!(
            "the workspace is {}; the sandboxed process can change all files below it",
            dir.display()
        ));
    }

    let Start {
        workspace,
        settings,
        env_map,
        grants,
        decider,
        agent,
        ..
    } = start;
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
        limit: crate::commands::decide::question_limit(),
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
    check_sandbox(&args)?;
    supervise(&sandbox_cfg, &args.command, proxy, &decider, agent, events).await
}

/// Start the proxy of the run with the domains `domains` and the ports
/// `localhost_ports`. Its events go into the channel of `events`.
///
/// # Errors
/// Returns an error if the proxy cannot start.
async fn start_run_proxy(
    start: &Start,
    domains: Vec<String>,
    localhost_ports: &LocalhostPorts,
    events: &RunEvents,
) -> Result<ProxySession, CliError> {
    let (access_tx, access_rx) = tokio::sync::mpsc::unbounded_channel::<WatchEvent>();
    forward_tokio(access_rx, events.tx.clone(), RunEvent::Access, &events.stop);
    let channels = ProxyChannels { events: access_tx };
    start_proxy(
        &start.settings.proxy,
        domains,
        localhost_ports.clone(),
        channels,
        Arc::new(ProxyDecider {
            decider: Arc::clone(&start.decider),
            limit: crate::commands::decide::question_limit(),
        }),
    )
    .await
}

/// Check the sandbox before the spawn, and show what the command can see of
/// `/proc`. A run with `--no-sandbox` checks nothing.
///
/// # Errors
/// Returns an error when the sandbox is not available.
fn check_sandbox(args: &RunArgs) -> Result<(), CliError> {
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
    Ok(())
}

/// Spawn the command of `command` in the sandbox of `sandbox_cfg`, send its
/// events to the chain `decider`, and exit as the command exits. The proxy,
/// the server of `run.sock` and the forwarders of `events` stop at the
/// end.
///
/// # Errors
/// Returns an error when the command list is empty, or when the spawn or
/// the proxy fails.
async fn supervise(
    sandbox_cfg: &SandboxConfig,
    command: &[String],
    proxy: Option<ProxySession>,
    decider: &Decider,
    agent: Option<crate::agent::AgentServer>,
    events: RunEvents,
) -> Result<(), CliError> {
    let RunEvents {
        tx: event_tx,
        rx: event_rx,
        stop,
    } = events;
    let (cmd, cmd_args) = command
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

    let sandbox_child = spawn_sandboxed(sandbox_cfg, cmd, cmd_args)?;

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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
