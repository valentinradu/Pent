//! The spawn of a sandboxed command: the parent prepares the rules, the
//! namespaces, the mounts and the supervisor, and then forks.

use super::areas::default_fuse_areas;
use super::base::base_read_files;
use super::child::ChildPlan;
use super::masks::{child_home, plan_masks};
use super::mounts::{to_cstring, MountPlan};
use super::orphans::Orphans;
use super::private::{plan_private_dirs, PrivatePlan};
use super::probe::isolation_for_spawn;
use super::procfs::{pid_namespace_flag, PidNamespace};
use super::recorder::start_supervisor;
use super::resolv::{resolv_bind, resolv_mount_point};
use super::ruleset::{add_ruleset_rules, AccessPolicy, RuleSink};
use crate::linux_landlock::{access, PreparedRuleset};
use crate::{NetworkMode, SandboxConfig, SandboxError};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Add the proxy variables to the environment of the child.
fn proxy_env(
    env: &std::collections::HashMap<String, String>,
    addr: std::net::SocketAddr,
) -> std::collections::HashMap<String, String> {
    let http_url = format!("http://{addr}");
    // socks5h = hostname resolved by the proxy, so the sandboxed process
    // never calls getaddrinfo for external hosts — DNS stays on the proxy side.
    let socks_url = format!("socks5h://{addr}");
    let no_proxy = "localhost,127.0.0.1,::1";
    let mut e = env.clone();
    e.insert("HTTP_PROXY".to_string(), http_url.clone());
    e.insert("HTTPS_PROXY".to_string(), http_url.clone());
    e.insert("http_proxy".to_string(), http_url.clone());
    e.insert("https_proxy".to_string(), http_url);
    e.insert("ALL_PROXY".to_string(), socks_url.clone());
    e.insert("all_proxy".to_string(), socks_url.clone());
    e.insert("GRPC_PROXY".to_string(), socks_url.clone());
    e.insert("grpc_proxy".to_string(), socks_url);
    e.insert("NO_PROXY".to_string(), no_proxy.to_string());
    e.insert("no_proxy".to_string(), no_proxy.to_string());
    // Route git-over-SSH through the SOCKS5 proxy (nc -X 5 = SOCKS5).
    e.insert(
        "GIT_SSH_COMMAND".to_string(),
        format!("ssh -o ProxyCommand='nc -X 5 -x {addr} %h %p'"),
    );
    // Signal to the sandboxed process that it is running inside a proxy sandbox.
    // Claude Code checks this flag to activate its own proxy-aware networking.
    e.insert("SANDBOX_RUNTIME".to_string(), "1".to_string());
    e
}

/// Spawn command with Landlock sandbox using `pre_exec`.
///
/// The child gets `PR_SET_PDEATHSIG(SIGKILL)`. Call this function on a thread
/// that lives as long as the child: the signal fires when the forking thread
/// exits.
///
/// # Returns
/// `(child_handle, proxy_listeners)`.
///
/// # Errors
/// * `SandboxUnavailable` - If Landlock unavailable
/// * `NetworkSetupFailed` - If the proxy listeners do not arrive
/// * `SpawnFailed` - If spawn fails
///
/// Only the tests use this form; the crate calls [`spawn_linux`].
#[cfg(test)]
pub fn spawn_with_landlock(
    config: &SandboxConfig,
    cmd: &str,
    args: &[String],
    env: &std::collections::HashMap<String, String>,
    path_dirs: &[PathBuf],
) -> Result<
    (
        std::process::Child,
        Option<crate::linux_proxynet::ProxyListeners>,
    ),
    SandboxError,
> {
    let spawned = spawn_linux(config, cmd, args, env, path_dirs)?;
    Ok((spawned.child, spawned.proxy_listeners))
}

/// The result of [`spawn_linux`].
pub(crate) struct Spawned {
    /// The child process.
    pub child: std::process::Child,
    /// The proxy listeners that the child made for `ProxyOnly`.
    pub proxy_listeners: Option<crate::linux_proxynet::ProxyListeners>,
    /// The events of the run, when a decider is set.
    pub events: Option<std::sync::mpsc::Receiver<pent_rules::WatchEvent>>,
    /// The FUSE areas and the graft helper (with `config.file_areas`).
    // `pent run` only drops it after the spawn; the tests graft through it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub files: Option<crate::linux_graft::FileAreas>,
}

/// Spawn `cmd` in the sandbox.
///
/// The child gets `PR_SET_PDEATHSIG(SIGKILL)`. Call this function on a thread
/// that lives as long as the child.
///
/// # Errors
/// * `SandboxUnavailable` - If Landlock is unavailable
/// * `NetworkSetupFailed` - If the proxy listeners do not arrive
/// * `SpawnFailed` - If the spawn or the supervisor setup fails
pub(crate) fn spawn_linux(
    config: &SandboxConfig,
    cmd: &str,
    args: &[String],
    env: &std::collections::HashMap<String, String>,
    path_dirs: &[PathBuf],
) -> Result<Spawned, SandboxError> {
    let enforce = !config.no_enforcement;

    // The FUSE areas. Landlock gives all rights on each FUSE
    // root, and the FUSE server applies the grants instead. The server
    // writes each file in place.
    let areas: Vec<PathBuf> = if enforce {
        match &config.file_areas {
            crate::FuseAreas::OutsideBase => default_fuse_areas(child_home(config).as_deref()),
            crate::FuseAreas::Listed(list) => list.clone(),
        }
    } else {
        Vec::new()
    };

    // The files below `/sys` of the base, read one time for this spawn.
    let read_files = base_read_files();
    let pid = std::process::id();

    // ProxyOnly: the child makes the proxy listeners in its network namespace
    // and sends them over a socket pair. It resolves names through the proxy
    // DNS on 127.0.0.1:53.
    let is_proxy = matches!(config.network, NetworkMode::ProxyOnly { .. });
    let proxy_sockets = if is_proxy {
        Some(crate::linux_proxynet::ProxySocketsSetup::new()?)
    } else {
        None
    };
    // The `resolv.conf` of the proxy, and the path at which the child must
    // find it. The parent reads the symbolic link chain of
    // `/etc/resolv.conf` here, before the tmpfs of the child hides the
    // target of the link. The Landlock rules need the path too, so this
    // comes before the ruleset.
    let resolv_src: Option<PathBuf> = if is_proxy {
        Some(crate::linux_proxynet::resolv_conf()?)
    } else {
        None
    };
    let resolv_dst: Option<PathBuf> = if is_proxy { resolv_mount_point() } else { None };
    let (ruleset, fuse_policy) = landlock_rules(
        config,
        path_dirs,
        &read_files,
        resolv_dst.as_deref(),
        &areas,
        enforce,
    )?;

    let Namespaces {
        net_flag,
        pid_flag,
        unshare_flags,
    } = Namespaces::of(config, enforce, is_proxy);
    let has_mntns = unshare_flags & libc::CLONE_NEWNS != 0;

    // SAFETY: getuid/getgid have no preconditions.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };

    let mut mounts = MountPlan {
        make_private: has_mntns,
        private_proc: pid_flag != 0,
        ..MountPlan::default()
    };
    // The private temporary and runtime directories. An area below a
    // private directory (the home directory of a test) comes back before
    // FUSE covers it, because a mount needs a target that exists.
    let mut private = if enforce {
        plan_private_dirs(config, path_dirs, &areas, uid)
    } else {
        PrivatePlan::default()
    };
    mounts.private_dirs = std::mem::take(&mut private.mounts);
    mounts.private_binds = std::mem::take(&mut private.binds);
    if let (Some(src), Some(dst)) = (&resolv_src, &resolv_dst) {
        // The mount is read-only: the file is shared with other pent
        // processes.
        mounts
            .private_binds
            .extend(resolv_bind(src, dst, &private.covered));
    }
    let runtime_mask = plan_masks(&mut mounts, config, uid, &private, enforce);

    let recorder = start_supervisor(config, enforce, net_flag, runtime_mask.as_slice())?;

    let (files, files_child) = file_areas(config, &areas, fuse_policy, recorder.as_ref())?;

    let plan = ChildPlan {
        // The PID fits in pid_t: the kernel limit is 2^22.
        #[allow(clippy::cast_possible_wrap)]
        parent_pid: pid as libc::pid_t,
        unshare_flags,
        uid_map: format!("{uid} {uid} 1\n").into_bytes(),
        gid_map: format!("{gid} {gid} 1\n").into_bytes(),
        proxy_sockets: proxy_sockets.as_ref().map(|p| p.child),
        mounts,
        cwd: if has_mntns {
            to_cstring(&config.cwd)
        } else {
            None
        },
        bring_up_lo: config.network == NetworkMode::LocalhostOnly || is_proxy,
        no_new_privs: ruleset.is_some() || recorder.is_some(),
        ruleset,
        recorder: recorder.as_ref().map(|r| r.child.clone()),
        files: files_child,
        orphans: if enforce { Orphans::End } else { Orphans::Keep },
    };

    let effective_env = if is_proxy {
        proxy_env(env, crate::linux_proxynet::child_proxy_addr())
    } else {
        env.clone()
    };

    let mut command = sandbox_command(cmd, args, &config.cwd, &effective_env, plan);
    let spawn_result = command.spawn();
    // Drop the closure (and with it the ruleset fd).
    drop(command);
    // Drop the parent copy of the socket end of the child. The supervisor
    // then sees EOF if the child died before it sent the listener.
    let events = recorder.map(crate::linux_watch::RecorderSetup::into_events);
    // Without a decider the supervisor makes no event. The caller gets no
    // channel, so it starts no reader. The supervisor then sends into a
    // closed channel and ignores the error. A decider makes an event for
    // each question, so `pent denials` shows the refusals of the questions.
    let events = if config.decider.is_some() || config.file_decider.is_some() {
        events
    } else {
        None
    };

    let child = spawn_result.map_err(SandboxError::SpawnFailed)?;
    finish_spawn(child, proxy_sockets, files, events)
}

/// The Landlock ruleset of the child, and the grants that the FUSE server
/// applies.
///
/// # Errors
/// Returns `SandboxUnavailable` if Landlock is unavailable.
fn landlock_rules(
    config: &SandboxConfig,
    path_dirs: &[PathBuf],
    read_files: &[PathBuf],
    resolv_dst: Option<&Path>,
    areas: &[PathBuf],
    enforce: bool,
) -> Result<(Option<PreparedRuleset>, Option<Arc<AccessPolicy>>), SandboxError> {
    // Landlock ruleset: created in the parent, rules applied in the child.
    let ruleset = if enforce {
        let mut rs = PreparedRuleset::create()?;
        add_ruleset_rules(&mut rs, config, path_dirs, read_files, resolv_dst);
        // One rule with all rights on each FUSE root. The child opens the
        // path after the FUSE mounts, so the rule binds to the FUSE root
        // and covers each graft and each new inode below it.
        for area in areas {
            rs.add_rule(area, access::ALL);
        }
        Some(rs)
    } else {
        None
    };
    // The grants that the FUSE server applies: the same rules, without the
    // rules of the FUSE roots.
    let fuse_policy = if areas.is_empty() {
        None
    } else {
        let mut policy = AccessPolicy::for_fuse();
        add_ruleset_rules(&mut policy, config, path_dirs, read_files, resolv_dst);
        Some(Arc::new(policy))
    };
    Ok((ruleset, fuse_policy))
}

/// The namespaces of the child: the flags of `unshare(2)`.
struct Namespaces {
    /// `CLONE_NEWNET`, or 0 when the network is `Unrestricted`.
    net_flag: libc::c_int,
    /// `CLONE_NEWPID`, or 0 when the child keeps the PID namespace.
    pid_flag: libc::c_int,
    /// All the flags of `unshare(2)`.
    unshare_flags: libc::c_int,
}

impl Namespaces {
    /// The namespaces of a spawn of `config`.
    fn of(config: &SandboxConfig, enforce: bool, is_proxy: bool) -> Self {
        // Namespaces.
        let net_flag = match config.network {
            NetworkMode::Unrestricted => 0,
            _ => libc::CLONE_NEWNET,
        };
        // A new PID namespace hides the processes of the host, so the child
        // cannot read `/proc/<pid>/cmdline` of another process of the user.
        //
        // The namespace needs the private `proc` mount: a child in a new PID
        // namespace with the `/proc` of the host sees the PIDs of another
        // namespace, which confuses each tool that reads it. Thus the two go
        // together, and the probe answers before the `unshare`. In a container
        // the kernel refuses the mount, and pent then runs the command without
        // the protection and names what the command can see; see
        // [`ProcIsolation`].
        let pid_flag = pid_namespace_flag(
            if enforce {
                PidNamespace::Wanted
            } else {
                PidNamespace::NotWanted
            },
            isolation_for_spawn(),
        );
        let unshare_flags = if enforce {
            libc::CLONE_NEWUSER | libc::CLONE_NEWNS | net_flag | pid_flag
        } else if net_flag != 0 {
            let ns = if is_proxy { libc::CLONE_NEWNS } else { 0 };
            libc::CLONE_NEWUSER | net_flag | ns
        } else {
            0
        };
        Self {
            net_flag,
            pid_flag,
            unshare_flags,
        }
    }
}

/// The FUSE areas of the spawn, with the receiver of the parent and the
/// part of the child.
///
/// # Errors
/// Returns the error of [`crate::linux_graft::FileAreasSetup::new`].
fn file_areas(
    config: &SandboxConfig,
    areas: &[PathBuf],
    fuse_policy: Option<Arc<AccessPolicy>>,
    recorder: Option<&crate::linux_watch::RecorderSetup>,
) -> Result<
    (
        Option<crate::linux_graft::FileAreasSetup>,
        Option<crate::linux_graft::FileAreasChild>,
    ),
    SandboxError,
> {
    // The FUSE areas. The receiver thread starts before the spawn: the
    // child waits for the first `GETATTR` of each root.
    Ok(if areas.is_empty() {
        (None, None)
    } else {
        let policy = fuse_policy.map(|grants| crate::linux_graft::FilePolicy {
            grants,
            decider: config.file_decider.clone(),
            events: recorder.map(crate::linux_watch::RecorderSetup::sender),
        });
        let (setup, child) = crate::linux_graft::FileAreasSetup::new(areas, policy)?;
        (Some(setup), Some(child))
    })
}

/// Receive the proxy listeners and the FUSE areas of the child that
/// `spawn` started. Without them the child stops.
///
/// # Errors
/// Returns the error of the proxy listeners or of the FUSE areas.
fn finish_spawn(
    mut child: std::process::Child,
    proxy_sockets: Option<crate::linux_proxynet::ProxySocketsSetup>,
    files: Option<crate::linux_graft::FileAreasSetup>,
    events: Option<std::sync::mpsc::Receiver<pent_rules::WatchEvent>>,
) -> Result<Spawned, SandboxError> {
    // `spawn` returns after the `exec` of the child, so the child has sent
    // its proxy listeners.
    let proxy_listeners = match proxy_sockets.map(|p| p.receive()).transpose() {
        Ok(listeners) => listeners,
        Err(e) => {
            // The child runs without its proxy; stop it. A failure means that
            // it has already exited.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    let files = match files
        .map(crate::linux_graft::FileAreasSetup::finish)
        .transpose()
    {
        Ok(files) => files,
        Err(e) => {
            // The child runs without its areas; stop it. A failure means
            // that it has already exited.
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    Ok(Spawned {
        child,
        proxy_listeners,
        events,
        files,
    })
}

/// The command of a spawn: `cmd` with `args` in `cwd`, with the
/// environment `env` and nothing else, and with the `pre_exec` hook of
/// `plan`.
fn sandbox_command(
    cmd: &str,
    args: &[String],
    cwd: &Path,
    env: &std::collections::HashMap<String, String>,
    plan: ChildPlan,
) -> Command {
    let mut command = Command::new(cmd);
    command.args(args);
    command.current_dir(cwd);
    command.env_clear();
    command.envs(env);
    command.stdin(Stdio::inherit());
    command.stdout(Stdio::inherit());
    command.stderr(Stdio::inherit());
    // SAFETY: `ChildPlan::run` uses only async-signal-safe raw system calls
    // on data prepared before fork.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        command.pre_exec(move || plan.run());
    }
    command
}
