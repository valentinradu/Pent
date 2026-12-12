# The design of pent

This document is the design of pent: what it does, and why. The documents in
`docs/security/` hold the claims and their tests.

## 1. The idea

A program starts with almost no access. When it needs more, pent asks while
the program runs. The answer is the rule, and pent keeps it for the next run.

- **No profiles to write or to trust.** A rule exists only because someone
  answered a question. A profile (section 12) is only a named copy of rules.
- **The lowest permission by default.** A program with no rules gets only
  the base (section 4).
- **Pent never changes the output of the program.** It writes nothing to the
  terminal of the program and never changes its exit code. The questions go
  to pentd, and a human answers them in `pent monitor`.
- **Pent never lies to the program.** For each access, pent allows it,
  refuses it (`EACCES`), or asks. It never says that an existing file is
  missing, and it never shows an incomplete directory as complete. The one
  exception: the files of pent are hidden (section 5.3).
- **No root and no capability.** Pent needs unprivileged user namespaces and
  `/dev/fuse`. It runs on Linux only.

## 2. The parts

```
            pent run (one for each session)                pentd (one for each user)
 ┌──────────────────────────────────────────────┐   ┌──────────────────────────────┐
 │ namespaces, Landlock, seccomp                │   │ the queue of questions       │
 │ FUSE server + graft helper  (files)          │◄─►│ the open questions           │
 │ supervisor of connect(2)    (sockets, ports) │   │ the writes to the rules      │
 │ proxy and DNS               (network)        │   │ the notification hook        │
 │ lookups in the rules        (fast path)      │   │                              │
 └──────────────────────────────────────────────┘   └──────────────▲───────────────┘
                     ▲                                             │ pentd.sock
                     │ run.sock (denials, deny, justify)           │
              the program (for example claude)        pent monitor, pent allow, scripts
```

- **`pent run` holds the fast path.** It reads the rules itself and talks to
  pentd only when no rule answers.
- **pentd holds the decisions:** the questions, the writes to the rules
  and the notification hook. It does no sandboxing.
- **If pentd fails,** each access that waits gets the error of a refusal.
  The rules still apply.

## 3. A run

1. **The start.** `pent run` makes the namespaces, gives the base, and
   grafts each rule of the program (section 5.4).
2. **The run.** The program uses the base and the rules at native speed. A
   new access goes through the chain of deciders (section 7). An "allow"
   grafts at once, and the program continues.
3. **The end.** The kernel ends the namespaces. Each answer with the scope
   "remember" is already a rule.

## 4. The base

The base is what each run gets with no rule and no question. It holds only
content that is public, or private to the sandbox.

| Area | Access | Why it is safe |
|---|---|---|
| `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` | read, execute | System programs, the same on each machine. |
| `/usr/lib`, `/usr/lib64`, `/lib`, `/lib64` | read | System libraries and the dynamic loader. |
| `/usr/share` | read | Locales, time zones, terminfo. |
| `/nix/store`, `/run/current-system`, `/run/wrappers/bin` | read, execute | Public by design. `NO_NEW_PRIVS` makes the setuid wrappers powerless. |
| `/etc` | read, with `/etc/machine-id` masked | Each secret in `/etc` belongs to root. |
| `null`, `zero`, `full`, `tty`, `pts`, `ptmx`, `urandom`, `random` in `/dev` | the normal access of the device | They hold no data of the user. |
| `/proc` | only the processes of the sandbox | A PID namespace with its own `proc`. |
| `/sys/devices/system/cpu`, the limits of the own cgroup | read | Runtimes size their thread pools from them. |
| `/tmp`, `/var/tmp`, `/dev/shm` | read-write, an empty private tmpfs | Nothing of the host is in them. |

Each other access asks. This includes:

- **the workspace.** `-w` gives the current directory (or `-w=DIR`) for this
  run: list, read, write and exec in its subtree. Without the flag, each
  access in it asks;
- **the home directory,** also the toolchains in it (`~/.rustup`, `~/.cargo`);
- **`/usr/local`, `/opt`, and each directory of `PATH` outside the system
  paths,** for example `~/.local/bin`;
- **the network, DNS, Unix sockets and the ports on localhost.**

With `-w`, the workspace is the work of the program, also `.git` and the
build files. Pent decides a later read of such a file when it happens, if
pent runs the program that reads it. Only two places are special: the files
of pent and the guard list outside the workspace. A link in the workspace
gives no access to a file outside the sandbox.

## 5. Files

### 5.1 How pent sees a file access

Landlock gets its rules one time, at the start, and it gives no event on a
refusal. A seccomp trap on each open costs too much: 12 processes that open
360,000 files take 9.9 s with the trap and 0.7 s without it (section 14).
So pent uses the **mount namespace as the policy**:

- **FUSE finds the misses.** A FUSE filesystem of pent covers each area
  outside the base, for example the home directory.
- **A graft makes an answer fast.** On "allow", a helper bind-mounts the real
  subtree over the FUSE directory. Each later access goes to the real
  filesystem, with no FUSE request.
- **Landlock has one rule on each FUSE root.** The rule also covers each graft
  below the root, and each new inode that a rename makes.

FUSE sees a path one component at a time, so a question comes at the real
access (open, exec, create, listing), not at a lookup.

### 5.2 The five kinds of access

| Kind | The program does | No answer yet | After "deny" |
|---|---|---|---|
| **See** | `stat`, a check of a name that it knows | free: the truth | — |
| **List** | `readdir`: learn names that it does not know | question | `EACCES` |
| **Read** | open for reading | question | `EACCES` |
| **Write** | create, write, `mkdir`, rename, delete | question | `EACCES` |
| **Exec** | run a program | question | `EACCES` |

- **"See" is free.** A missing path gives `ENOENT`, and the create that
  follows asks. A program that guesses `~/.aws/credentials` learns that the
  file exists, but not its content.
- **"List" is a rule of its own.** "list `~`" gives the names, not the
  content. There is no filtered list: a refused listing fails with `EACCES`.
- **A graft gives everything inside it,** listings too.

### 5.3 The three classes of paths

| Class | Examples | Who answers | Width |
|---|---|---|---|
| **Normal** | `~/.cargo/registry`, `~/.cache/foo`, `~/notes` | the human | as the answer says |
| **Sensitive** (the guard list, `pent-rules/src/guard.rs`) | `~/.ssh/id_*`, `~/.aws/credentials`, `~/.config/gh/hosts.yml`, `~/.bashrc` | the human, with a warning | the exact path |
| **Pent** | `~/.config/pent`, `~/.local/state/pent`, `~/.local/share/pent` | nobody | — |

- **A create of a sensitive file asks too.** `gh auth login` creates
  `~/.config/gh/hosts.yml`, so the human gets the question with a warning.
- **A sensitive location is never grafted.** FUSE serves each width that
  holds one, so a program cannot create a token there with no question.
- **The files of pent are hidden** (`ENOENT`), and no answer opens them.
  Else an agent could talk the human into it and control its own sandbox.

### 5.4 Grafts

- **The sources.** Before FUSE covers an area, the helper opens an `O_PATH`
  descriptor of the real directory.
- **A graft** is `open_tree(OPEN_TREE_CLONE)`, `mount_setattr` with
  `MOUNT_ATTR_RDONLY` for a read grant, then `move_mount` over the FUSE
  directory.
- **Only the helper has capabilities**, in the user namespace of the session.
  The program runs in a nested user namespace, so it cannot remove a graft or
  a FUSE mount (`EPERM`).
- **A write in a read graft** gets `EROFS` from the kernel, with no question.
- **The children of a width.** A width that cannot be one graft (it holds a
  directory of pent, or a sensitive file is missing directly in it) stays in
  FUSE. Each safe child directory becomes a graft, at most 64 for each width.
  So `~/.config/git` is native, a new file directly in `~/.config` asks, and
  `~/.config/pent` stays hidden.

### 5.5 The FUSE server

- **The first access goes through FUSE**, also when the graft comes during
  that access. So the server does each operation: open, read, create, write,
  rename, `mkdir`, unlink, `setattr`, exec.
- **One file in a hidden directory.** FUSE serves a grant for one file, for
  example `~/.claude.json`. An atomic write (a temporary file, then a
  rename) works: a temporary sibling gets the answer of its target.
- **Parallel lookups** (`FUSE_PARALLEL_DIROPS`): one open question does not
  block the other accesses in its directory.
- **The negative cache.** A missing name gets a long negative entry. The
  server watches the real directories with inotify and drops an entry when
  the host creates the file, so the answer is never stale.

## 6. The network, Unix sockets and ports

### 6.1 DNS and the proxy

A DNS query itself can carry data out (`secret-data.attacker.com`), so pent
sends no name upstream before an "allow".

- **The question is at the name:** "may claude reach `api.example.com`?".
  After an "allow", pent resolves the name and answers.
- **No deadline.** The query gets no reply until the answer. The resolver
  of the program sends it again or gives up on its own timeout, and a try
  after the answer gets it. **After a "deny"** pent answers `REFUSED`,
  never `NXDOMAIN` for a name that exists.
- **A proxy-aware client** (`HTTPS_PROXY`) sends the name to the proxy. That
  question waits until the answer, or until the client closes the
  connection.
- **The width** is the exact name or a wildcard such as `*.example.com`. A
  wildcard stops at a public suffix (`psl.rs`), so `*.com` is not possible.

The child has its own network namespace with only `lo`. It makes the proxy
listeners and passes them to pent. `/etc/resolv.conf` names only
`127.0.0.1`, and the proxy refuses destinations that are not public. See
`docs/security/network.md`.

### 6.2 Unix sockets and ports on localhost

The supervisor traps `connect(2)`, `sendto(2)`, `sendmsg(2)` and
`sendmmsg(2)` with an address, holds the call and asks: "may claude connect
to `/run/user/1000/docker.sock`?", or "...to `localhost:5432`?". It makes
each allowed connection itself and gives the socket to the program.

- **The call waits until the answer,** or until a signal or the end of the
  task ends it. **After a "deny":** `EACCES` for a socket, `ECONNREFUSED`
  for a port.
- **Strong sockets are sensitive.** `ESCAPE_SOCKETS`, `RESOLVER_SOCKETS`,
  `HOME_AGENT_SOCKETS` (Docker, D-Bus, `nscd`, `systemd-resolved`,
  Tailscale, `ssh-agent`, `gpg-agent`) and `CONTROL_PORTS` (for example the
  debug port of a browser) go only to the human.

## 7. The chain of deciders

Each layer answers `allow`, `deny` or `skip` (the next layer decides).

| Layer | allow | deny | skip |
|---|---|---|---|
| 1. Fixed rules (the base, the pent class) | yes | yes | yes |
| 2. The policy: the flags of `pent run`, the global layer, the projects | yes | yes | yes |
| 3. The agent, through `run.sock` | **no** | yes | yes |
| 4. The human, in `pent monitor` | yes | yes | — |

- **An answer has a width and a scope.** The width: the exact path, the
  parent directory, a subtree, a domain wildcard. The scope: this run,
  `remember`, or `remember here` (section 12).
- **No deadline.** An access waits until the answer, or until the program
  stops to wait: the process ends, a signal ends the call, the client closes
  its connection, or the resolver gives up. The question then stays open,
  and a late answer applies to the next access, or becomes a rule for the
  next run.
- **One question for a group.** An access inside a width that waits already
  waits for the same question.
- **The policy has layers.** The user's layers come first: the flags of
  the run, then the global layer (`~/.config/pent/policy.toml` and the
  remembered answers). A project layer can only narrow. The strictest
  verdict wins: `allow` < `ask` < `deny`. In one layer a deny always wins,
  and a default (`allow`, `ask` or `deny`) decides what no rule names. An
  `only` list refuses each access of its area outside the list. A verdict
  of `ask` goes on to the human.
- **The flags are answers in advance** for one run, not rules: `-w`,
  `--read`, `--write`, `--execute`, `--allow`, `--unix-socket`,
  `--localhost`. `--network blocked` refuses each network access with no
  question.

## 8. No model

**Pent has no model.** The human decides each question, with the facts of
the question (section 11) and the fixed groups of the monitor. A model was
too slow on a normal machine (decision of the user, 2026-12-12).

## 9. Agents

- **`pent run -- claude` is the supported way to run an agent.** Each child
  of the agent, also its file tools, is in the same sandbox.
- **The agent cannot allow.** Inside the sandbox it cannot reach
  `pentd.sock`, the rules or `pent.toml`.
- **`run.sock` is the one channel of the agent.** `pent run` serves it for
  the life of the run, and `PENT_RUN_SOCK` names it. The verbs:
  - `denials`: the refusals of the run;
  - `new_denials MARK`: only the refusals after the mark of the client
    (`pent denials --new MARK_FILE`);
  - `deny ID`: holds for this run and the exact target only;
  - `justify ID REASON`: sends the question to the human, with a reason.

  pentd checks that the question belongs to the session. No verb allows.
- **The agent learns of a refusal** from the error, or from a hook that runs
  `pent denials --new MARK_FILE`. `examples/claude-code` has a hook for
  Claude Code.

## 10. pentd

- **One instance for each user** (`flock` on
  `$XDG_RUNTIME_DIR/pent/pentd.lock`).
- **Three ways to start it:** `pent run` starts it when none runs;
  `pent daemon` runs it in the foreground; a systemd user unit starts it
  with socket activation.
- **A live connection holds it.** A pentd that `pent run` started stops a
  few seconds after the last connection ends. A crash closes the
  connection, so it leaves no count behind.
- **`pentd.sock`** is in `$XDG_RUNTIME_DIR/pent/`, with the mode `0600`, and
  pentd checks the user ID with `SO_PEERCRED`. The protocol is JSON lines.
  The sandbox hides `/run`, so the program cannot reach it.

## 11. `pent monitor` and the notification

- **`pent monitor`** is a terminal screen with three tabs: the requests
  that wait (the open questions), the events of each session, and the
  rules of each key. On a wide terminal the details of the selected request
  stand at the right of the list. `space` opens the file of the request in
  the editor of the user, read-only for vi, vim and nvim.
- **Each question shows its facts**, which pent gets with no model: the
  description of a known place (for example "the package cache of cargo"),
  the chain of the processes with their command lines, the program file,
  the working directory, and the earlier accesses of the program. The facts
  come from the program, so they are untrusted text. A sensitive question
  shows its warning.
- **Groups.** Fixed rules put the questions of one run into groups: one tool
  place, one directory or the directories of one parent, one base domain,
  one program. A group never holds a sensitive question. `A` or `D` answers
  a group with the narrowest width that covers each question, or, for a
  group of a program, with the exact target of each question.
- **The notification is a command hook.** When questions come, pentd runs a
  command of the user, with the number of open questions in `PENT_PENDING`.
  One notification covers a burst.

```toml
[notify]
command = ["sh", "-c", "notify-send -A open=Open pent \"$PENT_PENDING programs need your attention\" | grep -q open && foot -e pent monitor"]
```

## 12. The rules and the policies

- **The key is the root program:** the file name of the program after
  `pent run --`, or `--key NAME`. A rule holds for the whole process tree.
- **The file:** one TOML file for each key in `~/.local/state/pent/rules/`,
  in a form that a human or an agent can write by hand and a human can
  read fast:

  ```toml
  version = 2

  [files]
  default    = "ask"
  allow.read = ["~/.cargo/registry/**"]
  allow.all  = ["~/projects/app/**"]
  deny.all   = ["~/.aws/**"]

  [network]
  allow = ["*.crates.io"]

  [localhost]
  deny = [5432]

  [workspace."~/projects/app".network]
  allow = ["static.rust-lang.org"]
  ```

  Each area has `allow` and `deny` lists, and a file list has a key for
  each kind. Refusals are rules too, so pent does not ask again. Pent
  writes `# added YYYY-MM-DD` above each line that it adds, and an update
  keeps the comments of the user.
- **pentd is the only writer.** The sandbox cannot see the rules.
- **Profiles** are named sets of rules in `~/.local/state/pent/profiles/`.
  `pent rules profile save NAME --from KEY [N...]` copies rules into a
  profile, and `pent rules profile use NAME KEY` links a key to it. At the
  start, `pent run` adds the rules of each linked profile after the rules
  of the key, so a change of a profile reaches each key that uses it.
- **The workspace of a rule.** A rule can hold a workspace: then it holds
  only for a run in that workspace. The workspace of a run is the directory
  of `-w`, else the root of the git repository above the working directory,
  else the working directory. `pent run` finds it before the sandbox starts,
  so the program cannot choose it. `remember` keeps a rule for each
  workspace, and `remember here` for the workspace of the run. The file
  keeps the rules of a workspace in its `[workspace."PATH".AREA]` sections.

### 12.1 The policies and the signatures

- **Authority comes from reachability.** The program in the sandbox
  cannot see the files of pent, so it cannot change the global policy,
  the key, the allowed signers or the signed copies. It can write a file
  in the project.
- **The global policy can widen.** Only the user writes it:
  `~/.config/pent/policy.toml`, in the format of the rule files, with a
  section `[default]` for each program and `[program.KEY]` for one
  program. It joins the remembered answers in the global layer of a run
  (section 7).
- **A project policy can only narrow.** It is `.pent.toml` in the
  workspace or in a parent folder below the home directory: `deny`,
  `only`, and a `default` of `ask` or `deny`. A path can start with `./`,
  the folder of the file. An `allow` is an error.

  ```toml
  # ~/projects/app/.pent.toml
  version = 2

  [files]
  deny.read = ["./.env", "./secrets/**"]

  [network]
  default = "ask"
  ```

  When a project narrows the workspace or a flag, that width leaves the
  static grants, and FUSE and the chain decide each access there.
- **A signature is the sign-off of a human.** A project policy applies
  only with an SSH signature (`sshsig`, Ed25519, namespace `pent-policy`)
  of a key in `~/.config/pent/allowed_signers`. The signed text is a
  header with the absolute folder and the time, and the exact bytes of
  `.pent.toml`, so a copy in another folder has no valid signature. The
  signature is `.pent.toml.sig`, next to the file and in git, and
  `ssh-keygen -Y verify` can check it. `pent key init` makes the key in
  `~/.config/pent/keys/`; pent never signs with a key of `ssh-agent`,
  because a run can reach its socket. In the allowed signers, pent skips
  a line that it cannot apply exactly: another namespace,
  `cert-authority`, a time outside `valid-after` and `valid-before`, an
  unknown option or a key that it cannot read.
- **No rollback.** Pent keeps, for each folder, the time of the newest
  valid signature and a copy of the content that it signed. It refuses an
  older signature, and another text with the same time. A new signature
  always gets a later time, also when the clock goes back. When the file changes, when its signature is missing or
  not valid, or when the file goes, a run uses the signed copy. An agent
  can thus edit `.pent.toml`, and the change does nothing until the human
  signs it.
- **The approval at the start of a run.** When a `.pent.toml` has no
  valid signature, `pent run` sends its text to pentd and waits before the
  program starts. `pent monitor` shows the policy, its changes since the
  last signed copy, and each change that removes a restriction in red.
  `S` signs the text with the key of the user, and `d` runs with the last
  signed copy, or with no project policy. pentd only relays: the run
  checks the signature again after the answer. `--policy=verified`, a run
  with no pentd, and a file that is not valid ask nothing.
  `pent policy sign` does the same on a terminal.
- **The monitor names the layers.** `pent run` sends the layers of its
  policy to pentd, with the signature, the defaults and the `only` lists
  of each one. `pent monitor` shows them with each request of the run. The
  event of a refusal by a policy names the layer and the line. The rules
  tab shows the remembered answers, the global policy and the project
  policy of each live session.

## 13. The command line

| Command | Description |
|---|---|
| `pent run [-w[=DIR]] [FLAGS] -- CMD` | Run a command. The flags are answers in advance for this run. `--policy=verified` uses the last signed copy of a project policy and asks nothing. |
| `pent monitor` | Answer the questions. |
| `pent questions` | List the open questions with their menus (`--json` for a script). |
| `pent allow ID`, `pent deny ID` | Answer one question. `--width N` picks the target in the menu (0 is the exact target), `--remember` keeps a rule, and `--remember --here` keeps it for the workspace of the run. |
| `pent justify ID REASON` | In the sandbox: send a question to the human, with a reason. |
| `pent denials [SESSION]` | Show the refusals of a session, or of each session, up to 5 minutes after its end. In the sandbox: the refusals of the run, or with `--new MARK_FILE` only the new ones. |
| `pent rules list`, `show KEY`, `forget KEY [RULE]` | Read and change the rules. `forget` takes the number that `show` gives. |
| `pent rules profile list`, `show`, `save`, `use`, `unuse`, `delete` | The profiles (section 12). |
| `pent key init` | Make the key of the user that signs the project policies, and trust it. |
| `pent policy sign [DIR]`, `verify`, `explain`, `forget` | Sign the project policy of a folder after a confirmation, check its signature, show the policies of a folder in plain words, or forget the signed copy (section 12.1). |
| `pent daemon` | Run pentd in the foreground. |
| `pent check` | Show what the kernel gives (Landlock, user namespaces, FUSE, the PID namespace). |
| `pent config init`, `show`, `edit` | The global settings. |

## 14. Measured facts

The measurements ran on a Ryzen 5 5600G (12 threads), Linux 7.3, in
November 2026, with `python3 -I e2e/bench-fuse.py` and a release build.

**A seccomp trap on each open** (the `--trace` of 0.2.x), the best of three
rounds:

| Workload | Native | `pent run` | With the trap |
|---|---:|---:|---:|
| Cold `cargo build --workspace` | 14.3 s | 14.7 s | 14.1 s |
| Incremental build | 1.33 s | 1.32 s | 1.67 s |
| 12 processes, 360,000 opens | 0.70 s | 0.62 s | 9.88 s |

**FUSE and grafts.** The home directory is a FUSE area; the workspace,
`CARGO_HOME`, `RUSTUP_HOME` and the opened files are grafts:

| Workload | Native | `pent run` |
|---|---:|---:|
| Cold `cargo build --workspace` | 20.89 s | 23.80 s |
| Incremental build | 2.26 s | 2.15 s |
| 12 processes, 360,000 opens, a graft | 0.66 s | 0.72 s |

- **A graft gives native speed:** after it, FUSE gets no request (10,000
  opens: 0.111 s against 0.107 s natively).
- **A width that only FUSE serves is slower.** After the first open, each
  open costs `OPEN` and `RELEASE`: the same opens took 25.8 s of CPU
  against 4.6 s natively (5.5 s on the clock). Such a width holds a sensitive location, a file of pent or a
  deny rule, or its grant is execute-only, list-only or one file. A cold
  build with the real home took 30.9 s against 31.6 s natively, because a
  build opens each file only a few times.
- **FUSE passthrough is not possible** without privilege: the registration of
  a backing file needs `CAP_SYS_ADMIN` in the initial user namespace.
- **The root inode of a FUSE mount has UID 0**, which has no map in the user
  namespace. So the helper does one `stat` of each mount root, else the
  kernel refuses each write in the root.

## 15. Limits

- **The clock of the program does not stop.** A question waits with no
  deadline, but the program can reach its own timeout (a resolver, a
  client with a connect timeout). The flags and the rules make this rare.
- **The metadata of a guessed name.** A program learns the existence, the
  size and the dates of a path whose name it guesses.
- **Interpreters.** For `python3 script.py`, the program that makes the
  access is `python3`. This matters only for the text of a question.
- **A human can still allow a sensitive access.** The warning is the
  defense. An agent can ask the human in its own chat, outside pent.
- **Pent is a guard rail, not a guarantee.** Use a VM for a program that you
  believe is hostile.
