# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/1.1.0/),
and the versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Pent is below 1.0, so a minor version can break what you have.

## 0.4.0 — 2026-12-12

This release adds policies that you write by hand: a global policy for
each program, and project policies in `.pent.toml` that only narrow and
apply only with your signature. See section 12.1 of
[docs/design/pent.md](docs/design/pent.md).

### Added

- **The global policy:** `~/.config/pent/policy.toml`, in the format of
  the rule files, with `[default.AREA]` for each program and
  `[program.KEY.AREA]` for one program. Pent only reads it.
- **Defaults:** each area (`files`, `network`, `localhost`, `sockets`) can
  have `default = "allow"`, `"ask"` or `"deny"` for an access that no rule
  names. A default of `allow` never allows a sensitive access.
- **`only` lists** for `network`, `localhost` and `sockets`: an access
  outside the list is a deny.
- **Project policies:** `.pent.toml` in the workspace or in a parent
  folder. It can only narrow: `deny`, `only` and a `default` of `ask` or
  `deny`. `./` is the folder of the file.
- **Signatures of project policies:** a project policy applies only with
  an SSH signature of your key. `pent key init` makes the key, and
  `pent policy sign`, `verify`, `explain` and `forget` manage the
  signatures. A change of the file does nothing until you sign it again;
  until then a run uses the last signed copy.
- **The approval at the start of a run:** when a `.pent.toml` has no valid
  signature, `pent run` waits, and `pent monitor` shows the policy and its
  changes. `S` signs it, and `d` runs with the last signed copy.
  `pent run --policy=verified` asks nothing.
- **The layers in `pent monitor`:** the details of a request name the
  layers of its run, the event of a refusal by a policy names the file
  and the line, and the rules tab shows the global policy and the
  project policy of each live session.

### Removed

- **The advisor model.** It was too slow on a normal machine. The keys
  `r` and `R`, the section `[advisor]` of `pent.toml`, the advice in
  `pent questions` and the advisor check of `pent check` are gone. You
  decide each question. Remove `[advisor]` from your `pent.toml`.
- **The messages for old keys of `pent.toml`.** An unknown key is now a
  plain error that names the file and the key.

### Changed

- **The rule files are version 2.** Each area (`files`, `network`,
  `localhost`, `sockets`) has `allow` and `deny` lists, and a file list
  has a key for each kind (`allow.read`, `deny.all`). `~` is the home
  directory, and `[workspace."PATH".AREA]` holds the rules of one
  workspace. A human or an agent can write the file by hand. Pent writes
  `# added YYYY-MM-DD` above each line that it adds, and it keeps your
  comments. Pent does not read a file of version 1: remove the old files
  in `~/.local/state/pent/rules/` and `~/.local/state/pent/profiles/`.
- **A deny always wins** over an allow, also over an exact allow inside
  its width. Before, the most specific rule won.
- **`pent rules show`** gives the number, the decision and the target of
  each rule, with no source and no date.
- **The channel of the agent in the sandbox:** `agent.sock` is now
  `run.sock`, `PENT_AGENT_SOCK` is now `PENT_RUN_SOCK`, and `pent skip ID
  REASON` is now `pent justify ID REASON`. `pent questions --json` writes
  a justification as `{"justify":{...}}`. Update a hook that uses the old
  names, for example the hook in `examples/claude-code`.
- **The protocol of `pentd.sock` is version 5.** Restart pentd after the
  update (`systemctl --user restart pentd`, or end each run).

## 0.3.0 — 2026-12-11

This release replaces the flow of record, review and trust with questions
while the program runs. See [docs/design/pent.md](docs/design/pent.md).
Your profiles of 0.2.x are not used: each program starts from the base.

### Added

- **Questions during the run.** A new access waits, and you answer in
  `pent monitor` (or `pent allow ID`, `pent deny ID`). Each answer has a
  width (a file, a directory, a subtree, a domain wildcard) and a scope
  (this run, `remember`, `remember here`). A question has no deadline: the
  access waits until you answer, or until the program stops to wait.
- **pentd,** one daemon for each user. It holds the questions, the writes
  to the rules and a notification hook (`[notify]`).
  `pent run` starts it on demand; `pent daemon` and a systemd user unit
  also start it.
- **Files through FUSE and grafts.** FUSE covers the home directory and the
  other areas outside the base. An answer grafts the real directory, so the
  program continues at native speed.
- **Questions for domains, DNS queries, Unix sockets and ports on
  localhost.**
- **Three classes of paths.** Sensitive files (keys, tokens, shell start
  files) and strong sockets go only to you, with a warning. The files of
  pent are hidden from the program.
- **`agent.sock` for agents.** In the sandbox, `pent denials` shows the
  refusals of the run, `pent denials --new MARK_FILE` only the new ones,
  and `pent skip ID REASON` sends a question to you with a reason. The agent
  cannot allow. `examples/claude-code` has a hook for Claude Code.
- **An optional advisor model** behind a local llama.cpp server. It says
  what each request is, sums up the start of a normal file or the names of
  a directory, and recommends allow or deny. `r` accepts its recommendation
  for one request, and `R` twice for all (never a sensitive one). The
  program can steer the model: read the request before you accept.
- **The facts of a question and groups** in `pent monitor`: the place, the
  process chain, the earlier accesses, and one key for a group of questions.
- **Profiles** (`pent rules profile`): named sets of rules that keys use.
- **Rules for one workspace** (`--remember --here`).
- **`space` in `pent monitor`** opens the file of a request in your editor
  (`$VISUAL` or `$EDITOR`); vi, vim and nvim open it read-only.
- **A new look for `pent monitor`.** The waiting questions are
  "requests", with a colour for each kind, the wait time, and the details
  at the right on a wide terminal.

### Changed

- **`-w` gives the workspace for one run.** Without it, the workspace is
  not in the base.
- **The rules** are one TOML file for each key in
  `~/.local/state/pent/rules/`. `pent rules list`, `show` and `forget`
  read and change them.
- **The protocol of `pentd.sock` is version 3.** A pentd of an older
  version and a new pent say that the versions differ. Stop the old pentd
  after an upgrade.

### Fixed

- **The monitor says "the selection changed" less often.** A change that
  stayed on the screen for 1.5 s needs no second key. New facts of the
  selected question (the process chain, the directory) are no change.
- **Ctrl-C stops a program that waits for a question about a file.**
  Before, the program stayed until the deadline (120 s). A program that
  catches SIGINT itself (Python, Node) gets `EINTR` for the call, and its
  handler runs. Only SIGHUP, SIGINT, SIGQUIT and SIGTERM end the wait: a
  resize (SIGWINCH), the end of a child (SIGCHLD) or Ctrl-Z keep it.
- **No question fails at a deadline.** Before, a file, a socket or a port
  failed after 120 s, a proxy connection after 20 s and a DNS query after
  4 s, while you read the question. Now each access waits until you
  answer, or until the program stops to wait: the process ends, a signal
  ends the call, or the client closes the connection. A DNS query over
  UDP waits at most 12 s, because UDP gives no sign that the resolver
  stopped; the question stays open, and the next try gets the answer.
- **The Debian package** installs the man page of each command. It named
  the pages of removed commands, so `cargo deb` failed on a clean build.

### Removed

- **The old flow:** `pent watch`, `pent trust`, `pent untrust`,
  `pent profile`, the review and `--trace`. The overlay of the files and
  the trap of `openat` are gone too.
- **Pent runs on Linux only.** The release has no binary for another
  platform, and the Homebrew tap gets no update. A build for another
  platform stops with the error "pent runs on Linux only".

## 0.2.1 — 2026-10-28

This release makes two runs of `pent watch` safe, and it says what a watch
run cannot see behind a port on localhost.

### Fixed

- **One watch run of a profile at a time.** Two runs of `pent watch` for
  one profile at the same time broke each other: the second run deleted
  the log of the first one, the first run then made its summary from the
  events of the second run, and both wrote the same draft. A second run of
  the same profile now stops at once, before it asks anything, and the
  message names the process of the first run. Runs of other profiles do
  not wait. The lock is the file `~/.local/state/pent/watch/<name>.lock`.

### Changed

- **A warning for the ports on localhost in watch mode.** A default watch
  run opens each port on localhost, and a program can give its work to a
  service on your machine through such a port. The interface of
  `opencode`, for example, connects to the `opencode` service that runs
  outside pent, so a watch run records only the interface. The ports stay
  open, but the banner, the summary, the draft and the item of each
  reached port now say that pent does not record what the program behind
  the port does. A port of such a service in a profile lets `pent run`
  drive that program with all your rights, so read the item before you
  accept it.

## 0.2.0 — 2026-10-28

This release lets a program reach a service on the loopback of your
machine, such as a database or a local model server. Before, the sandbox
always closed the loopback, and watch mode did not record the attempt.

### Added

- **Rules for the ports on localhost.** A profile opens a TCP port of the
  loopback of the host with `[network] localhost = [5432]`, and
  `pent run --localhost <port>` opens one for a single run. A server that
  the command starts itself works with no rule.
- **Watch mode records the ports on localhost.** A default watch run opens
  each port and records each connection. The review shows the ports in the
  section "Localhost ports" and does not select them for you.
- **A guard for the control ports.** A program that reaches the Docker API
  (2375, 2376), the debug port of a browser (9222) or the Node.js inspector
  (9229) can run code on your machine. The watch guard blocks these ports,
  and the review shows them under "Blocked by the guard". A profile can
  still name such a port.

### Changed

- **`--network blocked` closes the ports on localhost too**, also the ports
  of the profile, and pent says so. A network that is blocked only because
  the profile has no domains keeps the ports of the profile.
- **The proxy names the fix for a closed port.** A request for `localhost`
  or for a loopback address on a closed port gives the hint
  `--localhost <port>`, not the setting that opens each private network.
  For an embedder of `pent-proxy`, the refusal is the new variant
  `TraceEvent::LocalhostClosed { message, port }`; a `match` on
  `TraceEvent` needs the new arm.
- **The proxy never connects to its own listeners** (the proxy port and the
  DNS port), so a request cannot go through pent twice.

### Fixed

- `pent run --trace` did not record a read of a path that the overlay hides
  when the program tested the path before it opened it. uutils `cat`, the
  `cat` of Ubuntu 26.04, does this. The recorder now also traps the calls
  that test a path (`stat`, `access` and the like) in that case, so
  `pent trust <name> --review` shows the access.

## 0.1.0 — 2026-10-25

This release replaces the profiles that a user wrote by hand with profiles
that pent records, and it rebuilds the containment under them. It changes
how you configure pent, so read "Breaking changes" before you upgrade.

### Added

- **Watch mode.** `pent watch -- <command>` runs the command, records each
  file that it opens and each host that it reaches, and makes a draft
  profile from the record. You never write a path by hand.
- **A review that you can read.** The end of a watch run shows a short list
  of rules, not a list of system calls: an access to many files in one
  directory becomes one rule, a cache becomes one rule, and each rule
  carries the reason it exists. You accept a group with one key, or you pick
  a rule by its number.
- **A guard in watch mode.** Watch mode does not sandbox the command, but
  the kernel still stops the dangerous accesses: a read of a credential (an
  SSH key, a cloud credential, a keyring, a password store), a write that
  makes code run later (a shell start file, an autostart entry, a directory
  of `PATH`), and a write to the files of pent. Each attempt is in the
  summary, and the review does not accept one unless you say so.
- **`pent trust <name>`** shows a draft and moves it into the profile store,
  and **`pent trust <name> --review`** adds the accesses that a run denied.
  **`pent untrust`** takes the trust back. **`pent profile list|show|rm`**
  manages the store.
- **A trust hash.** Pent applies a profile only while its bytes match the
  bytes that you accepted. A profile that changed needs your word again.
- **Unix socket rules.** A profile names the sockets that the command can
  reach (`[filesystem] unix_sockets`), and `pent run --unix-socket` adds one
  for a single run. A socket that no rule names is not reachable.
- **Network options for watch mode.** `pent watch --allow <domain>` and
  `pent watch --network <mode>` record a run with the network closed or with
  a short allowlist.
- **A trace that says what to do.** `pent run --trace` writes each denial to
  `~/.local/state/pent/trace/<profile>.log`, with the flag or the command
  that would allow it.

### Changed

- **Linux needs no privilege.** The proxy no longer needs `CAP_NET_ADMIN`:
  the command makes the listening sockets in its own network namespace and
  passes them out. The installers no longer run `setcap`.
- **The command gets its own `/tmp`, `/var/tmp` and `/run`.** Pent binds
  back only what the session needs, so the sockets of the daemons of the
  host (the system message bus, a VPN control socket, a terminal
  multiplexer) are out of reach. This closes a route that reached the
  network past the proxy.
- **The command gets its own PID namespace and its own `/proc`**, so it sees
  only the processes of the sandbox and cannot read the command line of your
  other programs. Where a container runtime hides a part of `/proc`, the
  kernel refuses the mount; pent then runs without the namespace and says
  so.
- **Landlock is a hard requirement** (ABI 3, Linux 6.2 or later). An earlier
  version ran with no filesystem limit when the kernel had no Landlock, and
  said nothing.
- The settings keep only the tunables of the proxy and the mounts. A mount
  is read-only unless you write `readonly = false`.

### Removed

- **The built-in profiles (`@claude`, `@npm`, `@git`, …)** and
  `pent config add|rm`. Record what your tool needs with `pent watch`.
- **The project file `.pent/pent.toml`** and every local setting. A profile
  is global, and the command names it. A repository that you clone can no
  longer widen your sandbox.
- `pent run --config` and `--no-config`.

### Fixed

Two rounds of a security audit, with a test for each finding. The reports
are in [`docs/security`](docs/security/). Among them:

- The flush of the overlay followed a symbolic link, so a command could make
  pent copy a file from outside the sandbox into the workspace.
- A denial in the summary did not always mean a denial in the kernel: a key
  behind a symbolic link, and a key that the command made during the run,
  were readable while the summary said "blocked".
- The review could grant a credential: a file that the command made in
  `~/.ssh` stood in the accepted list and in the blocked list at once, and
  the default key accepted it.
- A second thread could change the address family of a connection after pent
  read it, and reach a Unix socket that no rule named.
- `pent run --trace` wrote its log in the workspace, where the command could
  put a symbolic link and make pent write to another file.
- A removed profile kept its approval, so a new file with the same bytes at
  that path counted as trusted.
- The proxy cleared the truncation bit of a DNS answer, so a client took a
  part of an answer for the whole one.

### Known limits

- Landlock does not control a connection to a Unix socket that has a path.
  Pent performs each permitted connection itself and hides the sockets that
  no rule names, which covers the ones it knows.
- A wildcard domain lets a program put data in the name of a subdomain, and
  the proxy reads the server name of a TLS connection but not the bytes
  inside it.

See [`docs/security/README.md`](docs/security/README.md) for the full list
and for the test that holds each one.

## 0.0.5 and earlier

No changelog. See the history of the repository.
