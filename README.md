# Pent

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
![Platform: Linux](https://img.shields.io/badge/Platform-Linux-blue.svg)

Pent runs a program in a sandbox that starts almost empty. The program
can use the system programs and libraries, `/etc` and its own `/tmp`.
Your home directory, the network and the sockets of your machine are
closed.

When the program tries to open something more, the access waits, and pent
asks you. You allow or deny it in a second terminal. Then the program
continues. Pent keeps your answer as a rule if you want, so the next run
asks less.

Use pent for a tool that you do not fully trust: a coding agent, a build
script, a package that you just installed.

![pent: pentd at the top left, a program at the top right, pent monitor at the bottom](docs/demo/demo.gif)

In the demo, `ls ~` waits until the monitor allows it. Then a script tries
to add a line to `~/.bashrc`. The monitor shows a warning, `space` opens the
file read-only in the editor, and `d` denies the write.
[docs/demo](docs/demo) has the script of the recording.

## A first run

Open three terminals.

**Terminal 1** runs pentd, the daemon that holds the questions. `-v` shows
what it does. (`pent run` also starts pentd when it does not run.)

```bash
pent daemon -v
```

**Terminal 2** shows the questions:

```bash
pent monitor
```

**Terminal 3** runs a program in the sandbox:

```bash
pent run -- ls ~
```

`ls` stops, because it must list your home directory. The monitor shows
the request in its **Requests** tab. `pent questions` shows the same
request as text:

```
m6whwr  ls  list /home/you
    program ls, session dqq2r7, asked 2026-12-10T20:40:56Z
    place: the home directory of the user
    process: "ls" "/home/you"
    directory: "/home/you/projects/demo"
    --width 0  list /home/you
```

Press `a` in the monitor, and `ls` prints your home directory. Press `d`,
and `ls` gets "Permission denied". The access waits until you answer:
no question fails at a deadline.

## The monitor

| Key | Action |
|---|---|
| `j` / `k` | Select the next or the previous question. |
| `h` / `l`, or `0`–`9` | Change the width: the file, the directory, the subtree, or a domain such as `*.example.com`. |
| `s` | Change the scope: this run, `remember` (a rule), or `remember here` (a rule for this workspace only). |
| `a` / `d` | Allow or deny the question. |
| `A` / `D` | Allow or deny the group of the question. |
| `Enter` or `i` | Show the facts: the place, the process chain, the earlier accesses. |
| `Space` | Open the file of the request in your editor (`$VISUAL` or `$EDITOR`). Quit the editor to come back. |
| `Tab` | Go to the events tab or the rules tab. |
| `q` | Quit. |

When the selection moves without a key from you, an `a` or `d` in the
next 1.5 seconds does not answer. It shows the change, and you press the
key again. Thus a key that you pressed for one question never answers
another.

## Things to try

| Command | What pent asks |
|---|---|
| `pent run -- cat /etc/os-release` | Nothing: `/etc` is in the base. |
| `pent run -- sh -c 'echo alias ll=ls >> ~/.bashrc'` | A write of a shell start file, which runs code later. It shows a warning, and only an answer for that exact file opens it. |
| `pent run -- curl -sI https://example.com` | The DNS query, then the connection to `example.com`. |
| `pent run -- curl -s localhost:8000` | A port on localhost. Start `python3 -m http.server 8000` first. |
| `pent run -- ssh-add -l` | The socket of your SSH agent, with a warning. |
| `pent run -w -- cargo build` | `~/.cargo`, the registry and `crates.io`. `-w` gives the program the current directory. |

Answer the `cargo build` questions with `remember`, then run it again. The
second run asks much less.

Flags answer in advance for one run: `--read PATH`, `--write PATH`,
`--allow DOMAIN`, `--localhost PORT`, `--unix-socket PATH`. With
`--network blocked`, each network access fails with no question. Run
`pent run --help` for each flag.

## Rules

Each program has its own rules, in `~/.local/state/pent/rules/`. The key
is the name of the program (`cargo`, `claude`); `--key NAME` sets another.

```bash
pent rules list                             # the keys that have rules
pent rules show cargo                       # the rules of cargo, with numbers
pent rules forget cargo 3                   # remove rule 3
pent rules profile save rust --from cargo   # copy the rules of cargo into the profile "rust"
pent rules profile use rust rustc           # rustc uses the rules of "rust" too
```

You can also write the file yourself. This file lets `cargo` read and
write the project and reach two domains. Each other access gets a
question:

```toml
# ~/.local/state/pent/rules/cargo.toml
version = 2

[files]
allow.all  = ["~/projects/app/**"]
allow.read = ["~/.cargo/registry/**"]

[network]
allow = ["*.crates.io", "static.rust-lang.org"]
```

`allow.all` is a write and an exec. A `deny` list refuses with no
question, and a deny wins over an allow. `default = "deny"` in an area
refuses each access that no line names, and `only = [...]` in `network`,
`localhost` or `sockets` refuses each access outside the list. Pent keeps
your comments when it adds a line.

For each program, write the same areas in `~/.config/pent/policy.toml`:

```toml
version = 2

[default.files]
deny.all = ["~/.aws/**", "~/.ssh/**"]

[program.cargo.network]
only = ["*.crates.io", "static.rust-lang.org", "github.com"]
```

A project can add its own limits in `.pent.toml` at its root. This file
can only narrow: it denies, asks or filters, and it never allows.

```toml
# ~/projects/app/.pent.toml
version = 2

[files]
deny.read = ["./.env", "./secrets/**"]

[network]
default = "ask"
```

A project policy applies only after you sign it. An agent can edit the
file, and the change does nothing until you sign it again:

```bash
pent key init                    # one time: your key in ~/.config/pent/keys
pent policy sign ~/projects/app  # shows the changes, asks, writes .pent.toml.sig
pent policy explain              # the policies of this folder, in plain words
```

When a `.pent.toml` has no valid signature, `pent run` waits at its start,
and `pent monitor` shows the policy and its changes. Press `S` to sign it,
or `d` to run with the last signed copy. A change that removes a
restriction is red. `pent run --policy=verified` asks nothing and uses the
last signed copy.

To answer from a script, use `pent questions`, then
`pent allow ID [--width N] [--remember [--here]]` or `pent deny ID`.

## Agents

```bash
pent run -w -- claude
```

The agent and each program that it starts run in one sandbox. The agent
cannot allow anything. Inside the sandbox, `pent denials` shows what pent
refused, and `pent justify ID "reason"` sends a question to you with a
reason. [examples/claude-code](examples/claude-code) has a hook that tells
Claude Code what pent refused after each tool call.

With `-w`, the agent can change each file of the workspace, also `.git`
and the build files. Review its work before you run a tool on it.

## Install

On Arch Linux:

```bash
yay -S pent
```

On Debian and Ubuntu:

```bash
curl -fsSL https://valentinradu.github.io/Pent/apt/KEY.gpg \
  | sudo gpg --dearmor -o /etc/apt/keyrings/pent.gpg
echo "deb [signed-by=/etc/apt/keyrings/pent.gpg arch=$(dpkg --print-architecture)] \
  https://valentinradu.github.io/Pent/apt ./" \
  | sudo tee /etc/apt/sources.list.d/pent.list
sudo apt update && sudo apt install pent
```

From the source, with Rust installed:

```bash
make install    # pent goes to ~/.cargo/bin, the man pages to ~/.local/share/man
```

Pent needs Linux with Landlock (kernel 6.2 or later), unprivileged user
namespaces and `/dev/fuse`. It needs no root. `pent check` tells you what
your system gives.

## Configuration

`pent config init` writes `~/.config/pent/pent.toml`. Each section is
optional.

```toml
# A command that pent runs when questions wait.
[notify]
command = ["notify-send", "pent", "a program waits for your answer"]
```

## Security

Pent is a guard rail, not a guarantee. For a program that you believe is
hostile, use a VM. [docs/design/pent.md](docs/design/pent.md) is the
design, and [docs/security](docs/security/) holds each claim with its
test.

## License

MIT, see [LICENSE](LICENSE).
