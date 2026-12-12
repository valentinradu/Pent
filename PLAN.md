# The plan for the release after 0.3.0 (0.4.0)

Delete this file when each step is done. After each step, the user runs
`/code-review`, and we fix each finding before the next step.

## The model of the policies

- **Authority comes from reachability.** The program in the sandbox cannot
  see the files of pent. It can write a file in the project.
- **The global policy can widen.** Only the user writes it: the policy by
  hand and the remembered answers, also `remember here`.
- **A project policy can only narrow.** It is `.pent.toml` in a folder. It
  applies only when a trusted key signed its exact content.
- **The strictest layer wins.** The order of strictness is allow, then
  ask, then deny. The order of the layers is the base and the guard list,
  then each signed project policy, then the global policy and the
  remembered answers, then a question. A deny always wins.
- **A signature is the sign-off of a human.** An agent can edit
  `.pent.toml`. The new content does nothing until the user signs it.

## Steps

### 0. Remove the advisor (done)

Commits `fb5f418` to the removal of the old keys, on `next`.

### 1. The policy format, version 2

- **The sections:** `[default]` for each program, and `[program.KEY]` for
  one program.
- **The areas:** `files`, `network`, `localhost` and `sockets`. Each area
  has these keys:
  - `default`: `allow`, `ask` or `deny`;
  - lists: `read`, `write`, `exec` and `deny` for files; `allow`, `deny`
    and `only` for the other areas.
- **A path** starts with `/`, `~/` or `./`. The prefix `./` means the root
  of the project, and it is valid only in a project file.
- **The global file:** `~/.config/pent/policy.toml`.
- **The remembered answers** stay in `~/.local/state/pent/rules/KEY.toml`,
  in the new format.
  - `remember here` writes a section `[workspace."PATH"]` there.
  - Pent adds each answer to the correct list with `toml_edit`, and it
    keeps the comments. A comment after each line gives the date and the
    source.
- **No conversion.** Below 1.0, pent keeps no compatibility. A rule file
  of version 1 gives the version error, and the user deletes it.
- **The tests:** the parse, the round trip, and each refused form. The fuzz target `rule_file` reads the new format. Run the
  fuzz target only when the user asks.

### 2. The evaluator of the layers

- One function computes the effective verdict: the strictest verdict of
  the layers, and the source of that verdict (file, section, key).
- A list `only` is a filter: an access outside it is a deny.
- The grants of `pent run` (Landlock and the grafts) come from the
  effective verdict. A deny of the project in a granted width becomes a
  hole, as a sensitive place is now.
- The tests: a table of layers with the expected verdicts. A project can
  never change ask or deny to allow.

### 3. The project file

- **Where pent looks:** `.pent.toml` at the root of the workspace, and in
  each parent folder up to the home directory. Each file only narrows, so
  pent applies all of them together.
- **The parse is narrow-only.** A key that allows (`allow`, `read`,
  `write`, `exec`, or a default of `allow`) is an error that names the
  line: "a project file cannot allow".
- **`./` paths** are relative to the folder of the file.

### 4. The signatures

- **The format:** an SSH signature (`sshsig`), with Ed25519 and the
  namespace `pent-policy`. This is the format of `ssh-keygen -Y sign`, so
  `ssh-keygen -Y verify` can check a signature without pent.
- **The key of the user:** `pent key init` makes
  `~/.config/pent/keys/id_ed25519`, with mode 0600. The files of pent are
  hidden in the sandbox, so no program in the sandbox can read the key.
  Pent never signs with a key of `ssh-agent`: a run can get access to the
  socket of the agent.
- **The trusted keys:** `~/.config/pent/allowed_signers`, in the format
  of OpenSSH. It holds your key, and the keys of the team if you want.
- **The signature file:** `.pent.toml.sig`, next to the file, in git. The
  signature thus goes with the repository: on another machine, or for a
  teammate who trusts your key, the policy applies with no question.
- **The signed text** is the exact bytes of `.pent.toml`, with one header
  line that pent adds before it signs: the time of the signature.
- **No rollback:** pent keeps the time of the newest valid signature for
  each project folder, in its state directory. It refuses an older
  signature, so a program cannot restore an old signed version.
- **The verified copy:** pent keeps a copy of the last verified content.
  When the file changes or the signature is not valid, pent continues
  with that copy and says so.
- **The commands:**
  - `pent policy sign [DIR]` shows the policy in plain words and the diff
    to the verified copy, asks for a confirmation, and writes the
    signature.
  - `pent policy verify [DIR]` checks the signature and the time.
  - `pent policy explain [DIR]` shows the effective policy in plain words.
- **The tests:**
  - a signature of another key is refused;
  - a changed byte is refused;
  - an older signature is refused;
  - a missing signature keeps the verified copy;
  - pent and `ssh-keygen -Y verify` accept the same signature (the test
    skips when `ssh-keygen` is absent).

### 5. The approval at the start of a run

- **When the project file has no valid signature,** `pent run` waits at
  its start, and pentd queues a question of a new kind: "project policy".
  This happens for a new file, for a changed file, and for a missing
  signature.
- **The monitor** shows the policy and the diff. A line that removes a
  restriction is red: "this change REMOVES a restriction".
- **The keys:**
  - `S` signs with your key: the same as `pent policy sign`.
  - `d` runs with the verified copy, or with no project policy when there
    is no copy.
- **Without a monitor,** `pent run --policy=verified` runs with the
  verified copy and asks nothing.

### 6. The monitor

- **The header of each session** names its layers, for example:
  `cargo · global · .pent.toml (signed 12-12, key rad) · files: ask ·
  net: only crates.io`.
- **Each refusal of a policy** goes to the events tab with its source:
  the file, the section and the key.
- **The rules tab** shows the global policy, the remembered answers and
  the project policy of each session.

### 7. The names of the channel in the sandbox

- **The socket:** `agent.sock` becomes `run.sock`, and `PENT_AGENT_SOCK`
  becomes `PENT_RUN_SOCK`.
- **The command:** `pent skip ID REASON` becomes `pent justify ID REASON`.
- **The Claude Code hook** in `examples/claude-code` changes with them.
- The user asked for better names. Confirm these names before this step.

### 8. The documents and the release

- The design gets a new section on the policies and the signatures.
- `docs/security/` gets new claims, each with a test. They go in a new
  file, `policy.md`, and in `rules.md`.
- The README shows the global policy, a project file, and the steps
  `pent key init` and `pent policy sign`.
- The CHANGELOG gets the 0.4.0 entry. Then the CI, the tag and the
  release.

## Open questions

- **A signed policy that is copied to another project:** does it apply
  there? It only narrows, but the user did not sign it for that folder.
  Proposal: the signed header also holds the name of the project (a field
  `project` in the file), and pent shows it at the first run in a new
  folder.
- **The names in step 7.**
