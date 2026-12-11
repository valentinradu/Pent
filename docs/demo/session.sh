#!/usr/bin/env bash
# The tmux session of the README demo: pentd at the top left, a shell for
# the program at the top right, and pent monitor at the bottom. The session
# has its own home and runtime directory, so it uses no rule of yours.
set -euo pipefail

demo=$(mktemp -d)
export HOME="$demo/home/you"
export XDG_RUNTIME_DIR="$demo/run"
export EDITOR=nvim
mkdir -p "$HOME/projects/demo" "$HOME/notes" "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
printf 'export EDITOR=nvim\nexport GITHUB_TOKEN=ghp_example\n' > "$HOME/.bashrc"
printf 'buy milk\n' > "$HOME/notes/todo.txt"
cd "$HOME/projects/demo"

t() { tmux -L pent-demo -f /dev/null "$@"; }
t new-session -d -s demo -x 160 -y 45 "pent daemon -v"
t set -g status off
t set -g pane-border-status top
t set -g pane-border-format " #[bold]#{pane_title} "
t set -g pane-active-border-style fg=cyan
t set -g allow-rename off
t select-pane -t 0 -T "pentd"
t split-window -h -t 0 "env PS1='\$ ' bash --norc --noprofile"
t select-pane -t 1 -T "your program"
t split-window -v -f -l 32 "sleep 1; pent monitor"
t select-pane -t 2 -T "pent monitor"
t select-pane -t 1
exec tmux -L pent-demo -f /dev/null attach -t demo
