# A hook for Claude Code

When pent refuses an access, the tool of Claude Code gets only a permission
error. The hook `pent-denials.sh` tells the model what pent refused, after
each tool call.

## What it does

The hook runs after each tool call (`PostToolUse`). It runs
`pent denials --new`, which shows only the refusals that are new, or that
came again, since the last `pent denials --new` of the run. When there is
one, the hook prints JSON with `hookSpecificOutput.additionalContext`.
Claude Code gives that text to the model next to the result of the tool.
The tool call does not fail and is not blocked. With no new refusal, or
outside `pent run`, the hook prints nothing.

The plain output of a `PostToolUse` hook does not reach the model, so the
hook uses JSON. Claude Code keeps at most 10,000 characters of the text.

## Install it

1. Copy `pent-denials.sh` to `~/.claude/hooks/` and make it executable.
   It needs `jq`.
2. Add the hook to `~/.claude/settings.json`:

   ```json
   {
     "hooks": {
       "PostToolUse": [
         {
           "matcher": "*",
           "hooks": [
             { "type": "command", "command": "~/.claude/hooks/pent-denials.sh", "timeout": 10 }
           ]
         }
       ]
     }
   }
   ```

3. Run Claude Code in pent: `pent run -w -- claude`.

The hook runs in the sandbox, as each program of Claude Code does. `pent`
there talks only to `agent.sock` of the run: it can read the refusals of
the run, and it cannot allow anything.

## What the model sees

```
pent refused these accesses after the last tool call:
  2026-12-09T00:51:56Z  read /home/u/.aws/credentials  by cat  (the deadline of question 3kfd2a)
A refused access failed in the tool with a permission error. `pent denials` lists each refusal of the run, and `pent skip ID REASON` sends an open question to the human with a reason.
```

The test `the_claude_code_hook_reports_each_new_refusal_one_time` in
`crates/pent/tests/containment_doc_claims.rs` runs the hook in a real run.
