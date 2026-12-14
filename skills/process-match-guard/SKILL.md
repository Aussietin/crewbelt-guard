---
name: process-match-guard
description: Installs a Claude Code PreToolUse hook that blocks `pkill -f`, `pgrep -f` and `killall -r` before they run, so parallel coding agents stop killing each other's processes (and their own `bash -c` shell). Use when the user runs several agents on one machine, asks to stop agents killing each other's jobs, or sees exit 144 / phantom `pgrep -f` matches.
---

# process-match-guard

A one-file hook for Claude Code. When an agent runs `pkill -f PATTERN`, `pgrep -f`, `killall -r`
(or `--full`, `--regexp`, macOS `killall -m`), the hook denies the call and tells the agent the
safe command instead: `pgrep -x NAME`, `ps -C NAME -o pid,args`, then `kill PID` for a process it
started. The agent retries on its own. Nothing is asked of the user.

Why: `-f` matches the full command line of every process on the machine, so it hits other
agents' jobs. It also matches the agent's own `bash -c '<command>'` shell, so the agent kills
itself mid-command (exit 144) or `pgrep -f` counts itself.

The hook is in `scripts/process_match_guard.py`. Python 3.9+, standard library only, MIT licence.
It fails open: malformed input or an unparseable command is allowed through to Claude Code's
normal permission handling. Set `PROCESS_GUARD_OFF=1` to turn it off.

## Install

Claude Code only. For Cursor, Copilot or any agent without hooks, use the `safe-process-control`
skill instead.

1. Copy the script to a stable place:

   ```bash
   mkdir -p ~/.claude/hooks
   cp scripts/process_match_guard.py ~/.claude/hooks/process_match_guard.py
   ```

2. Show the user the change below, and edit `~/.claude/settings.json` only after they agree.
   Back the file up first. Merge into any existing `hooks.PreToolUse` list; never replace other
   hooks.

   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash",
           "hooks": [
             {"type": "command", "command": "python3 ~/.claude/hooks/process_match_guard.py", "timeout": 10}
           ]
         }
       ]
     }
   }
   ```

   On Windows use `python` and a full path with forward slashes, for example
   `python C:/Users/NAME/.claude/hooks/process_match_guard.py`. A wrong path makes Python exit 2,
   which Claude Code treats as a block, so check it.

3. Check the script answers correctly before relying on it:

   ```bash
   echo '{"tool_name":"Bash","tool_input":{"command":"pgrep -f sleep"}}' \
     | python3 ~/.claude/hooks/process_match_guard.py
   ```

   It should print JSON with `"permissionDecision": "deny"`. The same input with `pgrep -x sleep`
   should print nothing.

4. Tell the user to restart Claude Code and run `/hooks` to see it listed.

## What it catches

It still catches the commands inside `sudo`, `nice`, `timeout`, `env`, `xargs`, `watch`, `eval`,
`bash -c '...'`, `$(...)`, backticks, shell heredocs, `if`/`then`/`do` blocks, `printf ... | bash`,
line continuations and `ssh host '...'`. Text that only mentions them, like `echo 'pkill -f'` or
`rg 'pkill -f' docs/`, is allowed.

## Limits

This is a seatbelt against honest mistakes, not a security boundary. It parses shell with a small
scanner. Known gaps: some heredoc bodies with backslash-newline or a lone quote, `bash -s` fed by
a pipe, and scripts written to a file and run later. For a hard guarantee, run each agent as a
user that can only signal its own processes.
