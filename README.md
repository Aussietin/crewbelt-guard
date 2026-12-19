# crewbelt-guard

**Stop your AI coding agents from killing each other's jobs.**

A one-file Claude Code hook that blocks `pkill -f`, `pgrep -f` and `killall -r` before they run,
and tells the agent the safe command to use instead. Python 3.9+, standard library only, MIT.

## The problem

Two Claude Code agents shared one build machine. One ran `pkill -f blender` to stop *its* render
and killed the other agent's render as well.

`-f` matches the whole command line of every process on the box, so it hits other agents' jobs.
It also hits the agent's own shell: Claude Code runs each command as `bash -c '<your command>'`,
so `pkill -f blender` matches that shell too. The agent kills itself mid-command (exit 144), or
`pgrep -f` counts itself and reports a process that isn't there.

A line in CLAUDE.md didn't stop it. Agents forget rules under pressure. A hook does stop it,
because it runs before the command does.

## What the agent sees

```text
$ pkill -f blender
process-match-guard: pkill -f blocked. Full-command-line matching also matches other agents'
processes and this tool's own `bash -c` shell. Match by exact process name or PID instead:
`pgrep -x NAME`, `ps -C NAME -o pid,args`, then `kill PID` for the PID you started.
```

The agent reads the reason, retries with `pgrep -x` or a PID, and carries on. You aren't asked
anything.

## What it blocks

| Blocked | Use instead |
|---|---|
| `pkill -f PATTERN`, `pgrep -f`, `pkill -af`, `--full` (and `--ful`, `--fu`) | `pgrep -x NAME`, `ps -C NAME -o pid,args`, then `kill PID` |
| `killall -r REGEX`, `killall --regex` (and `-m`, the macOS spelling) | `kill PID` for a process you started. `killall NAME` still kills every process of that name, other agents' too |

It still catches them inside `sudo`, `nice`, `timeout`, `env`, `xargs`, `watch`, `parallel`,
`flock`, `setsid`, `systemd-run`, `strace`, `unshare`, `runuser`, `pkexec`, `find -exec`, `su -c`, `tmux` and `screen`,
`uv run`, `poetry run`, `mise exec` and other task runners, `trap '...'`, `eval`,
`bash -c '...'`, `$(...)`, `<(...)`, backticks, `bash <<EOF` and `cat <<EOF | sh` heredocs,
`bash <<< '...'`, `source <(echo ...)`, `eval "$(cat <<'EOF' ...)"`, `... | (cd x && bash)`,
`if`/`then`/`do` and `case` blocks, `printf ... | bash` and `tee >(bash)` (whatever options the
shell gets), `"$BASH" -c`, `bash -c '...' _ -f` arguments, `{-f,}`, `{pgrep,-f,x}`, `-{e..g}`
and `${X:--f}` expansions, words printed by `$(...)`, line continuations, and `ssh host '...'`
or a heredoc piped to `ssh`.

It allows text that only mentions them: `echo 'pkill -f'`, `rg 'pkill -f' docs/`, and heredoc
bodies fed to anything other than a shell. In an unquoted heredoc, bash does run `$(...)` and
backticks, so the guard checks those; `\$(...)` and quoted `<<'EOF'` bodies are plain text.

A command with an unbalanced quote is still checked up to the quote, because bash runs the lines before it.
If the hook's input is malformed or can't be read, it allows the call and leaves it to Claude Code's normal permission handling. A wrong path to the script is different: Python exits 2, which Claude Code treats as a block, so check the path in step 3.
Set `PROCESS_GUARD_OFF=1` to turn it off (only the exact value `1`).

## Known limits

This is a seatbelt against an agent's honest mistakes, not a security boundary. It parses shell with
a small hand-written scanner, and bash has more corners than that. Heredocs, quotes, continuations
and `$(...)` are read the way bash 5.2 reads them, checked against real bash with thousands of
generated commands. Known gaps:

- Scripts the agent writes to a file and runs later, and shell functions or aliases.
- Words built at run time: variables set earlier (`f=-f; pkill $f x`), `set --`, `xargs` reading
  its arguments from stdin, and input a shell gets from somewhere the guard can't see, like
  `cat script.txt | bash`.
- Brace expansions that would make more than 64 words are only checked up to the 64th.
- Option letters built from several pieces (`pgrep -a$(echo f)`) and `$IFS` spellings other than
  `${IFS}`.
- Commands of several hundred kilobytes can run past the hook's timeout, which lets them through.
- When unsure, the guard blocks: some commands bash would reject as syntax errors are denied too,
  and so is anything nested too deeply, or too slow, to check.

If you need a hard guarantee, run the agent as a user that can only signal its own processes.

## Install (2 minutes)

**1. Download the hook** somewhere stable:

```bash
mkdir -p ~/.claude/hooks
curl -fsSL https://raw.githubusercontent.com/Aussietin/crewbelt-guard/main/process_match_guard.py \
  -o ~/.claude/hooks/process_match_guard.py
```

Or clone this repo and copy `process_match_guard.py`. Read it first: it's about 1,200 lines.

**2. Add the hook** to `~/.claude/settings.json` (merge with any `hooks` block you already have):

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

On Windows, use `python` and a full path with forward slashes, for example
`python C:/Users/YOU/.claude/hooks/process_match_guard.py`.

**3. Check it works.** Restart Claude Code, run `/hooks` to see it listed, then ask the agent to
run `pgrep -f sleep`. It should be blocked with the alternative. (Use `pgrep`, not `pkill`: if the hook isn't registered, `pgrep` only lists processes.)

## Tests

```bash
python3 -m pip install pytest
python3 -m pytest
```

436 tests, including every bypass found in thirteen rounds of review.

## Want the rest?

This guard is the free sample of **Crewbelt**, a kit for one person running several AI coding
agents in parallel. The full kit adds:

- **Send gate:** nothing reaches another person (email, chat, calendar invites, PR comments) until
  you type `send <phrase>`.
- **More guards:** private files, recursive searches, merges that publish, long calls.
- **Handoff baton:** async notes between agents and sessions.
- **Rule templates and a review method:** CLAUDE.md rules with the reason for each, and review
  rounds that converge.

[Get Crewbelt (US$39)](https://sparkwirelab.itch.io/crewbelt)

## How it was made

Written with Claude Code, then reviewed and tested by me. Every rule in Crewbelt came from a real
mistake or near miss in a setup I run every day.

## Licence

MIT. See [LICENSE](LICENSE).

## More guards in the full kit

This hook is the free sampler. The full [Crewbelt kit](https://sparkwirelab.itch.io/crewbelt) adds a send gate (nothing reaches another person until you type `send <phrase>`), a private-files guard, a search guard, a merge-that-publishes guard, a HANDOFF.md baton CLI for async notes between agents, CLAUDE.md rule templates with the reason behind each rule, and a review method. A 10-minute installer, 395 tests, Python 3.9+, no server. US$9 single licence, US$99 for 5 seats.
