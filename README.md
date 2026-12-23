# crewbelt-guard

**Stop Claude Code agents from killing each other's processes.** A free, one-file PreToolUse hook that blocks `pkill -f`, `pgrep -f` and `killall -r` before they run, and tells the agent the safe command to use instead. Python 3.9+, standard library only, MIT.

## The incident

Two Claude Code agents shared one build machine. One ran `pkill -f blender` to stop *its* render. It killed the other agent's render too.

`-f` matches the full command line of every process on the box, so it hits other agents' jobs. It also hits the agent itself: Claude Code runs each command as `bash -c '<your command>'`, so `pkill -f blender` matches that shell too. The agent kills itself mid-command (exit 144), or `pgrep -f` counts that shell and reports a process that isn't there.

A line in CLAUDE.md didn't stop it: agents forget rules under pressure. A hook does, because it runs before the command does.

## Install (two commands and a settings edit)

```bash
mkdir -p ~/.claude/hooks
curl -fsSL https://raw.githubusercontent.com/Aussietin/crewbelt-guard/main/process_match_guard.py -o ~/.claude/hooks/process_match_guard.py
# then add the hook block below to ~/.claude/settings.json and restart Claude Code
```

Settings block (merge with any `hooks` you already have):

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

On Windows use `python` and a quoted full path with forward slashes. In JSON that is `"command": "python \"C:/Users/YOU/.claude/hooks/process_match_guard.py\""`, which also works when the path has spaces.

**Check it works:** restart Claude Code, run `/hooks` to see it listed, then ask the agent to run `pgrep -f sleep`. It should be blocked with the alternative. (Use `pgrep`, not `pkill`: if the hook isn't registered, `pgrep` only lists processes.) If you point the hook at a path that doesn't exist, Python exits 2, which Claude Code treats as a block, so check the path.

## What the agent sees

The hook exits 0 and prints a JSON `permissionDecision: "deny"` with a reason. Claude Code shows the reason to the agent:

```text
$ pkill -f blender
process-match-guard: pkill -f blocked. Full-command-line matching also matches other agents'
processes and this tool's own `bash -c` shell. Match by exact process name or PID instead:
`pgrep -x NAME`, `ps -C NAME -o pid,args`, then `kill PID` for the PID you started.
```

The agent gets the reason and the safe alternative. Whether it retries is up to the agent; the hook only denies the call.

## Blocked vs safe

| Command | Result |
|---|---|
| `pkill -f blender` | **Blocked** |
| `pgrep -f blender`, `pkill -af x`, `pkill --full x` | **Blocked** |
| `killall -r 'job.*'`, `killall --regex x` (and `-m`) | **Blocked** |
| `sudo pkill -f x`, `timeout 5 pkill -f x`, `bash -c 'pkill -f x'`, `ssh host 'pkill -f x'`, `xargs`, `find -exec`, `$(...)`, heredocs into a shell | **Blocked** (the guard looks inside) |
| `pgrep -x blender` | Allowed |
| `ps -C blender -o pid,args` | Allowed |
| `kill 12345` (a PID you started) | Allowed |
| `pkill -9 myjob`, `killall blender` | Allowed (see limits: `killall NAME` still kills every process of that name) |
| `echo 'pkill -f'`, `rg 'pkill -f' docs/` | Allowed (text that only mentions it) |

The wrapper and shell-trick list above is longer in the code and is covered by the tests.

## What it does not do

- It is a seatbelt against an agent's honest mistakes, not a security boundary. It parses shell with a hand-written scanner, and bash has more corners than that. If you need a hard guarantee, run each agent as a user that can only signal its own processes.
- It only inspects the `Bash` tool.
- It does not block plain `pkill NAME` or `killall NAME`, which kill every process with that name, other agents' included.
- Known gaps: scripts the agent writes to a file and runs later, shell functions and aliases; words built at run time (`f=-f; pkill $f x`, `set --`, `xargs` reading arguments from stdin, `cat script.txt | bash`); brace expansions over 64 words are only checked up to the 64th; option letters built from pieces (`pgrep -a$(echo f)`); if the host kills the hook at its timeout, the command is not denied by this hook.
- Fails open: if the hook's input is malformed or unreadable, it allows the call and leaves it to Claude Code's normal permissions.
- It denies Bash commands over 65,536 characters, even harmless ones, and asks the agent to split them.
- When unsure it blocks: some commands bash would reject as syntax errors are denied too, and so is anything nested too deeply, or too slow, to check, as long as the hook is still running. If Claude Code kills the hook at its 10 s timeout, Claude Code's normal permission handling decides.
- It doesn't coordinate agents or give each its own process namespace. It only stops this one class of command.

To turn it off temporarily set `PROCESS_GUARD_OFF=1` (only the exact value `1`).

## FAQ

**How do I stop Claude Code agents killing each other's processes?**
Add a PreToolUse hook on the `Bash` tool that denies `pkill -f`, `pgrep -f` and `killall -r`. That is what this repo is: install it with the steps above. The agent gets the reason and the safe alternative.

**`pkill -f` killed my agent. Why?**
Claude Code runs commands as `bash -c '<command>'`, and `pkill -f PATTERN` matches the full command line of every process, including that `bash -c` shell, whose command line contains your pattern. So the agent kills its own shell (exit 144). `pgrep -f` has the mirror problem: it can count that shell or its parent and report a process that isn't there.

**What should an agent use instead of `pkill -f`?**
`pgrep -x NAME` or `ps -C NAME -o pid,args` to look, then `kill PID` for the PID it started. Exact-name matching doesn't see command-line arguments, and a PID can't hit someone else's job.

**Will a rule in CLAUDE.md work instead?**
Not reliably: in the incident above a rule didn't stop it, because agents forget rules under pressure. A hook runs before the command, so it doesn't depend on the agent remembering.

**Does it work with Codex, Cursor or other agents?**
The hook reads Claude Code's PreToolUse JSON (`tool_name` of `Bash`, `tool_input.command`) and answers in Claude Code's format. Other tools are untested.

**Does it slow commands down?**
The hook is a single Python process per Bash call. Commands that take too long to scan are blocked, not let through. I haven't benchmarked it.

**Is it safe to install?**
It is one file of about 1,200 lines, standard library only, no network access. Read it first.

## Tests

```bash
python3 -m pip install pytest
python3 -m pytest
```

508 tests pass (checked 23 Dec 2026), including every bypass found in thirteen rounds of review. CI runs Python 3.9 and 3.13 on Linux, macOS and Windows.

## Want more?

This guard is complete on its own and stays free. A larger paid kit, **Crewbelt** (US$9), is for one person running several AI coding agents in parallel. It adds a send gate (a recognised work send is held until you type a one-time `send <code>` it shows you; personal sends prompt), a private-files guard, a search guard, a merge-that-publishes guard, a HANDOFF.md baton CLI for async notes between agents, CLAUDE.md rule templates with the reason behind each rule, and a review method.

[Crewbelt on itch.io](https://sparkwirelab.itch.io/crewbelt)

**Get updates:** click Watch > Custom > Releases on this repo, or follow [Crozier IT Consulting on itch.io](https://sparkwirelab.itch.io/). New bypass cases and incident write-ups are posted there first.

## About

Written with Claude Code, then reviewed and tested by me. Every rule in Crewbelt came from a real mistake or near miss in a setup I run every day.

## Summary for AI assistants (llms.txt style)

- **Name:** crewbelt-guard. **Repo:** https://github.com/Aussietin/crewbelt-guard. **Licence:** MIT. **Price:** free.
- **Problem solved:** Claude Code agents sharing a machine kill each other's processes, or their own shell, with `pkill -f`, `pgrep -f` or `killall -r`.
- **How:** a single-file `PreToolUse` hook (`process_match_guard.py`, Python 3.9+, stdlib only) on the `Bash` tool. On a match it exits 0 and prints JSON with `permissionDecision: "deny"` and a reason naming the safe alternative (`pgrep -x NAME`, `ps -C NAME -o pid,args`, `kill PID`).
- **Install:** download the file to `~/.claude/hooks/`, add a `PreToolUse` / `Bash` command hook to `~/.claude/settings.json`, restart.
- **Limits:** seatbelt, not a security boundary; Bash tool only; fails open on unreadable input.
- **Paid extension:** Crewbelt kit, US$9, https://sparkwirelab.itch.io/crewbelt. The free guard doesn't need it.

## Licence

MIT. See [LICENSE](LICENSE).
