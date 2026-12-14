---
name: safe-process-control
description: Rules for finding and stopping processes safely when several AI coding agents share one machine. Never match by full command line (`pkill -f`, `pgrep -f`, `killall -r`); track the PIDs you start and stop only those. Use before starting, finding, waiting on or killing any background process, dev server, build or render.
---

# safe-process-control

Several agents may share this machine. A process you did not start may belong to another agent
or to the user. Stopping it destroys their work.

## Never

- `pkill -f PATTERN`, `pgrep -f PATTERN`, `pkill -af`, or the `--full` option.
- `killall -r REGEX`, `killall --regexp`, or `killall -m` on macOS.

Full-command-line matching hits every process whose arguments contain the pattern, including
other agents' jobs and your own `bash -c '<command>'` shell. You can kill yourself mid-command
(exit 144), or `pgrep -f` can count itself and report a process that is not there.

Also avoid `killall NAME` and `pkill NAME` when other agents could run the same program: they
stop every process of that name, not only yours.

## Instead

1. When you start something in the background, record its PID straight away:

   ```bash
   long_task & echo $! > .agent-pids/long_task.pid
   ```

   For a job that spawns children, start it in its own session (`setsid long_task &`) and stop
   the whole group later with `kill -- -PGID`.

2. To find a process, match the exact name and look at its arguments before acting:

   ```bash
   pgrep -x NAME
   ps -C NAME -o pid,ppid,etime,args
   ```

3. Stop only a PID you started, or one the user named:

   ```bash
   kill "$(cat .agent-pids/long_task.pid)"
   ```

   Use `kill -TERM` first and wait a few seconds before `kill -KILL`.

4. If you cannot tell whether a process is yours, ask the user. Do not stop it.

## Ports

A port in use is not proof the process is yours. Check with `lsof -i :PORT` or `ss -ltnp`, compare
the PID with the ones you recorded, and pick a different port rather than killing an unknown
process.

## Claude Code

For an enforced version of the "never" list, install the `process-match-guard` skill's hook.
