#!/usr/bin/env python3
"""PreToolUse guard (Bash): block full-command-line process matching.

Incident: two agents shared one build machine. One ran `pkill -f blender` to
stop "its" render and killed the other agent's render too. Separately, the
Bash tool runs `bash -c '<your whole command>'`, so a pattern passed to
`pkill -f` / `pgrep -f` also matches that shell's own command line: the agent
kills (or counts) itself.

Denies pkill/pgrep with -f/--full (also combined flags like -af) and killall
with -r/--regexp. The deny reason gives the safe alternative, so the agent
retries correctly without asking you. Fails open. Disable: PROCESS_GUARD_OFF=1.

Standalone single-file version (free sampler, MIT). Stdlib only.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys

_HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n(.*?)^[ \t]*\2\r?$", re.S | re.M)
_HERESTRING = re.compile(r"@(['\"])\r?\n.*?\r?\n\1@", re.S)
_WORD_BREAK = " \t\n;|&()"
KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell"}


def _skip_comment(command: str, i: int) -> int:
    while i < len(command) and command[i] != "\n":
        i += 1
    return i


def _join(command: str) -> str:
    """Delete backslash-newline continuations, as bash does (even mid-word), but not inside a
    comment or single quotes. Runs first, so heredoc openers and delimiters see joined lines."""
    if "\\\r\n" in command:
        command = command.replace("\r\n", "\n")
    out, quote, i, wb = [], None, 0, True
    while i < len(command):
        c = command[i]
        if quote is None and c == "#" and wb:
            j = _skip_comment(command, i)
            out.append(command[i:j])
            i, wb = j, False
            continue
        if quote != "'" and c == "\\" and i + 1 < len(command):
            if command[i + 1] != "\n":
                out.append(command[i:i + 2])
                wb = False
            i += 2  # a continuation leaves the word boundary state as it was
            continue
        if quote:
            quote = None if c == quote else quote
        elif c in "'\"":
            quote = c
        wb = quote is None and c in _WORD_BREAK
        out.append(c)
        i += 1
    return "".join(out)


def _normalize(command: str) -> str:
    """Decode unquoted $'...' (`pkill $'-f'` is `pkill -f`). $'...' inside double quotes is literal."""
    out, quote, i, wb = [], None, 0, True
    while i < len(command):
        c, was = command[i], wb
        wb = quote is None and c in _WORD_BREAK
        if quote is None and c == "#" and was:  # a comment: copy it through, its quotes mean nothing
            j = _skip_comment(command, i)       # (and a backslash-newline does not continue it)
            out.append(command[i:j])
            i = j
            continue
        if quote == "'":
            if c == "'":
                quote = None
        elif quote == '"':
            if c == "\\" and i + 1 < len(command):
                out.append(c)
                i += 1
                c = command[i]
            elif c == '"':
                quote = None
        elif c == "\\" and i + 1 < len(command):
            out.append(c)
            i += 1
            c = command[i]
        elif c == "$" and command[i + 1:i + 2] == "'":
            j = i + 2
            while j < len(command) and command[j] != "'":
                j += 2 if command[j] == "\\" else 1
            if j < len(command):
                try:
                    out.append(shlex.quote(command[i + 2:j].encode("latin-1", "backslashreplace")
                                           .decode("unicode_escape")))
                    i = j + 1
                    continue
                except Exception:
                    pass
        elif c in "'\"":
            quote = c
        out.append(c)
        i += 1
    return "".join(out)


def _substitutions(text: str, quotes: bool = True) -> list[str]:
    """Bodies of $(...) and `...` that bash would run. Not inside single quotes or comments
    (quotes=True), and not when backslash-escaped. A heredoc body (quotes=False) has no quoting."""
    out, quote, i, wb = [], None, 0, True
    while i < len(text):
        c, was, wb = text[i], wb, False
        if quote == "'":
            quote = None if c == "'" else quote
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if quote == '"' and c == '"':
            quote = None
        elif quotes and quote is None and c in "'\"":
            quote = c
        elif quotes and quote is None and c == "#" and was:
            i = _skip_comment(text, i)
            continue
        elif c == "$" and text[i + 1:i + 2] == "(":
            depth, j, q = 1, i + 2, None
            while j < len(text) and depth:
                d = text[j]
                if d == "\\":
                    j += 1
                elif q:
                    q = None if d == q else q
                elif d in "'\"":
                    q = d
                elif d == "(":
                    depth += 1
                elif d == ")":
                    depth -= 1
                j += 1
            out.append(text[i + 2:j - 1 if depth == 0 else j])
            i = j
            continue
        elif c == "`":
            j = i + 1
            while j < len(text) and text[j] != "`":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i + 1:j])
            i = j + 1
            continue
        else:
            wb = quote is None and c in _WORD_BREAK
        i += 1
    return out


def _split(command: str) -> list[tuple[str, str]]:
    """Split on unquoted newlines and ; | & ( ). Returns (text, delimiter that came before it).
    Quoted text stays intact, so a quoted '|' inside a pattern does not split. Comments are
    dropped. Raises ValueError on an open quote."""
    out, buf, quote, i, delim, wb = [], [], None, 0, "", True
    while i < len(command):
        c, was, wb = command[i], wb, False
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < len(command):
                buf.append(command[i + 1])
                i += 1
        elif c in "'\"":
            quote = c
            buf.append(c)
        elif c == "#" and was:
            i = _skip_comment(command, i)
            continue
        elif c == "\\" and i + 1 < len(command):
            buf.append(c + command[i + 1])
            i += 1
        elif c in "\n;|&()":
            wb = True
            if delim == "|" and c in "\n&" and not "".join(buf).strip():
                buf = []  # `cmd |\n bash` and `cmd |& bash` are still pipes
                i += 1
                continue
            out.append(("".join(buf), delim))
            buf = []
            delim = "||" if c == "|" and command[i - 1:i] == "|" else c
        else:
            buf.append(c)
            wb = c in " \t"
        i += 1
    if quote:
        raise ValueError("unbalanced quote")
    out.append(("".join(buf), delim))
    return [(s, d) for s, d in out if s.strip()]


def split_commands(command: str) -> list[str]:
    return [s for s, _ in _split(_normalize(_join(command)))]


def _before_dashdash(args: list[str]) -> list[str]:
    return args[:args.index("--")] if "--" in args else args


def _inert(prefix: str) -> bool:
    """True if the end of this line prefix is inside a comment or an open quote."""
    quote, wb = None, True
    skip = False
    for c in prefix:
        if skip:
            skip, wb = False, False
            continue
        if c == "\\" and quote != "'":
            skip = True
            continue
        if quote:
            quote = None if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "#" and wb:
            return True
        wb = c in _WORD_BREAK
    return quote is not None


def _line_start(text: str, pos: int) -> str:
    return text[text.rfind("\n", 0, pos) + 1: pos]


def segments(command: str, _depth: int = 0) -> list[list[str]]:
    """Each simple command as a token list.

    Heredoc bodies are data and are dropped, unless the heredoc feeds a shell
    (`bash <<EOF`), in which case the body is parsed as commands. Bodies of
    backticks and $(...), and the script of `bash -c '...'`, are parsed as
    commands too."""
    if _depth > 4:
        return []
    extra: list[str] = []

    def _heredoc(m):
        if _inert(_line_start(m.string, m.start())):
            return m.group(0)  # `# <<EOF` or `echo '<<EOF'`: not a heredoc
        head = segments_simple(_line_start(m.string, m.start()))
        if head and base(strip_wrappers(head[-1])[0] if strip_wrappers(head[-1]) else "") in SHELLS:
            extra.append(m.group(4))
        elif not m.group(1):  # unquoted delimiter: bash expands $(...) and `...` in the body
            extra.extend(_substitutions(m.group(4), quotes=False))
        return m.group(3) + "\n"  # the rest of the opener line is still a command

    command = _normalize(_HERESTRING.sub("", _HEREDOC.sub(_heredoc, _join(command))))
    extra += _substitutions(command)
    result = []
    parts = _parts(command)
    # A shell with no -c and no script, fed by a pipe, reads its commands from the pipeline
    # (`printf '%s\\n' 'pkill -f x' | bash`): scan what the earlier commands print.
    start = 0
    for n, (toks, delim) in enumerate(parts):
        if delim != "|":
            start = n
        inner = strip_wrappers(toks)
        if (delim == "|" and inner and base(inner[0]) in SHELLS and all(a.startswith("-") for a in inner[1:])
                and not {"--version", "--help"} & set(_before_dashdash(inner[1:]))
                and not any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in _before_dashdash(inner[1:]))):  # -n: syntax check only
            for earlier, _ in parts[start:n]:
                if base(earlier[0]) in ("false", "true", ":"):
                    continue  # prints nothing
                if base(earlier[0]) == "printf" and len(earlier) > 1 and "%" not in earlier[1]:
                    extra.append(earlier[1])  # no conversion in FORMAT: only FORMAT is printed
                    continue
                # printf FORMAT ARGS...: the words after FORMAT may be the script
                extra += [" ".join(earlier[1:]), " ".join(earlier[2:])]
                extra += [t for t in earlier[1:] if " " in t]
    for toks, _ in parts:
        result.append(toks)
        inner = strip_wrappers(toks)
        if not inner:
            continue
        head = base(inner[0])
        if len(inner) >= 3 and head in SHELLS:
            for j, a in enumerate(inner[1:-1], start=1):
                if a.startswith("-") and not a.startswith("--") and "c" in a[1:].lower():
                    extra.append(inner[j + 1])
                    break
        elif head == "eval" and len(inner) > 1:
            extra.append(" ".join(inner[1:]))
        elif head in ("ssh", "mosh") and len(inner) > 2:
            remote = _ssh_remote_command(inner[1:])
            if remote:
                extra.append(remote)
    for e in extra:
        result += segments(e, _depth + 1)
    return result


def _ssh_remote_command(args: list[str]) -> str:
    """`ssh [opts] host cmd...` -> 'cmd...' (the command run on the remote host)."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a == "--":
            i += 1
            break
        i += 2 if (len(a) == 2 and a[1] in SSH_ARG_OPTS) else 1
    return " ".join(args[i + 1:])  # args[i] is the host


def _parts(command: str) -> list[tuple[list[str], str]]:
    result = []
    for part, delim in _split(command):
        try:
            toks = shlex.split(part.replace("`", " "), posix=True)
        except ValueError:
            continue
        if toks:
            result.append((toks, delim))
    return result


def segments_simple(command: str) -> list[list[str]]:
    return [toks for toks, _ in _parts(command)]


def base(tok: str) -> str:
    """'/usr/bin/grep' or 'C:\\x\\grep.exe' -> 'grep'."""
    name = re.split(r"[\\/]", tok)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


WRAPPERS = {"sudo", "doas", "command", "env", "xargs", "time", "nice", "ionice", "timeout", "nohup",
            "exec", "stdbuf", "parallel", "watch", "flock", "chronic", "unbuffer"}
SSH_ARG_OPTS = set("pilFoJLRDEbcmOQSWwB")  # ssh short options that take an argument
# wrapper options that take a separate argument
WRAPPER_ARG_OPTS = {
    "sudo": {"-u", "-g", "-U", "-C", "-h", "-p", "-r", "-t", "-D", "-R", "-T", "--user", "--group",
             "--other-user", "--close-from", "--host", "--prompt", "--role", "--type", "--chdir",
             "--chroot", "--command-timeout"},
    "doas": {"-u", "-C"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-n", "-I", "-P", "-L", "-d", "-s", "-a", "-E", "--max-args", "--max-procs",
              "--delimiter", "--arg-file", "--replace", "--max-lines", "--max-chars", "--eof",
              "--process-slot-var"},
    "env": {"-u", "-C", "--unset", "--chdir", "--argv0", "-a"},
    "time": {"-o", "-f", "--output", "--format"},
    "stdbuf": set(),
    "parallel": {"-j", "-n", "-S"},
    "watch": {"-n", "--interval", "-d"},
    "flock": {"-w", "-E", "--timeout"},
}


def strip_wrappers(seg: list[str]) -> list[str]:
    """Drop VAR=x prefixes and wrappers with their options: sudo -u bob, nice -n 5,
    timeout -s KILL 30s, xargs -0 -n1, env -i FOO=1 ..."""
    k = 0
    while k < len(seg):
        t = seg[k]
        if re.fullmatch(r"\w+=.*", t):
            k += 1
            continue
        if t in KEYWORDS:
            k += 1
            continue
        if t == "function" and k + 1 < len(seg):  # `function NAME {` defines; the body follows
            k += 2
            continue
        w = base(t)
        if w not in WRAPPERS:
            break
        k += 1
        opts = WRAPPER_ARG_OPTS.get(w, set())
        lookup = False
        while k < len(seg) and seg[k].startswith("-") and seg[k] != "-":
            if seg[k] == "--":
                k += 1
                break
            if w == "env" and (seg[k] in ("-S", "--split-string") or seg[k].startswith(("-S", "--split-string="))):
                a = seg[k]
                if a in ("-S", "--split-string"):
                    val, used = (seg[k + 1] if k + 1 < len(seg) else ""), 2
                else:
                    val, used = (a.split("=", 1)[1] if a.startswith("--") else a[2:]), 1
                try:
                    seg = seg[:k] + shlex.split(val) + seg[k + used:]
                except ValueError:
                    k += used
                continue  # the expanded words may start with more env options (-i) or NAME=value
            if w == "command" and re.fullmatch(r"-[a-zA-Z]*[vV][a-zA-Z]*", seg[k]):
                lookup = True  # `command -v NAME` only looks NAME up
            k += 2 if seg[k] in opts else 1
        if lookup:
            return []
        if w == "timeout" and k < len(seg) and re.fullmatch(r"[\d.]+[smhd]?", seg[k]):
            k += 1
    return seg[k:]

HINT = ("Full-command-line matching also matches other agents' processes and this tool's own "
        "`bash -c` shell. Match by exact process name or PID instead: `pgrep -x NAME`, "
        "`ps -C NAME -o pid,args`, then `kill PID` for the PID you started.")


# short options that take a value, so `pgrep -d '-f'` is not the -f flag
VALUE_OPTS = {"pkill": "dFgGPstuUr", "pgrep": "dFgGPstuUr", "killall": "suyo"}
LONG_VALUE_OPTS = {
    "pkill": ["--pidfile", "--pgroup", "--group", "--parent", "--session", "--terminal", "--euid",
              "--uid", "--runstates", "--ns", "--nslist", "--cgroup", "--signal"],
    "killall": ["--signal", "--user", "--younger-than", "--older-than", "--context"],
}
LONG_VALUE_OPTS["pgrep"] = LONG_VALUE_OPTS["pkill"] + ["--delimiter"]
_SIGNAL = re.compile(r"-(?:\d+|(?:SIG)?[A-Z]{2,}[A-Z0-9]*)")


def _forbidden(cmd: str, args: list[str]) -> bool:
    """True if args hold -f/--full (pkill, pgrep) or -r/-m/--regexp (killall) as an option,
    not as the value of another option (`pgrep -d -f`, `pgrep -d -- --full`)."""
    grep = cmd in ("pkill", "pgrep")
    short_hit, long_hit, min_len = ("f", "--full", 3) if grep else ("rm", "--regexp", 4)
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a == "--":
            return False
        elif a.startswith("--"):
            name = a.split("=", 1)[0]
            if len(name) >= min_len and long_hit.startswith(name):  # getopt prefixes: --ful
                return True
            skip = "=" not in a and len(name) >= 3 and any(v.startswith(name) for v in LONG_VALUE_OPTS[cmd])
        elif a.startswith("-") and len(a) > 1 and not _SIGNAL.fullmatch(a):
            for n, ch in enumerate(a[1:], start=1):
                if ch in short_hit:
                    return True
                if ch in VALUE_OPTS[cmd]:
                    skip = n == len(a) - 1  # value is the next word unless attached (-uroot)
                    break
    return False


def violation(tool: str, command: str):
    if tool != "Bash" or not command:
        return None
    for seg in segments(command):
        seg = strip_wrappers(seg)
        if not seg:
            continue
        cmd, args = base(seg[0]), seg[1:]
        if cmd in ("pkill", "pgrep") and _forbidden(cmd, args):
            return f"{cmd} -f"
        # -m is killall's regex switch on macOS
        if cmd == "killall" and _forbidden(cmd, args):
            return "killall -r"
    return None


def main() -> int:
    try:
        # Read bytes: on Windows sys.stdin decodes as cp1252, which turns a UTF-8 BOM into "\u00ef\u00bb\u00bf".
        raw = sys.stdin.buffer.read().decode("utf-8", "replace").lstrip("\ufeff")
        data = json.loads(raw) if raw.strip() else {}
        kind = violation(data.get("tool_name", ""), str((data.get("tool_input") or {}).get("command", "")))
    except Exception:
        return 0
    if kind and not os.environ.get("PROCESS_GUARD_OFF") == "1":
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": f"process-match-guard: {kind} blocked. {HINT}"}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
