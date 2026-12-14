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

_HERESTRING = re.compile(r"@(['\"])\r?\n.*?\r?\n\1@", re.S)
_WORD_BREAK = " \t\n;|&()"
KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell"}


def _skip_comment(command: str, i: int) -> int:
    while i < len(command) and command[i] != "\n":
        i += 1
    return i


_REDIR_END = " \t\n;|&()<>"


def _read_word(text: str, i: int):
    """Read a heredoc delimiter word at text[i]. Returns (end, word, quoted). Any quote or
    backslash makes it quoted; the delimiter is the word after quote removal. word is None if
    a quote never closes (bash reports a syntax error)."""
    out, quoted, n = [], False, len(text)
    while i < n and text[i] not in _REDIR_END:
        c = text[i]
        if c == "\\":
            if text[i + 1:i + 2] == "\n":  # a continuation: bash joins it before reading the word
                i += 2
                continue
            quoted = True
            out.append(text[i + 1:i + 2])
            i += 2
        elif c in "'\"" or (c == "$" and text[i + 1:i + 2] in ("'", '"')):
            ansi = c == "$" and text[i + 1] == "'"
            if c == "$":
                i += 1
                c = text[i]
            quoted = True
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\" and j + 1 < n and (ansi or (c == '"' and text[j + 1] in '$`"\\\n')):
                    out.append(text[j + 1])
                    j += 2
                    continue
                out.append(text[j])
                j += 1
            if j >= n:
                return n, None, True
            i = j + 1
        else:
            out.append(c)
            i += 1
    return i, "".join(out), quoted


def _prepare(text: str):
    """One pass that reads the command the way bash does: it joins backslash-newline
    continuations (not inside single quotes, $'...', comments or quoted heredoc bodies) and
    takes heredoc bodies and backtick bodies out. Returns (flat, docs, backticks): flat is the
    command without them, docs holds (body, quoted, line) for each heredoc, where line is the
    command line that opened it, and backticks holds each `...` body, unescaped."""
    out: list[str] = []
    stack = ["cmd"]  # cmd, sub $( ), paren ( ), arith $(( )), dq, sq, ansi $' ', param ${ }
    pending, docs, backticks = [], [], []
    wb, i, n = True, 0, len(text)
    while i < n:
        c, top, nxt = text[i], stack[-1], text[i + 1:i + 2]
        if top == "sq" or top == "ansi":
            if top == "ansi" and c == "\\" and nxt:
                out.append(text[i:i + 2])
                i += 2
                continue
            if c == "'":
                stack.pop()
            out.append(c)
            i += 1
            continue
        if c == "\\" and nxt:
            if nxt == "\n":  # a continuation, even mid-word
                i += 2
                continue
            out.append(text[i:i + 2])
            i, wb = i + 2, False
            continue
        if c == "\\":  # a backslash at the very end is a literal backslash
            out.append("\\\\")
            i += 1
            continue
        if c == "`":  # bash ends `...` at the first unescaped backtick, quotes or not
            j = i + 1
            while j < n and text[j] != "`":
                j += 2 if text[j] == "\\" else 1
            body = re.sub(r"\\([\\`$])", r"\1", text[i + 1:j].replace("\\\n", ""))
            backticks.append(body)
            out.append("``")  # the body is scanned on its own; its quotes need not balance here
            i, wb = j + 1, False
            continue
        if c == "$" and nxt in ("(", "{"):
            if text[i:i + 3] == "$((":
                stack.append("arith")
                out.append("$((")
                i += 3
                continue
            stack.append("sub" if nxt == "(" else "param")
            out.append(c + nxt)
            i += 2
            wb = True
            continue
        if top in ("dq", "param"):
            if (c == '"' and top == "dq") or (c == "}" and top == "param"):
                stack.pop()
            elif top == "param" and c in "'\"":
                stack.append("sq" if c == "'" else "dq")
            out.append(c)
            i += 1
            continue
        if top == "arith":
            if c == "(":
                stack.append("aparen")
            elif c == ")" and nxt == ")":
                stack.pop()
                out.append("))")
                i += 2
                continue
            out.append(c)
            i += 1
            continue
        if top == "aparen":
            if c == "(":
                stack.append("aparen")
            elif c == ")":
                stack.pop()
            out.append(c)
            i += 1
            continue
        # command context: cmd, sub, paren
        if c == "#" and wb:
            j = _skip_comment(text, i)
            out.append(text[i:j])
            i = j
            continue
        ready = [p for p in pending if p[5] >= len(stack)] if c == "\n" else []
        if ready:  # bash reads a body after the newline that ends the opener's own command
            out.append(c)
            i = _read_bodies(text, i + 1, ready, docs, "".join(out))
            pending, wb = [p for p in pending if p not in ready], True
            continue
        if c == "<" and nxt == "<" and text[i + 2:i + 3] != "<":
            j = i + 2
            strip = text[j:j + 1] == "-"
            j += strip
            while j < n and text[j] in " \t":
                j += 1
            end, word, quoted = _read_word(text, j)
            if word is not None:
                pending.append((word, strip, quoted, len("".join(out)), "sub" in stack, len(stack)))
            # Written as a plain `0<WORD` redirect, so a later pass over a $(...) body does not
            # read the opener again and swallow the commands after it as a second body.
            out.append("0<" + shlex.quote(word or "_") + " ")
            i, wb = end, False
            continue
        if c == "<" and text[i:i + 3] == "<<<":
            out.append("<<<")
            i += 3
            continue
        if c == "'":
            stack.append("sq")
        elif c == '"':
            stack.append("dq")
        elif c == "$" and nxt == "'":
            stack.append("ansi")
            out.append("$'")
            i, wb = i + 2, False
            continue
        elif c == "(":
            if wb and nxt == "(":
                stack.append("arith")
                out.append("((")
                i += 2
                continue
            stack.append("paren")
        elif c == ")" and top in ("sub", "paren"):
            stack.pop()
        wb = c in _WORD_BREAK or c in "<>"
        out.append(c)
        i += 1
    return "".join(out), docs, backticks


def _read_bodies(text: str, i: int, pending, docs, flat: str) -> int:
    """Read the bodies of the pending heredocs, in order, from text[i]. A body ends at a line
    that is exactly its delimiter (leading tabs stripped for <<-). An unquoted body joins
    backslash-newline first, as bash does. Inside $(...), bash 5 also ends the body at a line
    that starts with the delimiter and has a `)` later on; reading goes on right after the
    delimiter, so that `)` closes the substitution. Returns the index where reading goes on."""
    n = len(text)
    for word, strip, quoted, pos, in_sub, _ in pending:
        lines = []
        while i < n:
            line, src, j = [], [], i
            while j < n and text[j] != "\n":
                if not quoted and text[j] == "\\" and j + 1 < n:
                    if text[j + 1] != "\n":
                        line.append(text[j:j + 2])
                        src += [j, j + 1]
                    j += 2
                    continue
                line.append(text[j])
                src.append(j)
                j += 1
            s = "".join(line)
            lead = len(s) - len(s.lstrip("\t")) if strip else 0
            if s[lead:] == word:
                i = j + 1
                break
            if in_sub and s[lead:].startswith(word) and ")" in s[lead + len(word):]:
                i = src[lead + len(word)]  # go on lexing right after the delimiter
                break
            lines.append(s)
            i = j + 1
        start = flat.rfind("\n", 0, pos) + 1
        docs.append(("\n".join(lines), quoted, flat[start:]))
    return min(i, n)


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
    dropped. A part with an open quote is kept; shlex then skips it."""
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
    out.append(("".join(buf), delim))  # an open quote: bash still runs the commands before it
    return [(s, d) for s, d in out if s.strip()]


def split_commands(command: str) -> list[str]:
    return [s for s, _ in _split(_normalize(_prepare(command)[0]))]


def _before_dashdash(args: list[str]) -> list[str]:
    return args[:args.index("--")] if "--" in args else args


def segments(command: str, _depth: int = 0) -> list[list[str]]:
    """Each simple command as a token list.

    Heredoc bodies are data and are dropped, unless the heredoc feeds a shell
    (`bash <<EOF`), in which case the body is parsed as commands. Bodies of
    backticks and $(...), and the script of `bash -c '...'`, are parsed as
    commands too."""
    if _depth > 4:
        return []
    extra: list[str] = []
    flat, docs, backticks = _prepare(command)
    extra += backticks
    for body, quoted, line in docs:
        if _feeds_shell(line):  # `bash <<EOF`, `cat <<EOF | sh`, `source /dev/stdin <<EOF`
            extra.append(body)
        if not quoted:  # unquoted delimiter: bash expands $(...) and `...` in the body
            extra.extend(_substitutions(body, quotes=False))
    command = _normalize(_HERESTRING.sub("", flat))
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
        if delim == "|" and inner and _reads_stdin_script(inner):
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
        if head in SHELLS or head in ("source", "."):
            extra += _herestrings(inner)  # `bash <<< 'cmd'`: scanned whatever the options say
        if len(inner) >= 3 and head in SHELLS:
            for j, a in enumerate(inner[1:-1], start=1):
                if a[:1] in "-+" and not a.startswith("--") and "c" in a[1:].lower():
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


_STDIN_PATHS = {"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"}
_REDIRECT = re.compile(r"\d*(?:<<<|<<-?|<>|<&|>&|&>>?|>>?|<|>\|)(.*)", re.S)


def _herestrings(args: list[str]) -> list[str]:
    out = []
    for k, a in enumerate(args):
        if a.startswith("<<<"):
            out.append(a[3:] if len(a) > 3 else (args[k + 1] if k + 1 < len(args) else ""))
    return out


def _drop_redirects(args: list[str]) -> list[str]:
    """`bash 2>/dev/null -s` -> ['bash', '-s']: redirections are not arguments."""
    out, k = [], 0
    while k < len(args):
        m = _REDIRECT.fullmatch(args[k])
        if m:
            k += 1 if m.group(1) else 2
            continue
        out.append(args[k])
        k += 1
    return out


def _reads_stdin_script(inner: list[str]) -> bool:
    """True if this shell command reads its script from stdin, as bash parses its options:
    long options first (--help and --version print and exit, --init-file/--rcfile take a value),
    then -/+ option clusters (c: the script is an argument; n: syntax check only; s: read stdin;
    o/O take an option name), then `--` or `-` end the options. An operand is a script file
    unless -s is given. Unsure means yes, so the guard scans more rather than less."""
    head = base(inner[0])
    args = _drop_redirects(inner[1:])
    if head in ("source", "."):
        return bool(args) and args[0] in _STDIN_PATHS
    if head not in SHELLS:
        return False
    k, stdin, noexec = 0, False, False
    while k < len(args) and args[k].startswith("--") and len(args[k]) > 2:
        if args[k] in ("--help", "--version"):
            return False
        k += 2 if args[k] in ("--init-file", "--rcfile") else 1
    while k < len(args):
        a = args[k]
        k += 1
        if a in ("--", "-"):
            break
        if a.startswith("--"):
            return False  # a long option after a short one: bash stops with "invalid option"
        if a[:1] not in "-+" or len(a) < 2:
            k -= 1
            break
        for ch in a[1:]:
            if ch == "c":
                return False  # the script is an argument (scanned as `bash -c`)
            if ch == "n":
                noexec = a[0] == "-"  # +n turns it off again
            if ch == "s":
                stdin = True
            if ch in "oO":
                if ch == "o" and args[k:k + 1] == ["noexec"]:
                    noexec = a[0] == "-"
                k += 1
    if noexec:
        return False  # -n: syntax check only
    if k < len(args) and not stdin:
        return args[k] in _STDIN_PATHS  # `bash script.sh` runs the file, not stdin
    return True


def _feeds_shell(line: str) -> bool:
    """True if a command on this line runs its stdin as a script (`bash <<EOF`, `cat <<EOF | sh`)."""
    for toks in segments_simple(line):
        inner = strip_wrappers(toks)
        if inner and (base(inner[0]) in SHELLS or base(inner[0]) in ("source", ".")):
            if base(inner[0]) in ("source", ".") and not _reads_stdin_script(inner):
                continue
            return True
    return False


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
    # Read CRLF text both ways: as bash on Linux does (`EOF\r` does not end a heredoc) and as
    # it would with plain newlines. Either reading that finds a match is enough.
    texts = [command, command.replace("\r\n", "\n")] if "\r" in command else [command]
    for seg in (seg for text in texts for seg in segments(text)):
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
