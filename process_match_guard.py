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
import time

_WORD_BREAK = " \t\n;|&()"
KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "coproc"}
SHELLS = {"bash", "rbash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "yash", "csh", "tcsh", "fish", "pwsh",
          "powershell"}
_DOC = re.compile(r"__cbdoc(\d+)__")
_SUB = re.compile(r"__cbsub(\d+)__")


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
        elif c == "`" or text[i:i + 2] == "$(":  # a substitution in the word, spaces and all
            j, depth = i + (1 if c == "`" else 2), 0
            while j < n and (depth or text[j] != ("`" if c == "`" else ")")):
                if text[j] == "\\":
                    j += 1
                elif c != "`" and text[j] == "(":
                    depth += 1
                elif c != "`" and text[j] == ")":
                    depth -= 1
                j += 1
            out.append(text[i:j + 1])
            i = j + 1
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


def _arith_closes(text: str, j: int) -> bool:
    """After `$((` or `((` at text[j]: True if bash reads it as arithmetic, that is, if the first
    `)` that closes the outer pair is followed by another `)`. Otherwise bash re-reads it as a
    subshell nested in a subshell, `$( (cmd) ...)`, and runs it."""
    depth, q, end = 0, None, min(len(text), j + 4096)
    while j < end:
        c = text[j]
        if q:
            q = None if c == q else q
        elif c == "\\":
            j += 1
        elif c in "'\"`":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return text[j + 1:j + 2] == ")"
            depth -= 1
        j += 1
    return j >= len(text)  # too long to tell: read it as commands, which checks more


class _Ctx:
    """What one top-level scan has lifted out of the command: heredoc bodies and the bodies of
    $(...), <(...), >(...) and `...`. Placeholders in the flat text name them by number."""

    def __init__(self):
        self.docs: list[tuple[str, bool]] = []  # (body, quoted)
        self.subs: list[str] = []
        self.outsubs: set[int] = set()  # the subs that were >(...): they read what is written
        self.seen: set[str] = set()     # texts already checked
        self.calls = 0
        self.deadline = time.monotonic() + 3  # well inside the hook's 10 s timeout


def _prepare(text: str, ctx: _Ctx) -> str:
    """One pass that reads the command the way bash 5.2 does, and returns it flat:

    - backslash-newline continuations are joined (not inside single quotes, $'...', comments or
      quoted heredoc bodies), and comments are dropped;
    - heredoc bodies are lifted into ctx.docs and the opener becomes a `0<__cbdocN__` redirect;
    - $(...), <(...), >(...) and `...` bodies are lifted into ctx.subs and become `$__cbsubN__`;
      $((...)), $[...] and ((...)) become `0`, and ${...} becomes its default word or a variable.

    So the later passes (_normalize, _split, shlex) never see nested quoting, and a `#` or a
    quote inside a lifted body can't confuse them."""
    out: list[str] = []
    stack: list[list] = [["cmd", 0]]  # [kind, index in out where a lifted body starts]
    pending: list[tuple] = []
    wb, i, n = True, 0, len(text)
    nsub = [0]

    def subs_open() -> int:
        return nsub[0]

    def push(kind: str, opener: str):
        stack.append([kind, len(out)])
        out.append(opener)
        nsub[0] += kind == "sub"

    def lift() -> str:
        kind, mark = stack.pop()
        nsub[0] -= kind == "sub"
        body = "".join(out[mark + 1:])
        del out[mark:]
        return body

    while i < n:
        c, top, nxt = text[i], stack[-1][0], text[i + 1:i + 2]
        if top in ("sq", "ansi"):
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
            esc = r"\\([\\`$\"])" if top == "dq" else r"\\([\\`$])"
            ctx.subs.append(re.sub(esc, r"\1", text[i + 1:j].replace("\\\n", "")))
            out.append(f"$__cbsub{len(ctx.subs) - 1}__")
            i, wb = j + 1, False
            continue
        if c == "$" and nxt in ("(", "{", "["):
            if text[i:i + 3] == "$((" and _arith_closes(text, i + 3):
                push("arith", "$((")
                i += 3
            else:
                push({"(": "sub", "{": "param", "[": "abrack"}[nxt], c + nxt)
                i += 2
            wb = True
            continue
        if top in ("dq", "param"):
            if c == '"' and top == "dq":
                stack.pop()
            elif c == "}" and top == "param":
                body = lift()
                # ${X:-word}, ${X-word}, ${X:=word}, ${X:+word}: the word may be what bash uses
                m = re.fullmatch(r"(?:[A-Za-z_]\w*|\d+|[@*#?$!])(?:\[[^]]*\])?:?[-=+](.*)", body, re.S)
                word = m.group(1) if m else ""
                if not word and re.fullmatch(r"[A-Za-z_]\w*", body):
                    word = "$" + body  # ${SHELL} is $SHELL
                if body == "IFS" and stack[-1][0] != "dq":
                    word = " "  # `pkill${IFS}-f${IFS}x`: an unquoted ${IFS} splits words
                out.append(re.sub(r"(?<!\\)#", r"\\#", word) if word else "$__cbparam__")
                i += 1
                continue
            elif top == "param" and c in "'\"":
                stack.append(["sq" if c == "'" else "dq", 0])
            out.append(c)
            i += 1
            continue
        if top in ("arith", "aparen", "abrack", "subscript"):
            if c == "(":
                stack.append(["aparen", 0])
            elif top == "arith" and c == ")" and nxt == ")":
                lift()
                out.append("0")
                i, wb = i + 2, False
                continue
            elif (top == "aparen" and c == ")") or (top == "subscript" and c in "]\n"):
                stack.pop()
                if c == "\n":
                    continue  # the newline is read again in the command context
            elif top == "abrack" and c == "]":
                lift()
                out.append("0")
                i, wb = i + 1, False
                continue
            out.append(c)
            i += 1
            continue
        # command context: cmd, sub, paren
        if c == "#":
            if wb:  # a comment: drop it, so later passes can't read its quotes
                i = _skip_comment(text, i)
                continue
            out.append("\\#")  # part of a word; escaped so no later pass takes it for a comment
            i += 1
            continue
        if c == "\n":
            ready = [p for p in pending if p[4] >= subs_open()]
            if ready:  # bash reads a body after the newline that ends the opener's own command
                out.append(c)
                i = _read_bodies(text, i + 1, ready, ctx)
                pending, wb = [p for p in pending if p not in ready], True
                continue
        if c == "<" and nxt == "<" and text[i + 2:i + 3] != "<":
            j = i + 2
            strip = text[j:j + 1] == "-"
            j += strip
            while j < n and (text[j] in " \t" or text[j:j + 2] == "\\\n"):
                j += 2 if text[j] == "\\" else 1
            end, word, quoted = _read_word(text, j)
            ctx.docs.append(("", True))
            if word is not None:
                pending.append((word, strip, quoted, len(ctx.docs) - 1, subs_open()))
            fd = re.search(r"(?:^|[ \t\n;|&()])\d+$", "".join(out[-12:]))  # `bash 0<<EOF`
            out.append(f"{'' if fd else ' 0'}<__cbdoc{len(ctx.docs) - 1}__ ")
            i, wb = end, True
            continue
        if c == "<" and text[i:i + 3] == "<<<":
            out.append(" <<< ")
            i, wb = i + 3, True
            continue
        if c in "<>" and nxt == "(":  # process substitution: a $(...) whose name is a path
            push("sub", c + "(")
            i, wb = i + 2, True
            continue
        if c in "<>&" and (c != "&" or nxt == ">"):
            prev = out[-1][-1:] if out else ""
            if prev and not (prev.isdigit() or prev in " \t\n;|&(<>"):
                out.append(" ")  # `pgrep>out -f` is `pgrep >out -f`
        if wb and re.match(r"case[ \t\n]", text[i:i + 5]):
            stack.append(["case", 0])  # `case x in x) ...`: the pattern's ) closes nothing
        elif wb and top == "case" and re.match(r"esac(?![^ \t\n;|&()<>])", text[i:i + 5]):
            stack.pop()
        if c == "$" and nxt == '"':  # $"..." is a locale-translated "..."
            i += 1
            continue
        if c == "'":
            stack.append(["sq", 0])
        elif c == '"':
            stack.append(["dq", 0])
        elif c == "$" and nxt == "'":
            stack.append(["ansi", 0])
            out.append("$'")
            i, wb = i + 2, False
            continue
        elif c == "[" and not wb and out and re.search(r"\w$", out[-1]):
            stack.append(["subscript", 0])  # a[1<<2]=x: arithmetic, not a heredoc
        elif c == "(":
            if wb and nxt == "(" and _arith_closes(text, i + 2):
                push("arith", "((")
                i += 2
                continue
            stack.append(["paren", len(out)])
        elif c == ")" and top == "sub":
            if out[stack[-1][1]] == ">(":
                ctx.outsubs.add(len(ctx.subs))
            body = lift()
            ctx.subs.append(body)
            out.append(f"$__cbsub{len(ctx.subs) - 1}__")
            i, wb = i + 1, False
            continue
        elif c == ")" and top == "paren":
            stack.pop()
        wb = c in _WORD_BREAK or c in "<>"
        out.append(c)
        i += 1
    while len(stack) > 1:  # unclosed at the end: bash stops with a syntax error there
        kind = stack[-1][0]
        if kind in ("sub", "arith", "abrack", "param"):
            body = lift()
            if kind == "sub":
                ctx.subs.append(body)
        else:
            stack.pop()
    return "".join(out)


def _read_bodies(text: str, i: int, pending, ctx: _Ctx) -> int:
    """Read the bodies of the pending heredocs, in order, from text[i]. A body ends at a line
    that is exactly its delimiter (leading tabs stripped for <<-). An unquoted body joins
    backslash-newline first, as bash does. Inside $(...), bash 5 also ends the body at a line
    that starts with the delimiter and has a `)` later on; reading goes on right after the
    delimiter, so that `)` closes the substitution. Returns the index where reading goes on."""
    n = len(text)
    for word, strip, quoted, k, in_sub in pending:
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
        ctx.docs[k] = ("\n".join(lines), quoted)
    return min(i, n)


_ANSI = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t",
         "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _ansi_c(s: str) -> str:
    """Decode the inside of $'...' the way bash does."""
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c != "\\" or i + 1 >= len(s):
            out.append(c)
            i += 1
            continue
        d = s[i + 1]
        i += 2
        if d in _ANSI:
            out.append(_ANSI[d])
        elif d in "01234567":
            m = re.match(r"[0-7]{0,2}", s[i:])
            out.append(chr(int(d + m.group(0), 8) & 0xFF))
            i += m.end()
        elif d in "xuU":
            m = re.match(r"[0-9a-fA-F]{1,%d}" % {"x": 2, "u": 4, "U": 8}[d], s[i:])
            if m:
                try:
                    out.append(chr(int(m.group(0), 16)))
                except (ValueError, OverflowError):
                    pass
                i += m.end()
            else:
                out.append("\\" + d)
        elif d == "c" and i < len(s):
            out.append(chr(ord(s[i]) & 0x1F))
            i += 1
        else:
            out.append("\\" + d)
    return "".join(out)


def _normalize(command: str) -> str:
    """Decode unquoted $'...' (`pkill $'-f'` is `pkill -f`). $'...' inside double quotes is literal."""
    out, quote, i = [], None, 0
    while i < len(command):
        c = command[i]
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
            out.append(shlex.quote(_ansi_c(command[i + 2:j])))
            i = j + 1
            continue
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
        elif c in "\n;|&()" and not (
                (c == "&" and (command[i - 1:i] in ("<", ">") or command[i + 1:i + 2] == ">"))
                or (c == "|" and command[i - 1:i] == ">")):  # 2>&1, &>out, >&2, >|out
            wb = True
            blank = not "".join(buf).strip()
            bare = delim.lstrip(")")
            closes = delim[:len(delim) - len(bare)] if blank else ""  # `(a); b`: keep the ) for b
            if blank and c == "(" and bare.rstrip("(") in ("|", "\n", ";", "&&", "||", "&", ""):
                delim = closes + bare + "("  # `cmd | (bash)` is still fed by the pipe; `a; (b)`
                i += 1                       # still starts a new pipeline
                continue
            if blank and (bare == "|" and c in "\n&" or bare.startswith("|(") and c == "\n"):
                buf = []  # `cmd |\n bash` and `cmd |& bash` are still pipes
                i += 1
                continue
            out.append(("".join(buf), delim))
            buf = []
            delim = closes + ("||" if c == "|" and command[i - 1:i] == "|" else c)
        else:
            buf.append(c)
            wb = c in " \t"
        i += 1
    out.append(("".join(buf), delim))  # an open quote: bash still runs the commands before it
    return [(s, d) for s, d in out if s.strip()]




def split_commands(command: str) -> list[str]:
    return [s for s, _ in _split(_normalize(_prepare(command, _Ctx())))]


def _before_dashdash(args: list[str]) -> list[str]:
    return args[:args.index("--")] if "--" in args else args


def _printed(cmds: list[list[str]]) -> list[str]:
    """Text that echo/printf-style commands may print, as candidate scripts for a shell that
    reads it (`printf '%s\\n' 'pkill -f x' | bash`)."""
    out = []
    for earlier in cmds:
        if not earlier or base(earlier[0]) in ("false", "true", ":"):
            continue  # prints nothing
        words = earlier[1:]
        if base(earlier[0]) == "printf" and words[:1] == ["--"]:
            words = words[1:]
        elif base(earlier[0]) == "echo":
            while words and re.fullmatch(r"-[neE]+", words[0]):
                words = words[1:]
        found = []
        if base(earlier[0]) == "printf" and words:
            fmt, args = words[0], words[1:]
            if "%" not in fmt:  # no conversion in FORMAT: only FORMAT is printed
                out += [fmt] + ([_ansi_c(fmt.replace("\\0", "\\"))] if "\\" in fmt else [])
                continue
            else:
                try:  # printf 'pgrep -%s a\n' f: fill the conversions in
                    conv = re.findall(r"%[-+ #0-9.]*[a-zA-Z%]", fmt)
                    k = sum(1 for v in conv if v != "%%") or 1
                    for start in range(0, min(max(len(args), 1), 64 * k), k):
                        chunk = iter(args[start:start + k])
                        found.append(re.sub(r"%[-+ #0-9.]*[a-zA-Z%]",
                                            lambda m: "%" if m.group(0) == "%%" else next(chunk, ""), fmt))
                except Exception:
                    pass
        # printf FORMAT ARGS...: the words after FORMAT may be the script
        found += [" ".join(words), " ".join(words[1:])]
        found += [t for t in words if " " in t][:64]
        out += found
        # printf and `echo -e` decode \x2d and \055 escapes
        out += [_ansi_c(t.replace("\\0", "\\")) for t in found if "\\" in t]
    return out


_SEQ = re.compile(r"\{(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.-?\d+)?\}")
_ALT = re.compile(r"\{([^{}]*,[^{}]*)\}")


def _brace(tok: str, limit: int = 64) -> list[str]:
    """`{-f,}` -> ['-f', ''], `-{e..g}` -> ['-e', '-f', '-g']: bash brace expansion, at most
    `limit` words (quoted braces are expanded too)."""
    words, done = [tok], []
    while words and len(done) + len(words) <= limit:
        w = words.pop(0)
        m, seq = _ALT.search(w), _SEQ.search(w)
        if seq and (not m or seq.start() < m.start()):
            lo, hi = seq.group(1), seq.group(2)
            if lo.isalpha() != hi.isalpha():
                done.append(w)
                continue
            a, b = (ord(lo), ord(hi)) if lo.isalpha() else (int(lo), int(hi))
            step = 1 if b >= a else -1
            vals = range(a, b + step, step)[:limit]
            alts = [chr(v) if lo.isalpha() else str(v) for v in vals]
            words += [w[:seq.start()] + v + w[seq.end():] for v in alts]
        elif m:
            words += [w[:m.start()] + alt + w[m.end():] for alt in m.group(1).split(",")]
        else:
            done.append(w)
    return (done + words)[:limit]


def _sub_output(ctx: _Ctx, k: int, _depth: int = 0) -> list[str]:
    """What substitution number k may print, as candidate scripts for a shell, source or eval
    that runs it: what echo/printf print, and any heredoc body in it (`$(cat <<'EOF' ...)`)."""
    if k >= len(ctx.subs) or _depth > 4:
        return []
    body = ctx.subs[k]
    inner = _Ctx()
    flat = _normalize(_prepare(body, inner))
    out = _printed(segments_simple(flat)) + [d for d, _ in inner.docs]
    out += [ctx.docs[j][0] for j in _refs(_DOC, flat, ctx.docs)]  # bodies lifted earlier
    for j in range(len(inner.subs)):
        out += _sub_output(inner, j, _depth + 1)
    for j in _refs(_SUB, flat, ctx.subs):
        if j != k:
            out += _sub_output(ctx, j, _depth + 1)
    for text in [t for t in out if "<<" in t][:16]:  # `$(cat <<EOF | bash ...)`: a shell
        more = _Ctx()                                  # fed text that holds a heredoc prints
        _prepare(text, more)                           # that heredoc's body too
        out += [d for d, _ in more.docs]
    return out


def _refs(pattern, text: str, items: list) -> list[int]:
    """The numbers of the placeholders in text that name an item that exists."""
    return [int(m.group(1)) for m in pattern.finditer(text) if int(m.group(1)) < len(items)]


_COMPOUND_OPEN = {"{", "if", "while", "until", "for", "case", "select"}
_COMPOUND_CLOSE = {"}", "fi", "done", "esac"}


_UNSURE = ["pgrep", "-f", "(too complex to check)"]  # when unsure, block


def segments(command: str, _depth: int = 0, _ctx: _Ctx | None = None) -> list[list[str]]:
    """Each simple command as a token list.

    Heredoc bodies are data and are dropped, unless the heredoc feeds a shell (`bash <<EOF`,
    `cat <<EOF | sh`), in which case the body is parsed as commands. Bodies of backticks,
    $(...) and <(...), and the script of `bash -c '...'`, are parsed as commands too."""
    ctx = _ctx or _Ctx()
    if _depth > 8 or ctx.calls > 20000 or time.monotonic() > ctx.deadline:
        return [_UNSURE]
    if command in ctx.seen:
        return []
    ctx.seen.add(command)
    ctx.calls += 1
    first_doc, first_sub = len(ctx.docs), len(ctx.subs)
    flat = _prepare(command, ctx)
    docs = ctx.docs[first_doc:]
    extra: list[str] = list(ctx.subs[first_sub:])
    for body, quoted in docs:
        if not quoted:  # unquoted delimiter: bash expands $(...) and `...` in the body
            extra.extend(_substitutions(body, quotes=False))
    command = _normalize(flat)
    extra += _substitutions(command)
    result = []
    parts = _parts(command)

    def doc_bodies(toks: list[str]) -> list[str]:
        return [ctx.docs[j][0] for t in toks for j in _refs(_DOC, t, ctx.docs)]

    def feeds_shell(toks: list[str]) -> bool:
        """`tee >(bash)`, `echo ... > >(sh)`: what this command writes is run as a script."""
        for t in toks:
            for j in _refs(_SUB, t, ctx.subs):
                if j in ctx.outsubs and any(
                        strip_wrappers(x) and _reads_stdin_script(strip_wrappers(x))
                        for x in segments_simple(_normalize(_prepare(ctx.subs[j], _Ctx())))):
                    return True
        return False

    # A shell with no -c and no script, fed by a pipe, reads its commands from the pipeline
    # (`printf '%s\\n' 'pkill -f x' | bash`, `cat <<EOF | sh`, `... | (cd x && bash)`): scan
    # what the earlier commands of that pipeline print, and the heredoc bodies they read.
    start, depth, parens, fed = 0, 0, 0, False
    for n, (toks, delim) in enumerate(parts):
        bare = delim.lstrip(")")
        parens = max(0, parens - (len(delim) - len(bare)))
        if n == 0 or (bare.rstrip("(") in ("\n", ";", "&&", "||", "&") and depth + parens == 0):
            start, depth, parens, fed = n, 0, 0, False  # a new pipeline, unless inside { } or ( )
        fed = fed or bare.startswith("|") and bare != "||"
        parens += bare.count("(")
        for t in toks:  # `{ case ...`, `then while ...`: count every opener before the command
            if t in _COMPOUND_OPEN:
                depth += 1
            elif t not in ("then", "do", "else", "elif", "!", "time"):
                break
        depth -= toks[0] in _COMPOUND_CLOSE and depth > 0
        inner = strip_wrappers(toks)
        if (fed and inner and _reads_stdin_script(inner)) or feeds_shell(toks):
            pipeline = [t for t, _ in parts[start:n + 1]]
            extra += _printed(pipeline)
            for t in pipeline:
                extra += doc_bodies(t)
    # A heredoc on a compound command's end (`{ bash; } <<EOF`, `(bash) <<EOF`) feeds what is
    # inside it: scan the body if any shell in the command reads stdin.
    if any(doc_bodies(toks) and not strip_wrappers(toks) for toks, _ in parts):
        if any(strip_wrappers(toks) and _reads_stdin_script(strip_wrappers(toks)) for toks, _ in parts):
            extra += [body for body, _ in docs]
    for toks, _ in parts:
        result.append(toks)
        inner = strip_wrappers(toks)
        for t in toks:  # `BASH_ENV=<(echo ...) bash -c :`: the file is sourced first
            if re.match(r"(?:BASH_ENV|ENV)=", t):
                for j in _refs(_SUB, t, ctx.subs):
                    extra += _sub_output(ctx, j)
        if not inner:
            continue
        head = base(inner[0])
        if _reads_stdin_script(inner):  # `bash <<'EOF'`, `ssh host <<'EOF'`, `source /dev/stdin <<EOF`
            extra += doc_bodies(toks)
            extra += _herestrings(inner)
        if head in SHELLS or head in ("source", ".", "eval"):
            extra += _herestrings(inner)  # `bash <<< 'cmd'`: scanned whatever the options say
            # `source <(echo ...)`, `bash < <(printf ...)`, `eval "$(echo ...)"`,
            # `bash -c "$(cat <<'EOF' ...)"`: what the substitution prints is run as a script
            for t in inner[1:]:
                for j in _refs(_SUB, t, ctx.subs):
                    extra += _sub_output(ctx, j)
        if head in SHELLS:
            extra += _shell_scripts(inner)
        elif head == "eval" and len(inner) > 1:
            extra.append(" ".join(inner[2:] if inner[1] == "--" else inner[1:]))
        elif head == "trap" and len(inner) > 1:  # `trap 'pkill -f x' EXIT` runs it on exit
            args = inner[2:] if inner[1] == "--" else inner[1:]
            if args and not args[0].startswith("-"):
                extra.append(args[0])
        elif head in ("mapfile", "readarray"):  # `mapfile -C 'cmd' -c 1`: the callback runs
            for j, a in enumerate(inner[1:], start=1):
                if re.fullmatch(r"-[a-zA-Z]*C", a) and j + 1 < len(inner):  # `-C 'cmd'`, `-tC 'cmd'`
                    extra.append(inner[j + 1])
                elif re.match(r"-[a-zA-Z]*C.", a):  # `-C'cmd'`
                    extra.append(a[a.index("C") + 1:])
        elif head in ("ssh", "mosh") and len(inner) > 2:
            remote = _ssh_remote_command(inner[1:])
            if remote:
                extra.append(remote)
        # `$(echo pgrep -f x)`: the words a substitution prints, run as a command
        m = _SUB.fullmatch(inner[0].lstrip("$"))
        if m and int(m.group(1)) < len(ctx.subs):
            for out in _sub_output(ctx, int(m.group(1)))[:16]:
                extra.append(" ".join([out] + [shlex.quote(w) for w in inner[1:]]))
        # `pgrep $(echo -f) x`, `pkill -$(echo f) x`: an argument made of a substitution's output
        if head in ("pkill", "pgrep", "killall"):
            for j, t in enumerate(inner[1:], start=1):
                m = re.fullmatch(r"(-*)\$?__cbsub(\d+)__", t)
                if m and int(m.group(2)) < len(ctx.subs):
                    for out in _sub_output(ctx, int(m.group(2)))[:16]:
                        out = m.group(1) + out.strip()
                        try:
                            result.append(inner[:j] + shlex.split(out) + inner[j + 1:])
                        except ValueError:
                            result.append(inner[:j] + out.split() + inner[j + 1:])
        extra += _wrapped_scripts(toks)
    for e in extra:
        result += segments(e, _depth + 1, ctx)
    return result


def _wrapped_scripts(toks: list[str]) -> list[str]:
    """Command strings that a wrapper hands to a shell or runs: `watch 'cmd'`,
    `parallel 'cmd {}' ::: a`, `find -exec cmd ';'`, `su -c cmd`, `script -c cmd`, `flock F -c cmd`."""
    out = []
    # Only words in command position can be wrappers: the command itself and the wrappers in
    # front of it. A later word is an argument (`echo watch 'pkill -f x'`, `git commit -m watch`).
    inner = strip_wrappers(toks)
    cut = len(toks) - len(inner)
    scan = toks[:cut + 1] if cut >= 0 and toks[cut:] == inner else toks
    for k, t in enumerate(scan):
        w = base(t)
        rest = toks[k + 1:]
        if w in ("watch", "parallel"):
            opts = WRAPPER_ARG_OPTS[w]
            j = 0
            while j < len(rest) and rest[j].startswith("-") and rest[j] != "--":
                j += _opt_words(rest[j], opts)
            words = rest[j + (rest[j:j + 1] == ["--"]):]
            if w == "parallel":
                words = words[:next((x for x, v in enumerate(words) if v.startswith(":::")), len(words))]
            out.append(" ".join(words))  # both run the joined words with sh -c
        elif w == "find":
            for j, a in enumerate(rest):
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    end = next((x for x in range(j + 1, len(rest)) if rest[x] in (";", "+")), len(rest))
                    out.append(shlex.join(rest[j + 1:end]))
        elif w in ("tmux", "screen"):
            # `tmux send-keys 'cmd' C-m`, `tmux new -d 'cmd'`, `screen -X stuff 'cmd'`: the
            # words may be typed into or run by a shell
            words = [a for a in rest if not a.startswith("-")]
            out += [a for a in words if " " in a] + [" ".join(words)]
            # `tmux new -d pkill -f x`, `screen -dmS w pkill -f x`: a command with its own options
            out += [shlex.join(rest[j:]) for j in range(1, min(len(rest), 12))]
        elif w == "script":
            ops, j = [], 0
            while j < len(rest):
                if rest[j] in ("-t", "-T", "-F", "-E", "-I", "-O", "-B", "-m"):
                    j += 2
                    continue
                if not rest[j].startswith("-"):
                    ops = rest[j:]  # FILE, then the command and its own options
                    break
                j += 1
            if len(ops) > 1:  # BSD and macOS: `script -q FILE cmd args...`
                out.append(shlex.join(ops[1:]))
        if w in ("su", "runuser", "script", "flock"):
            for j, a in enumerate(rest):
                if a in ("-c", "--command") or (re.fullmatch(r"-[a-zA-Z]*c", a) and w == "script"):
                    out += rest[j + 1:j + 2]
                elif a.startswith("--command="):
                    out.append(a.split("=", 1)[1])
    return out


_STDIN_PATHS = {"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0", "-"}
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


def _shell_opts(args: list[str]):
    """Parse a shell's options the way bash does: long options first (--help and --version print
    and exit, --init-file/--rcfile take a value), then -/+ option clusters (c: the script is the
    first operand; n: syntax check only, +n undoes it; s: read stdin; o/O take an option name),
    then `--` or `-` end the options. Returns (stops, c, s, noexec, operands)."""
    k, c, s, noexec = 0, False, False, False
    while k < len(args) and args[k].startswith("--") and len(args[k]) > 2:
        if args[k] in ("--help", "--version"):
            return True, c, s, noexec, []
        k += 2 if args[k] in ("--init-file", "--rcfile") else 1
    while k < len(args):
        a = args[k]
        k += 1
        if a in ("--", "-"):
            break
        if a.startswith("--"):
            return True, c, s, noexec, []  # a long option after a short one: "invalid option"
        if a[:1] not in "-+" or len(a) < 2:
            k -= 1
            break
        for ch in a[1:]:
            if ch == "c":
                c = True
            elif ch == "n":
                noexec = a[0] == "-"
            elif ch == "s":
                s = True
            elif ch in "oO":
                if ch == "o" and args[k:k + 1] == ["noexec"]:
                    noexec = a[0] == "-"
                k += 1
    return False, c, s, noexec, args[k:]


def _shell_scripts(inner: list[str]) -> list[str]:
    """The script of `bash -c SCRIPT`: the first operand after all options, and (for shells
    whose options differ, like pwsh -Command) the word right after any option holding a c."""
    out = []
    stops, c, _, _, operands = _shell_opts(_drop_redirects(inner[1:]))
    if c and operands and not stops:
        out.append(operands[0])
        if len(operands) > 1:  # `bash -c 'pkill "$@"' _ -f x`: fill in the arguments
            args = operands[2:]
            script = re.sub(r'"?\$(?:[@*]|\{[@*]\})"?', lambda m: shlex.join(args), operands[0])
            script = re.sub(r'"?\$\{?([1-9])\}?"?',
                            lambda m: shlex.quote(args[int(m.group(1)) - 1]) if int(m.group(1)) <= len(args)
                            else "", script)
            out.append(script)
    for j, a in enumerate(inner[1:-1], start=1):
        if a[:1] in "-+" and not a.startswith("--") and "c" in a[1:].lower():
            out.append(inner[j + 1])
            break
    return out


def _reads_stdin_script(inner: list[str], _depth: int = 0) -> bool:
    """True if this command runs its stdin as a script: a shell with no -c and no script file
    (unsure means yes), `source /dev/stdin`, or ssh with no remote command or a remote shell
    that reads stdin."""
    head = base(inner[0])
    args = _drop_redirects(inner[1:])
    if head in ("source", "."):
        return bool(args) and args[0] in _STDIN_PATHS
    if head in ("ssh", "mosh"):
        remote = _ssh_remote_command(args) if args else ""
        if not remote.strip():
            return True  # the remote login shell reads stdin
        try:
            nested = strip_wrappers(shlex.split(remote))
        except ValueError:
            return True
        return not nested or (_depth < 4 and _reads_stdin_script(nested, _depth + 1))
    if head not in SHELLS:
        return False
    stops, c, s, noexec, operands = _shell_opts(args)
    if stops or noexec:
        return False
    if c:  # `sh -c 'exec bash'`: the script's own shell reads the same stdin
        return bool(operands) and _depth < 4 and any(
            inner2 and _reads_stdin_script(inner2, _depth + 1)
            for inner2 in map(strip_wrappers, segments_simple(operands[0])))
    return s or not operands or operands[0] in _STDIN_PATHS  # `bash script.sh` runs the file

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
    """'/usr/bin/grep' or 'C:\\x\\grep.exe' -> 'grep'. "$BASH" and "$SHELL" name a shell."""
    if tok in ("$BASH", "$SHELL", "$ZSH_NAME"):
        return "bash"
    name = re.split(r"[\\/]", tok)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name



WRAPPERS = {"sudo", "doas", "command", "builtin", "env", "xargs", "time", "nice", "ionice", "timeout",
            "nohup", "exec", "stdbuf", "parallel", "watch", "flock", "chronic", "unbuffer", "setsid",
            "taskset", "chrt", "busybox", "systemd-run", "strace", "ltrace", "caffeinate", "unshare",
            "firejail", "nsenter", "numactl", "prlimit", "fakeroot", "dbus-launch", "dbus-run-session",
            "runuser", "pkexec", "toybox"}
# `uv run CMD`, `poetry run CMD`, `mise exec -- CMD`: runners that start a command
RUNNERS = {"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run",
           "mise": "exec", "rtx": "exec", "asdf": "exec", "conda": "run", "micromamba": "run"}
SSH_ARG_OPTS = set("pilFoJLRDEbcmOQSWwB")  # ssh short options that take an argument
# wrapper options that take a separate argument
WRAPPER_ARG_OPTS = {
    "sudo": {"-u", "-g", "-U", "-C", "-h", "-p", "-r", "-t", "-D", "-R", "-T", "--user", "--group",
             "--other-user", "--close-from", "--host", "--prompt", "--role", "--type", "--chdir",
             "--chroot", "--command-timeout"},
    "doas": {"-u", "-C"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-n", "-I", "-P", "-L", "-d", "-s", "-a", "-E", "--max-args", "--max-procs",
              "--delimiter", "--arg-file", "--replace", "--max-lines", "--max-chars", "--eof",
              "--process-slot-var"},
    "env": {"-u", "-C", "-P", "--unset", "--chdir", "--argv0", "-a"},
    "systemd-run": {"-p", "-u", "-E", "-H", "-M", "-G", "--property", "--unit", "--description",
                    "--setenv", "--host", "--machine", "--slice", "--uid", "--gid", "--nice",
                    "--working-directory", "--on-active", "--on-calendar", "--timer-property"},
    "strace": {"-e", "-o", "-p", "-s", "-u", "-E", "-P", "-S", "-a", "-b", "-I", "-X", "-O"},
    "ltrace": {"-e", "-o", "-p", "-s", "-u", "-n", "-a", "-A", "-D", "-F", "-l", "-x"},
    "caffeinate": {"-t", "-w"},
    "nsenter": {"-t", "-S", "-G", "--target", "--setuid", "--setgid"},
    "numactl": {"-C", "-N", "-m", "-p", "-i", "-P", "--physcpubind", "--cpunodebind", "--membind",
                "--preferred", "--interleave", "--preferred-many"},
    "runuser": {"-u", "-g", "-G", "-s", "-w", "--user", "--group", "--supp-group", "--shell",
                "--whitelist-environment"},
    "pkexec": {"-u", "--user"},
    "prlimit": {"-p", "--pid"},
    "fakeroot": {"-l", "-s", "-i", "--lib", "--faked"},
    "uv": {"--with", "--python", "-p", "--project", "--directory", "--env-file", "--package",
           "--extra", "--group", "--index", "--from"},
    "poetry": {"-C", "-P", "--directory", "--project"},
    "conda": {"-n", "-p", "--name", "--prefix"},
    "micromamba": {"-n", "-p", "--name", "--prefix"},
    "time": {"-o", "-f", "--output", "--format"},
    "stdbuf": {"-i", "-o", "-e"},
    "parallel": {"-j", "-n", "-N", "-P", "-L", "-l", "-S", "-a", "-d", "-I", "-E", "--jobs",
                 "--max-args", "--max-replace-args", "--max-procs", "--sshlogin", "--arg-file",
                 "--delimiter", "--colsep", "--workdir", "--joblog", "--results", "--timeout",
                 "--retries", "--tmpdir", "--load", "--memfree", "--delay", "--halt"},
    "watch": {"-n", "--interval", "-q", "--equexit"},
    "flock": {"-w", "-E", "--timeout", "--conflict-exit-code"},
    "exec": {"-a"},
    "chrt": {"-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline"},
}
# wrappers whose options are followed by one operand before the command:
# `flock LOCKFILE cmd`, `taskset MASK cmd`, `chrt PRIORITY cmd`
WRAPPER_OPERANDS = {"flock", "taskset", "chrt", "timeout"}


def _opt_words(a: str, opts: set[str]) -> int:
    """How many words option `a` uses: 2 when its value is the next word (`-u bob`, and
    `-Hu bob` or `-0rI {}`, where the last letter of a cluster takes the value), else 1."""
    if a in opts:
        return 2
    if a.startswith("--") or len(a) < 3:
        return 1
    for i, c in enumerate(a[1:], 1):
        if "-" + c in opts:  # the rest of the cluster is this option's value, if any is left
            return 2 if i == len(a) - 1 else 1
    return 1


def strip_wrappers(seg: list[str]) -> list[str]:
    """Drop VAR=x prefixes, redirections and wrappers with their options: sudo -u bob,
    nice -n 5, timeout -s KILL 30s, xargs -0 -n1, env -i FOO=1 ..."""
    k = 0
    while k < len(seg):
        t = seg[k]
        if t == "coproc" and seg[k + 2:k + 3] == ["{"]:  # `coproc NAME { cmd; }`
            k += 3
            continue
        if re.fullmatch(r"\w+(?:\[[^]]*\])?\+?=.*", t, re.S) or t in KEYWORDS:
            k += 1
            continue
        m = _REDIRECT.fullmatch(t)
        if m:  # `2>/dev/null pgrep -f x`, `> out pgrep -f x`
            k += 1 if m.group(1) else 2
            continue
        if t == "function" and k + 1 < len(seg):  # `function NAME {` defines; the body follows
            k += 2
            continue
        w = base(t)
        if w in RUNNERS and seg[k + 1:k + 2] == [RUNNERS[w]]:
            rest = seg[k + 2:]
            if w in ("mise", "rtx", "asdf"):  # `mise exec node@20 -- cmd`: tools, then --
                if "--" not in rest:
                    return []
                return strip_wrappers(rest[rest.index("--") + 1:])
            seg, k = [w] + rest, 0  # then read like any wrapper: options, then the command
        elif w not in WRAPPERS:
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
            if w in ("command", "builtin") and re.fullmatch(r"-[a-zA-Z]*[vV][a-zA-Z]*", seg[k]):
                lookup = True  # `command -v NAME` only looks NAME up
            k += _opt_words(seg[k], opts)
        if lookup:
            return []
        if w in WRAPPER_OPERANDS and k < len(seg):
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
    short_hit, long_hit, min_len = ("f", "--full", 3) if grep else ("rm", "--regexp", 3)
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


# Bound work before entering the scanner. Its recursive deadline cannot interrupt
# a long scan of a single word. Only the command counts, never event metadata.
MAX_COMMAND_CHARS = 65536
OVERSIZED = "oversized Bash command"


def _expands(tok: str, text: str) -> bool:
    """False if the word `tok` has braces that bash would leave alone: it occurs in the command
    only inside quotes (`pgrep -x '{-f,foo}'`). A word that is not found as written (it was
    built from several quoted parts) is expanded, which errs towards blocking."""
    if "{" not in tok:
        return False
    at = text.find(tok)
    if at < 0:
        return True
    while at >= 0:
        if text[at - 1:at] not in ("'", '"'):
            return True
        at = text.find(tok, at + 1)
    return False


def violation(tool: str, command: str):
    if tool != "Bash" or not command:
        return None
    if len(command) > MAX_COMMAND_CHARS:
        return OVERSIZED
    # Read CRLF text both ways: as bash on Linux does (`EOF\r` does not end a heredoc) and as
    # it would with plain newlines. Either reading that finds a match is enough.
    texts = [command, command.replace("\r\n", "\n")] if "\r" in command else [command]
    for text, seg in ((text, seg) for text in texts for seg in segments(text)):
        seg = strip_wrappers(seg)
        if not seg:
            continue
        if any("{" in t for t in seg):  # `pgrep {-f,} x` is `pgrep -f x`; `{pgrep,-f,x}` too
            seg = [w for t in seg for w in (_brace(t) if _expands(t, text) else [t]) if w]
            seg = strip_wrappers(seg)  # `{sudo,pkill,-f,x}` expands to a wrapper, then the command
            if not seg:
                continue
        cmd = base(seg[0])
        if cmd not in ("pkill", "pgrep", "killall"):
            continue
        args = seg[1:]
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
        hint = (f"Split the command into smaller calls (limit {MAX_COMMAND_CHARS} characters)."
                if kind == OVERSIZED else HINT)
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": f"process-match-guard: {kind} blocked. {hint}"}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())

