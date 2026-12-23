"""Tests for process_match_guard.py.  Run: python3 -m pytest"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "process_match_guard.py"


def run(payload, env=None):
    """Feed one hook payload to the guard. Returns the parsed JSON reply, or None if it allowed the call."""
    e = {k: v for k, v in os.environ.items() if k != "PROCESS_GUARD_OFF"}
    e.update(env or {})
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    p = subprocess.run([sys.executable, str(HOOK)], input=raw, capture_output=True, text=True,
                       encoding="utf-8", env=e, timeout=30)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout) if p.stdout.strip() else None


def bash(command):
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def decision(reply):
    return (reply or {}).get("hookSpecificOutput", {}).get("permissionDecision")


DENY = ["pkill -f blender", "pgrep -f 'render.py'", "pkill -af node", "pgrep -af node", "sudo pkill -f x",
        "sudo pkill --full x", "timeout 5s pgrep --full foo", "echo hi && pkill -f worker", "killall -r 'blen.*'",
        "FOO=1 pkill -f x", "/usr/bin/pkill -f y", "cd /tmp && timeout 10 pkill -f render"]

ALLOW = ["pkill -x blender", "pgrep -x node", "kill 1234", "killall blender", "echo 'pkill -f is bad'",
         "rg -e 'pkill -f' docs/", "ps -C blender -o pid,args", "cat <<EOF\npkill -f x\nEOF", "pgrep -- -f"]

# Ways an agent (or a reviewer) tried to slip the same command past the guard.
WRAPPED = ["pkill \\\n-f blender", "sudo -u bob pkill -f x", "nice -n 5 pkill -f x", "env -i FOO=1 pkill -f x",
           "timeout -s KILL 5 pkill -f x", "echo x | xargs -n1 pkill -f", "xargs -0 -I{} pgrep -f {}",
           "bash -c 'pkill -f x'", "sh -lc \"pgrep -af node\"", "echo `pkill -f x`", "echo \"$(pkill -f x)\"",
           "bash <<EOF\npkill -f x\nEOF", "doas -u root pkill -f x", "ssh buildbox 'pkill -f blender'",
           "ssh -p 2222 -i key user@box pkill -f x", "ssh -o BatchMode=yes box \"pgrep -af node\"",
           "pkill --ful x", "pgrep --fu x", "eval 'pkill -f x'", "watch -n 1 pgrep -f x", "killall --regex 'a.*'"]


@pytest.mark.parametrize("cmd", DENY)
def test_denies(cmd):
    reply = run(bash(cmd))
    assert decision(reply) == "deny"
    assert "pgrep -x" in reply["hookSpecificOutput"]["permissionDecisionReason"]


@pytest.mark.parametrize("cmd", ALLOW)
def test_allows(cmd):
    assert run(bash(cmd)) is None


@pytest.mark.parametrize("cmd", WRAPPED)
def test_wrapped_forms_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ["ssh box uptime", "ssh box 'pkill -x blender'", "eval echo hi",
                                 "python3 - <<EOF\nprint('pkill -f x')\nEOF"])
def test_safe_lookalikes_allowed(cmd):
    assert run(bash(cmd)) is None


def test_other_tools_pass():
    assert run({"tool_name": "Read", "tool_input": {"file_path": "/x"}}) is None


def test_off_switch():
    assert run(bash("pkill -f x"), env={"PROCESS_GUARD_OFF": "1"}) is None


@pytest.mark.parametrize("raw", ["", "not json", "{not json", "{\"tool_name\": \"Bash\"}", "[]", "﻿" + json.dumps(bash("ls"))])
def test_fails_open(raw):
    assert run(raw) is None


def test_bom_prefixed_payload_still_checked():
    assert decision(run("﻿" + json.dumps(bash("pkill -f x")))) == "deny"


# Round 3 (Codex review): bypasses found after the first release candidate.
BYPASSES = [
    "if true; then pkill -f worker; fi", "{ pkill -f worker; }", "while true; do pgrep -f x; done",
    "true # don't care\npkill -f worker",                      # apostrophe in a comment hid the call
    "cat <<EOF; pkill -f worker\ntext\nEOF",                  # opener line is still a command
    "cat <<EOF\n$(pkill -f worker)\nEOF",                      # unquoted heredoc body expands
    "cat <<EOF\n`pkill -f worker`\nEOF",
    "sudo --user root pkill -f worker", "env -S 'pkill -f worker'", "env --split-string='pgrep -f x'",
    "printf '%s\\n' worker | xargs --max-lines 1 pkill -f",
    "pkill $'-f' worker", "p\\\nkill -f worker",
    "printf '%s\\n' 'pkill -f worker' | bash", "echo 'pgrep -af x' | sh -s",
    "killall -m 'render.*'", "pkill -u root -f x", "pgrep -d, -f x",
]


@pytest.mark.parametrize("cmd", BYPASSES)
def test_round3_bypasses_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


FALSE_POSITIVES = [
    "echo '$(pkill -f worker)'", "command -v pkill -f", "command -V pgrep -f",
    "pgrep -d '-f' -x worker", "pgrep -d -f -x worker", "pgrep -- --full", "pgrep -x worker # -f",
    "cat <<'EOF'\n$(pkill -f worker)\nEOF", "echo $#", "pkill -u root -x worker",
]


@pytest.mark.parametrize("cmd", FALSE_POSITIVES)
def test_round3_false_positives_allowed(cmd):
    assert run(bash(cmd)) is None


def test_deny_output_contract():
    out = run(bash("pkill -f x"))
    assert set(out) == {"hookSpecificOutput"}
    assert out["hookSpecificOutput"]["hookEventName"] == "PreToolUse"
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize("value", ["0", "", "false"])
def test_off_switch_ignores_other_values(value):
    assert decision(run(bash("pkill -f x"), env={"PROCESS_GUARD_OFF": value})) == "deny"


# Round 4 (second Codex review of the round-3 fixes).
ROUND4_DENY = [
    "echo \\ #tag; pgrep -f 'a^'",                  # escaped space: #tag is part of the word, not a comment
    "echo $#; pgrep -f 'a^'",
    "echo `pgrep '-f' a^`", "echo $(pgrep '-f' a^)", "echo `'pgrep' -f a^`",
    "pgrep -d -- --full 'a^'",                     # -- is the delimiter value, not end of options
    "pkill -HUP -f worker", "pkill -9 -f worker", "pkill -SIGTERM -f worker",
    "env -S '-i pgrep -f a^'", "env -S'NAME=a pgrep -f a^'", "env --split-string='pgrep -f a^'",
    "printf '%s\\n' pgrep -f 'a^' | bash", "echo pgrep -f a^ | sh -s", "printf 'pkill -f x\\n' | bash -x",
    "cat <<EOF\n$(pgrep -f a^)\nEOF",
]
ROUND4_ALLOW = [
    "cat <<EOF\n\\$(pgrep -f a^)\nEOF",           # escaped: prints literal text
    "echo 'pgrep -f a^' > /dev/null; bash --version",  # shell not fed by a pipe
    "pgrep -x \"$'-f'\"",                           # $'..' inside double quotes is literal
    "pgrep -d --full -x 'a^'",                     # --full is the delimiter value
    "pgrep -d '-f' -x x", "pkill -HUP -x worker", "pkill -9 -x worker",
    "echo '`pgrep -f a^`'",
]


@pytest.mark.parametrize("cmd", ROUND4_DENY)
def test_round4_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND4_ALLOW)
def test_round4_allowed(cmd):
    assert run(bash(cmd)) is None


# Round 5 (third Codex review).
ROUND5_DENY = [
    "killall --ignore-case -r 'a^'",
    "# \"\npgrep $'-f' 'a^'",                       # a quote inside a comment must not open a string
    "printf '%s\\n' 'pgrep -f a^' |\n bash", "printf '%s\\n' 'pgrep -f a^' |& bash",
    "echo \"$(pgrep '-f' a^)\"",
]
ROUND5_ALLOW = [
    "echo pgrep -f 'a^' | bash --version",
    "printf 'echo ok\\n' pgrep -f 'a^' | bash",         # FORMAT has no %: only FORMAT is printed
    "cat <<'EOF'\nEOF \npgrep -f 'a^'\nEOF",            # `EOF ` with a trailing space is body text
    "cat <<EOF\n\\$(pgrep -f a^)\nEOF",
]


@pytest.mark.parametrize("cmd", ROUND5_DENY)
def test_round5_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND5_ALLOW)
def test_round5_allowed(cmd):
    assert run(bash(cmd)) is None


# Round 6 (fourth Codex review).
ROUND6_DENY = [
    "cat <<'EOF' >/dev/null\n# '\n'\nEOF\npgrep $'-f' a^",    # heredoc body quotes must not leak into later lines
    "printf '%s\\n' 'pgrep -f a^' | bash -h",
    "printf '%s\\n' 'pgrep -f a^' | bash -s -- --help",
    "# <<EOF\npgrep -f a^\nEOF",                                # an opener inside a comment is not a heredoc
    "# comment \\\npgrep -f a^",                                # a comment ends at its newline
    "function f { pgrep -f a^; }; f", "function f() { pgrep -f a^; }",
]
ROUND6_ALLOW = [
    "false 'pgrep -f a^' |& bash",
    "printf '%s\\n' 'pgrep -f a^' |\n bash -n",
    "echo '<<EOF'\npgrep -x a\nEOF",
]


@pytest.mark.parametrize("cmd", ROUND6_DENY)
def test_round6_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND6_ALLOW)
def test_round6_allowed(cmd):
    assert run(bash(cmd)) is None


# Round 7 (fifth Codex review).
ROUND7_DENY = [
    "echo '<<EOF'\npgrep -f a^\nEOF",                    # quoted opener is not a heredoc: pgrep runs
    "printf '%s\\n' 'pgrep -f a^' | bash -s -- -n",
    "bash \\\n<<'EOF'\n# '\npgrep -f a^\nEOF",
    ": \\\n# '\npgrep $'-f' a^",
]
ROUND7_ALLOW = [
    "cat <<E\\\nOF\npgrep -f a^\nEOF",
    "cat \\' <<'EOF'\npgrep -f a^\nEOF",
    "printf '%s\\n' 'pgrep -f a^' | bash --help --",
    "printf '%s\\n' 'pgrep -f a^' | bash --version --",
]


@pytest.mark.parametrize("cmd", ROUND7_DENY)
def test_round7_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND7_ALLOW)
def test_round7_allowed(cmd):
    assert run(bash(cmd)) is None


# Round 8: found by running each command through real bash with a logging pgrep stub.
ROUND8_DENY = [
    "cat <<'EOF'\nX\\\nEOF\npgrep -f a^\nEOF",       # a quoted body keeps its backslash-newline: EOF ends it
    "cat <<'EOF'\n'\nEOF\npgr\\\nep -f a^",          # a quote inside a body is data, so the continuation is real
    "printf '%s\\n' 'pgrep -f a^' | bash --init-file --help -s",  # --help is the init file's name
    "printf '%s\\n' 'pgrep -f a^' | bash -s -- operand",  # -s: operands are $1.., stdin is still the script
    "printf '%s\\n' 'pgrep -f a^' | bash +x",
    "printf '%s\\n' 'pgrep -f a^' | bash -s - -n",   # -n after `-` is an operand, not noexec
    "bash <<< 'pgrep -f a^'",
    "bash <<<'pgrep -f a^'",
    "cat <<'EOF' | bash\npgrep -f a^\nEOF",
    "source /dev/stdin <<'EOF'\npgrep -f a^\nEOF",
    "bash +c 'pgrep -f a^'",
    "pgrep -f a^\n\"",                                 # bash runs line 1 before it finds the open quote
    "x=\"$(cat <<'EOF'\n\"\nEOF\n)\"\npgrep -f a^",   # a heredoc inside $(...) inside double quotes
    "cat <<EOF\nE\\\nOF\npgrep -f a^",                # unquoted body: the continuation joins E and OF
    "cat <<'EOF'\nEOF\r\ncat <<'X'\nEOF\npgrep -f a^\nX",  # `EOF\r` does not end the body
    "echo '<<EOF'\npgrep -x a\npgrep -f a^\nEOF",
    "printf '%s\\n' 'pgrep -f a^' | bash -n +n",      # +n turns the syntax-check mode off again
    "printf '%s\\n' 'pgrep -f a^' | bash 2>/dev/null",  # a redirect is not a script file
    "echo $((1<<2))\npgrep -f a^\n2",                 # << in arithmetic is a shift, not a heredoc
    "((y = 1 << 2))\npgrep -f a^\n2",
    "x=`echo '`\npgrep -f a^",                          # `...` ends at the next backtick, quote or not
    "pgrep -f a^ X\\",                                 # a trailing backslash is a literal backslash
    "x=$(cat <<'EOF'\nEOFa) ; pgrep -f a^\nEOF",       # bash 5: in $(...), `EOF...)` ends the body
    "x=$(\ncat <<EOF\nEOF\\\npgrep -f a^)",
    "cat <<EOF && \\\nx=$(\npgrep -f a^)\nbody\nEOF",  # the body starts after the $(...) closes
    "echo \"$(cat <<'EOF'\n`\nEOF\n)\"\npgrep -f a^",
    "pkill \\\r\n-f blender",                          # CRLF continuation, as on Windows
]

ROUND8_ALLOW = [
    "cat <<'EOF'\nE\\\nOF\npgrep -f a^\nEOF",         # quoted body: no continuation, EOF on line 4 ends it
    "cat <<EOF\nX\\\\\nEOF\npgrep -x a",
    "cat <<EOF\n\\$(pgrep -f a^)\nEOF",
    "printf '%s\\n' 'pgrep -f a^' | bash -o noexec",
    "printf '%s\\n' 'pgrep -f a^' | bash -s --help",  # bash refuses: long options must come first
    "printf '%s\\n' 'pgrep -f a^' | bash -- script.sh",
    "pgrep -x a; echo '",
    "cat <<\"EOF\"\n$(pgrep -f a^)\nEOF\r\nEOF",
    "cat <<'EOF'\r\npgrep -f a^\r\nEOF\r\necho ok",
    "x=$(cat <<EOF)\npgrep -f a^\nEOF",               # the body is read after the line ends
]


@pytest.mark.parametrize("cmd", ROUND8_DENY)
def test_round8_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND8_ALLOW)
def test_round8_allowed(cmd):
    assert run(bash(cmd)) is None


# Round 9: found by an independent review of round 8, checked against bash 5.2 where it runs
ROUND9_DENY = [
    'n="$(grep -c "can\'t connect" log)"; pgrep -f a^',  # nested quotes inside "$(...)"
    'v="${x%"\'"}"; pgrep -f a^',
    "watch 'pgrep -f x'",                               # watch and parallel run their words with sh -c
    "parallel 'pkill -f {}' ::: a",
    "watch -d pgrep -f x",
    "ssh host <<'EOF'\npkill -f x\nEOF",               # the remote shell reads the heredoc
    "ssh host bash -s <<'EOF'\npkill -f x\nEOF",
    "cat <<'EOF' | ssh host bash -s\npkill -f x\nEOF",
    "echo 'pkill -f x' | ssh host",
    "pgrep 2>&1 -f a^",                                 # redirections are not command separators
    "echo 'pgrep -f a^' 2>&1 | bash",
    "pgrep>out -f a^",
    "bash<<<'pgrep -f a^'",
    "sh -c -- 'pgrep -f a^'",                           # options after -c
    "bash -c -e 'pgrep -f a^'",
    "{ cat <<'EOF'\npgrep -f a^\nEOF\n} | bash",        # the heredoc feeds a shell from elsewhere
    "cat <<'EOF' |\npgrep -f a^\nEOF\nbash",
    "{ bash; } <<'EOF'\npgrep -f a^\nEOF",
    "x=$(cat <(cat <<'EOF'\nEOFa)\npgrep -f a^\n)",     # <(...) ends a heredoc like $(...)
    "echo $(true)#c; pgrep -f a^",                      # a # after $(...) is part of the word
    "source <(echo 'pgrep -f a^')",                     # what a substitution prints, run as a script
    "bash < <(echo 'pgrep -f a^')",
    "eval \"$(echo 'pgrep -f a^')\"",
    "echo 'pgrep -f a^' | (bash)",
    "echo 'pgrep -f a^' | sh -c 'exec bash'",
    "printf 'pgrep -%s a^\\n' f | bash",
    "coproc pgrep -f a^",                               # more wrappers
    "exec -a foo pgrep -f a^",
    "stdbuf -o L pgrep -f a^",
    "setsid pgrep -f a^",
    "flock /tmp/l pgrep -f a^",
    "flock /tmp/l -c 'pgrep -f a^'",
    "find . -exec pkill -f x ';'",
    "su -c 'pkill -f x'",
    "script -qc 'pkill -f x' /dev/null",
    "busybox pkill -f x",
    "taskset -c 0 pgrep -f a^",
    "chrt 10 pgrep -f a^",
    "eval -- 'pgrep -f a^'",
    "builtin eval 'pgrep -f a^'",
    "mksh -c 'pgrep -f a^'",
    "tcsh -c 'pgrep -f a^'",
    "pgrep $'\\u2d'f a^",                               # $'...' escapes bash decodes
    "pgrep $'\\x2d'f a^",
    "x=$[1<<2]\npgrep -f a^",                           # << that is arithmetic, not a heredoc
    "a[1<<2]=5\npgrep -f a^",
    "(cat <<EOF\nx\nEOF\n)\npgrep -f a^",              # a body read inside ( )
    "cat <<\\\nEOF\nx\nEOF\npgrep -f a^",              # a continuation after <<
    "pgrep {-f,} a^",                                   # brace and default-value expansion
    "pgrep ${X:--f} a^",
    'echo "`echo \\"x\\"`"; pgrep -f a^',              # \" inside backticks inside "..."
]

ROUND9_ALLOW = [
    "bash --version; cat > doc.md <<'EOF'\npkill -f x\nEOF",
    "cat > notes.md <<'EOF'\npkill -f x is bad\nEOF\nbash x.sh",
    "while read l; do echo $l; done <<'EOF'\npkill -f x\nEOF",
    "echo 'pkill -f x' > note.txt 2>&1",
    "grep -r 'pkill -f' . 2>&1 | head",
    "ls >| out",
    "watch -n 5 'pgrep -x a'",
    "find . -name '*.py' -exec grep -l 'pkill -f' {} +",
    "x=$(pgrep -x a) # pkill -f is banned",
    "git commit -m 'Block pkill -f'",
    "cat <<\\\n\tEOF\npgrep -f a^\n\tEOF",              # the delimiter is a tab and EOF
]


@pytest.mark.parametrize("cmd", ROUND9_DENY)
def test_round9_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND9_ALLOW)
def test_round9_allowed(cmd):
    assert run(bash(cmd)) is None


# Round 10: found by a second independent review, checked against bash 5.2 where it runs
ROUND10_DENY = [
    "eval \"$(cat <<'EOF'\npgrep -f foo\nEOF\n)\"",      # a heredoc printed into eval, bash or source
    "bash -c \"$(cat <<'EOF'\npgrep -f foo\nEOF\n)\"",
    "source <(cat <<'EOF'\npgrep -f foo\nEOF\n)",
    "bash < <(cat <<'EOF'\npgrep -f foo\nEOF\n)",
    "bash <(cat <<'EOF'\npgrep -f foo\nEOF\n)",
    "bash <<< \"$(cat <<'EOF'\npgrep -f foo\nEOF\n)\"",
    "bash -c \"`cat <<'EOF'\npgrep -f foo\nEOF\n`\"",
    "x=$((cd . && pgrep -f foo) 2>&1)",                # $(( that bash re-reads as $( (
    "out=$((pgrep -f foo || true) | head -1)",
    "((pgrep -f foo) || true)",
    'pgrep ${x:-"-f"} foo',                              # every ${...} word form
    "pgrep ${x:-'-f'} foo",
    'pgrep "${x:-"-f"}" foo',
    "pgrep ${HOME:+-f} foo",
    "pgrep ${x--f} foo",
    "echo ${x:-#}; pgrep -f foo",
    "echo ${COLOR:- #fff} && pgrep -f foo",
    "echo $(case x in x) pgrep -f foo;; esac)",         # a case pattern's ) inside $(...)
    "echo 'pgrep -f foo' | (cd . && bash)",             # a pipe into a compound command
    "echo 'pgrep -f foo' | { cd .; bash; }",
    "echo 'pgrep -f foo' | if true; then bash; fi",
    "cat <<'EOF' | (cd . && bash)\npgrep -f foo\nEOF",
    "{ echo 'pgrep -f foo'\n} | bash",
    'pgrep $"-f" foo',                                   # $"..." locale strings
    'echo @"\n"; pgrep -f foo; echo "\n"@',              # bash has no PowerShell here-strings
    "pgrep -f foo; bash x__cbsub9__",                    # text that looks like a placeholder
    "bash -s __cbdoc9__; pgrep -f foo",
    "echo " + "{0,1}" * 24 + "; pkill -f x",             # fast, not 16 million words
    "pgrep -{e..g} foo",
    "coproc P { pgrep -f foo; }; wait",
    "eval " * 10 + "pgrep -f foo",                       # too deep to check: blocked
    "killall --r x",
    "tmux send-keys 'pkill -f x' C-m",
    "tmux new -d 'pkill -f x'",
    "screen -X stuff 'pkill -f x\n'",
    "systemd-run --user pkill -f x",
    "strace -f -o out pkill -f x",
    "script -q out pkill -f x",
    "env -P x pkill -f x",
    "pgrep $(echo -f) foo",                              # a word printed by a substitution
    "$(echo pgrep -f foo)",
    "`cat <<EOF | bash\ncat <<\\EOF\npgrep -f a^\n`",      # found by fuzzing against bash
    "cat <<EOF`echo x`\nhi\nEOF`echo x`\npgrep -f a^",
    "cat <<$(echo a b)\nx\n$(echo a b)\npgrep -f a^",
]

ROUND10_ALLOW = [
    "grep -rn 'pkill -f' . ; echo done | sh",
    "cat > n.md <<'EOF'\npgrep -f is bad\nEOF\necho ls | sh",
    "echo $((1 + (2 * 3)))",
    "((x = (1 + 2) * 3))",
    "echo ${x:-default}",
    "case $1 in -f) echo f;; esac",
    "x=$(case $1 in a) echo a;; esac)",
    "echo " + "{0,1}" * 24,
    "gh pr create --body \"$(cat <<'EOF'\nFixes pkill -f misuse\nEOF\n)\"",
    "git commit -m \"$(cat <<'EOF'\nBlock pgrep -f\nEOF\n)\"",
    "tmux new -d 'pgrep -x a'",
    "pgrep -x $(cat name)",
]


@pytest.mark.parametrize("cmd", ROUND10_DENY)
def test_round10_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND10_ALLOW)
def test_round10_allowed(cmd):
    assert run(bash(cmd)) is None


ROUND11_DENY = [
    "trap 'pgrep -f foo' EXIT; true",                  # trap strings run later
    "trap -- 'pgrep -f foo' EXIT",
    "case a in a) echo 'pgrep -f foo';; esac | bash",  # a case statement piped into a shell
    "{ case a in a) echo 'pgrep -f foo';; esac; } | bash",
    "if true; then case a in a) echo 'pgrep -f foo';; esac; fi | bash",
    '"$BASH" -c \'pgrep -f foo\'',                      # the running shell by variable
    'echo \'pgrep -f foo\' | "$SHELL"',
    '"${BASH}" -c \'pgrep -f foo\'',
    "printf -- 'pgrep -f foo\\n' | bash",
    "echo 'pgrep -f foo' > >(bash); sleep 1",           # output sent into a shell by >(...)
    "echo 'pgrep -f foo' | tee >(bash)",
    "tmux new -d pgrep -f foo",                         # tmux and screen run their operands
    "screen -dmS w pgrep -f foo",
    "bash 0<<'EOF'\npgrep -f foo\nEOF",
    "a[1]=2 pgrep -f foo",                              # array and += assignments in front
    "a+=1 pgrep -f foo",
    "{pgrep,-f,foo}",                                   # brace expansion on the command word
    "p{grep,} -f foo",
    "echo -e 'pgrep \\x2df foo' | bash",                # escapes that printf and echo -e decode
    "printf 'pgrep \\055f foo\\n' | bash",
    "BASH_ENV=<(echo 'pgrep -f foo') bash -c :",
    "bash -c 'pgrep \"$@\"' _ -f foo",                  # arguments passed to bash -c
    "bash -c 'pgrep $1 foo' _ -f",
    "caffeinate -i pgrep -f foo",                       # more wrappers and task runners
    "unshare -r pgrep -f foo",
    "fakeroot pgrep -f foo",
    "uv run pgrep -f foo",
    "uv run --with x pgrep -f foo",
    "poetry run pgrep -f foo",
    "mise exec node@20 -- pgrep -f foo",
]

ROUND11_ALLOW = [
    "(cd docs && grep -n 'pkill -f' guide.md); echo done | sh",
    "trap 'rm -f tmp' EXIT",
    "trap - EXIT",
    "trap -p",
    'echo "$SHELL"',
    "tmux new -d -s work",
    "uv run pytest -q",
    "pgrep -u $(id -u) -g $(id -g) -x $(whoami) -P $(cat p) -s $(cat s) -t $(tty)",
    "echo {a,b}{c,d}",
    "printf -- '%s\\n' 'pkill -f is bad' > notes.txt",
]


@pytest.mark.parametrize("cmd", ROUND11_DENY)
def test_round11_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND11_ALLOW)
def test_round11_allowed(cmd):
    assert run(bash(cmd)) is None


def test_many_substitutions_stay_fast():
    import time
    start = time.time()
    assert _module().violation("Bash", "pkill -f x " + "$(echo) " * 30) is not None
    assert time.time() - start < 2


ROUND12_DENY = [
    "echo foo | xargs -rI {} pgrep -f {}",             # option clusters ending in a valued letter
    "echo foo | xargs -0rI {} pgrep -f {}",
    "echo foo | xargs -rn 1 pgrep -f",
    "timeout -vs KILL 5 pgrep -f foo",
    "sudo -Hu bob pgrep -f foo",
    "sudo -Hu root bash -c 'pgrep -f foo'",
    "env -iu FOO pgrep -f foo",
    "strace -fo out.txt pgrep -f foo",
    "timeout inf pgrep -f foo",                         # any timeout duration
    "timeout 1e1 pgrep -f foo",
    "echo 'pgrep -f foo' | (\nbash\n)",                 # a pipe into a multi-line subshell
    "echo 'pgrep -f foo' | (\n  cd .\n  bash\n)",
    "echo 'pgrep -f foo' | ( (bash) )",
    "runuser -u bob -- pgrep -f foo",                   # more wrappers
    "pkexec pgrep -f foo",
    "toybox pgrep -f foo",
    "rbash -c 'pgrep -f foo'",
    "numactl --physcpubind 0 pgrep -f foo",
    "pgrep -$(echo f) foo",                             # a substitution glued to the dash
    "pgrep -`echo f` foo",
    "pgrep${IFS}-f${IFS}foo",
    "mapfile -C 'pgrep -f foo' -c 1 <<< x",
    "watch -tn 1 'pgrep -f foo'",                       # option clusters inside watch and parallel
    "parallel -kj 2 'pkill -f {}' ::: foo",
    "mapfile -tC 'pgrep -f foo' -c 1 arr <<< x",
    "tmux new -d " * 150,                               # too slow to check: blocked, not let through
]

ROUND12_ALLOW = [
    "echo 'pkill -f is bad' > notes.txt; (echo ls | sh)",
    "echo 'pkill -f is bad' > notes.txt && (echo ls | sh)",
    "grep -n 'pkill -f' a.sh; (cd . && echo ls | bash)",
    'echo "pkill${IFS}-f"',
    "mapfile -t lines < file.txt",
    "timeout 5 make test",
    "sudo -Hu bob ls",
    "echo x | xargs -rI {} echo {}",
    "stdbuf -oL make",
    "watch -tn 1 'ls -la'",
]


@pytest.mark.parametrize("cmd", ROUND12_DENY)
def test_round12_denied(cmd):
    assert decision(run(bash(cmd))) == "deny"


@pytest.mark.parametrize("cmd", ROUND12_ALLOW)
def test_round12_allowed(cmd):
    assert run(bash(cmd)) is None


def _module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("process_match_guard", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("cmd", ALLOW + ROUND7_ALLOW + ROUND8_ALLOW + ROUND9_ALLOW
                         + ROUND10_ALLOW + ROUND11_ALLOW
                         + ROUND12_ALLOW)
def test_allowed_without_parser_error(cmd):
    """The hook fails open, so an allow test alone can't tell a clean parse from a crash."""
    assert _module().violation("Bash", cmd) is None


def test_oversized_command_denied_before_scanning():
    out = run(bash("echo " + "x" * 500000 + "; pgrep -f sleep"))
    assert decision(out) == "deny"
    assert "Split the command" in out["hookSpecificOutput"]["permissionDecisionReason"]


# Buyer review 23 Dec 2026: ordinary words that look like wrappers, and brace-built commands.
ROUND13_ALLOW = [
    "echo watch 'pkill -f x'", "echo find . -exec pkill -f {} ';'", "echo tmux 'pkill -f x'",
    "echo parallel 'pkill -f x'", "echo 'watch' 'pgrep -f x'", "git commit -m 'watch' -m 'pkill -f x'",
    "git commit -m 'tmux' -m 'pkill -f x'", "printf '%s\\n' find 'pkill -f x'",
    "pgrep -x '{-f,foo}'", "pgrep -x \"{-f,foo}\"", "echo {pkill,-f,x}", "pgrep -x -- --full",
]
ROUND13_DENY = [
    "{sudo,pkill,-f,x}", "{env,pgrep,-f,x}", "sudo {pkill,-f,x}", "{nice,-n,5,pkill,-f,x}",
    "echo ok; {sudo,pkill,-f,x}", "pgrep {-f,-x} x", "watch 'pkill -f x'", "sudo watch 'pgrep -f x'",
    "find . -exec pkill -f {} ';'", "timeout 5 find . -exec sh -c 'pkill -f x' {} +",
    "tmux send-keys 'pkill -f x' C-m", "parallel 'pkill -f {}' ::: a b",
]


@pytest.mark.parametrize("cmd", ROUND13_DENY)
def test_round13_denied(cmd):
    assert _module().violation("Bash", cmd), cmd


@pytest.mark.parametrize("cmd", ROUND13_ALLOW)
def test_round13_allowed(cmd):
    assert _module().violation("Bash", cmd) is None, cmd


def test_round13_end_to_end():
    assert decision(run(bash("{sudo,pkill,-f,x}"))) == "deny"
    assert run(bash("git commit -m 'watch' -m 'pkill -f x'")) is None


# Cases from the same buyer review (23 Dec 2026) that the older parser in the paid kit got wrong:
# comments with an apostrophe, line continuations, shell keywords and redirections in front of the
# command, find -exec, here-strings, literal mentions of substitutions, option values and `--`.
REVIEW_DENY = [
    "pkill -f x # don't do this", "pkill -\\\nf x", "pkill \\\n -f x", "if true; then pkill -f x; fi",
    "! pgrep -f x", "{ pkill -f x; }", ">out pkill -f x", "pkill -f>log x", "find . -exec pkill -f {} \\;",
    "bash <<< 'pkill -f x'", "printf 'pkill -f x' | bash", "cat <<EOF\n$(pgrep -f x)\nEOF",
    "pkill -f x 2>/dev/null", "pkill -f x >/dev/null 2>&1", "echo foo | xargs -n1 bash -c 'pkill -f x'",
    "pkill -f 'a|b'", "echo ok && /usr/bin/killall -r x", "env -i PATH=/bin sudo -n pkill -f x",
    "sudo -u '#1000' pkill -f x", "echo x | xargs -0rI {} pkill -f {}",
]
REVIEW_ALLOW = [
    "echo ok # stop; pkill -f x", "pkill -x foo # avoid -f", "pgrep -d '-f' foo", "pgrep -- --full",
    "pgrep -Ffoo.pid", "killall -uroot foo", "pgrep -u fred foo", "git commit -m 'remove $(pgrep -f x)'",
    "echo '`pkill -f x`'", "git commit -m 'Use `pgrep -f x` sparingly'", "echo '$(pkill -f x)'",
    "rg -F '$(pgrep -f x)' docs/", "echo \"before; pkill -f x\"", "ssh host 'echo \"pkill -f x\"'",
    "xargs echo pkill -f x", "bash -c 'echo \"pkill -f x\"'", "cat <<'TXT'\n$(pgrep -f x)\nTXT",
    "git commit -m 'docs: pkill -f x\n\npkill -f y'", "pgrep -x 'foo|bar'", "pgrep -x 'foo; pkill -f bar'",
    "echo 'pkill -f x' | cat", "echo 'killall -r x' >notes", "echo 'pkill -f x' | xargs -I{} echo {}",
    "git commit -m 'Avoid pkill -f' -m 'Use a PID'", "command -v pkill", "echo 'pkill -f x' # watch",
]


@pytest.mark.parametrize("cmd", REVIEW_DENY)
def test_review_denied(cmd):
    assert _module().violation("Bash", cmd), cmd


@pytest.mark.parametrize("cmd", REVIEW_ALLOW)
def test_review_allowed(cmd):
    assert _module().violation("Bash", cmd) is None, cmd
