"""A deliberately small shell parser for the Bash guard.

It does not execute or expand anything. It splits a command line into simple
commands (across `;`, `&&`, `||`, `|`, newlines, subshells), follows the places
where another command hides (`$(...)`, backticks, `<(...)`, `bash -c '...'`,
`eval`, heredocs fed to a shell) and strips wrappers such as `sudo`, `env`,
`timeout`, `xargs` or `aws-vault exec … --` so the real program is `argv[0]`.

Anything it cannot follow is reported through `Parsed.uncertain` rather than
guessed at, so the caller can fall back to the stricter decision.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Set, Tuple

MAX_DEPTH = 6

SHELLS = frozenset(("sh", "bash", "zsh", "ksh", "dash", "ash", "fish"))
_STRIP_KEYWORDS = frozenset(("if", "then", "else", "elif", "do", "while", "until", "!", "{", "(", "fi", "done", "esac", "}", ")"))
_SKIP_KEYWORDS = frozenset(("for", "select", "case", "function"))
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+?=(.*)$", re.S)
_REDIRECT = re.compile(r"&>>|&>|<<<|<<-|<<|<>|>>|>\||>&|<&|>|<")

_SUDO_ARG_OPTS = frozenset(("-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U", "-r", "-t"))
_XARGS_ARG_OPTS = frozenset(("-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-J", "-R", "-S"))
_TIMEOUT_ARG_OPTS = frozenset(("-s", "-k"))
_WATCH_ARG_OPTS = frozenset(("-n", "--interval", "-q", "--equexit"))
_SIMPLE_WRAPPERS = frozenset(("command", "builtin", "exec", "nohup", "setsid", "chronic", "unbuffer", "time", "stdbuf", "caffeinate", "ionice", "nice"))
_DASHDASH_WRAPPERS = frozenset(("op", "doppler", "chamber", "dotenv", "direnv", "saml2aws", "aws-sso", "with-env", "envchain", "teller", "infisical"))
_RUN_WRAPPERS = frozenset(("poetry", "pipenv", "uv", "bundle", "pnpm", "mise", "asdf", "hatch", "pdm", "rye"))
_NPX = frozenset(("npx", "bunx", "pnpx"))
_PROFILE_FLAG_TOOLS = frozenset(("aws", "sam", "cdk", "eksctl", "serverless", "sls", "copilot", "awslocal"))


class Cmd(object):
    """One simple command after wrappers were removed."""

    __slots__ = ("argv", "env", "redirects", "sep", "dynamic", "nested", "heredoc", "sudo", "xargs")

    def __init__(self, sep: str = ""):
        self.argv: List[str] = []
        self.env: Dict[str, str] = {}
        self.redirects: List[Tuple[str, str]] = []
        self.sep = sep
        self.dynamic = False
        self.nested = False
        self.heredoc = ""
        self.sudo = False
        self.xargs = False

    @property
    def name(self) -> str:
        if not self.argv:
            return ""
        base = os.path.basename(self.argv[0]).lower()
        return base[:-4] if base.endswith(".exe") else base

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "Cmd(%r)" % (self.argv,)


class Parsed(object):
    def __init__(self) -> None:
        self.commands: List[Cmd] = []
        self.uncertain = False
        self.profiles: Set[str] = set()
        self.kube_contexts: Set[str] = set()
        self.inline_credentials = False


class _State(object):
    def __init__(self) -> None:
        self.uncertain = False
        self.nested: List[str] = []


def _match_paren(text: str, open_index: int) -> int:
    """Index of the `)` closing the `(` at open_index, or -1."""
    depth, i, n = 0, open_index, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            j = text.find("'", i + 1)
            if j == -1:
                return -1
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                return -1
            i = j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _tokenize(text: str, state: _State) -> List[Tuple[str, str, bool]]:
    """Tokens are (kind, text, dynamic) with kind in word|op|redir|heredoc."""
    tokens: List[Tuple[str, str, bool]] = []
    buf: List[str] = []
    has = False
    dyn = False
    pending: List[Tuple[str, bool]] = []
    i, n = 0, len(text)

    def flush() -> None:
        nonlocal buf, has, dyn
        if has:
            tokens.append(("word", "".join(buf), dyn))
        buf, has, dyn = [], False, False

    def substitution(start: int) -> int:
        """Handle `$(`/`<(`/`>(` whose `(` sits at start+1; returns the next index."""
        nonlocal has, dyn
        end = _match_paren(text, start + 1)
        if end == -1:
            state.uncertain = True
            buf.append(text[start:])
            has = dyn = True
            return n
        if text[start + 2:start + 3] != "(":  # not arithmetic $(( ))
            state.nested.append(text[start + 2:end])
        buf.append(text[start:end + 1])
        has = dyn = True
        return end + 1

    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n:
                if text[i + 1] != "\n":
                    buf.append(text[i + 1])
                    has = True
                i += 2
            else:
                i += 1
            continue
        if ch == "'":
            j = text.find("'", i + 1)
            if j == -1:
                state.uncertain = True
                j = n
            buf.append(text[i + 1:j])
            has = True
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                cj = text[j]
                if cj == "\\" and j + 1 < n and text[j + 1] in '"\\$`\n':
                    if text[j + 1] != "\n":
                        buf.append(text[j + 1])
                    j += 2
                    continue
                if cj == "$" and text[j + 1:j + 2] == "(":
                    end = _match_paren(text, j + 1)
                    if end == -1:
                        state.uncertain = True
                        buf.append(text[j:])
                        j = n
                        break
                    if text[j + 2:j + 3] != "(":
                        state.nested.append(text[j + 2:end])
                    buf.append(text[j:end + 1])
                    dyn = True
                    j = end + 1
                    continue
                if cj == "`":
                    k = text.find("`", j + 1)
                    if k == -1:
                        state.uncertain = True
                        buf.append(text[j:])
                        j = n
                        break
                    state.nested.append(text[j + 1:k])
                    buf.append(text[j:k + 1])
                    dyn = True
                    j = k + 1
                    continue
                if cj == "$":
                    dyn = True
                buf.append(cj)
                j += 1
            if j >= n:
                state.uncertain = True
            has = True
            i = j + 1
            continue
        if ch == "$":
            nxt = text[i + 1:i + 2]
            if nxt == "(":
                i = substitution(i)
                continue
            if nxt == "{":
                end = text.find("}", i + 2)
                if end == -1:
                    state.uncertain = True
                    end = n - 1
                buf.append(text[i:end + 1])
                has = dyn = True
                i = end + 1
                continue
            if nxt == "'":
                j = i + 2
                while j < n and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
                buf.append(text[i + 2:j])
                has = True
                i = j + 1
                continue
            buf.append(ch)
            has = dyn = True
            i += 1
            continue
        if ch == "`":
            k = text.find("`", i + 1)
            if k == -1:
                state.uncertain = True
                k = n
            state.nested.append(text[i + 1:k])
            buf.append(text[i:k + 1])
            has = dyn = True
            i = k + 1
            continue
        if ch in " \t\r":
            flush()
            i += 1
            continue
        if ch == "\n":
            flush()
            pos = i + 1
            for delimiter, strip_tabs in pending:
                body: List[str] = []
                while pos <= n:
                    j = text.find("\n", pos)
                    line = text[pos:] if j == -1 else text[pos:j]
                    pos = n + 1 if j == -1 else j + 1
                    if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                        break
                    body.append(line)
                tokens.append(("heredoc", "\n".join(body), False))
            pending = []
            tokens.append(("op", "\n", False))
            i = min(pos, n)
            continue
        if ch == "#" and not has:
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if ch in "<>" and text[i + 1:i + 2] == "(":
            i = substitution(i)
            continue
        if ch in "<>" or (ch == "&" and text[i + 1:i + 2] == ">"):
            if has and "".join(buf).isdigit():
                buf, has, dyn = [], False, False  # file-descriptor prefix such as 2>
            else:
                flush()
            match = _REDIRECT.match(text, i)
            op = match.group(0) if match else ch
            i += len(op)
            if op in (">&", "<&"):
                j = i
                while j < n and (text[j].isdigit() or text[j] == "-"):
                    j += 1
                if j > i:  # fd duplication such as 2>&1
                    i = j
                    continue
                op = ">"
            if op in ("<<", "<<-"):
                while i < n and text[i] in " \t":
                    i += 1
                j = i
                while j < n and text[j] not in " \t\n;|&<>()":
                    j += 1
                delimiter = text[i:j].replace("'", "").replace('"', "").replace("\\", "")
                if delimiter:
                    pending.append((delimiter, op == "<<-"))
                i = j
                continue
            tokens.append(("redir", op, False))
            continue
        if ch in "{}":
            nxt = text[i + 1:i + 2]
            if not has and (nxt == "" or nxt in " \t\n;"):
                tokens.append(("op", ch, False))
                i += 1
                continue
            buf.append(ch)
            has = True
            i += 1
            continue
        if ch in ";|&()":
            flush()
            two = text[i:i + 2]
            op = two if two in ("&&", "||", ";;", "|&") else ch
            tokens.append(("op", op, False))
            i += len(op)
            continue
        buf.append(ch)
        has = True
        i += 1
    flush()
    return tokens


def _group(tokens: List[Tuple[str, str, bool]]) -> List[Tuple[Cmd, List[Tuple[str, bool]]]]:
    grouped: List[Tuple[Cmd, List[Tuple[str, bool]]]] = []
    cur, words = Cmd(""), []  # type: Tuple[Cmd, List[Tuple[str, bool]]]
    redirect: Optional[str] = None

    def close(next_sep: str) -> None:
        nonlocal cur, words
        if words or cur.redirects or cur.heredoc:
            grouped.append((cur, words))
        cur, words = Cmd(next_sep), []

    for kind, value, dynamic in tokens:
        if kind == "op":
            close(value)
        elif kind == "redir":
            redirect = value
        elif kind == "heredoc":
            cur.heredoc += value + "\n"
        elif redirect is not None:
            cur.redirects.append((redirect, value))
            redirect = None
        else:
            words.append((value, dynamic))
    close("")
    return grouped


def _drop_options(argv: List[str], with_arg: frozenset) -> None:
    while argv and argv[0].startswith("-") and argv[0] != "--":
        option = argv.pop(0)
        if option in with_arg and argv:
            argv.pop(0)
    if argv and argv[0] == "--":
        argv.pop(0)


def _pull_assignments(argv: List[str], env: Dict[str, str]) -> None:
    while argv:
        match = _ASSIGNMENT.match(argv[0])
        if not match:
            break
        env[match.group(1)] = match.group(2)
        argv.pop(0)


def _normalize(cmd: Cmd, words: List[Tuple[str, bool]], parsed: Parsed, depth: int) -> List[Cmd]:
    """Strip keywords/assignments/wrappers; return this command plus any it hides."""
    extra: List[Cmd] = []
    argv = [w for w, _ in words]
    dynamic = dict((w, d) for w, d in words)

    while argv and argv[0] in _STRIP_KEYWORDS:
        argv.pop(0)
    if argv and argv[0] in _SKIP_KEYWORDS:
        return []
    _pull_assignments(argv, cmd.env)

    for _ in range(12):  # wrappers can stack: sudo env timeout 5 aws ...
        if not argv:
            break
        head = os.path.basename(argv[0]).lower()
        if head in ("sudo", "doas"):
            argv.pop(0)
            _drop_options(argv, _SUDO_ARG_OPTS)
            cmd.sudo = True
        elif head == "env":
            argv.pop(0)
            _drop_options(argv, frozenset(("-u", "-C", "-S")))
            _pull_assignments(argv, cmd.env)
            if not argv:
                argv = ["env"]
                break
        elif head in _SIMPLE_WRAPPERS:
            if head == "command" and argv[1:2] and argv[1] in ("-v", "-V"):
                break
            argv.pop(0)
            _drop_options(argv, frozenset(("-n", "-c", "-t", "-w")) if head in ("nice", "ionice", "caffeinate") else frozenset())
        elif head in ("timeout", "gtimeout"):
            argv.pop(0)
            _drop_options(argv, _TIMEOUT_ARG_OPTS)
            if argv:
                argv.pop(0)  # the duration
        elif head == "watch":
            argv.pop(0)
            _drop_options(argv, _WATCH_ARG_OPTS)
            if len(argv) == 1 and depth < MAX_DEPTH:
                extra.extend(_parse_into(argv[0], parsed, depth + 1, nested=True))
                argv = ["watch"]
                break
        elif head in ("xargs", "gxargs"):
            argv.pop(0)
            _drop_options(argv, _XARGS_ARG_OPTS)
            cmd.xargs = True
            if not argv:
                argv = ["xargs"]
                break
        elif head == "aws-vault" and argv[1:2] == ["exec"]:
            rest = argv[2:]
            profile = next((a for a in rest if not a.startswith("-")), None)
            if profile and profile != "--":
                parsed.profiles.add(profile)
            argv = rest[rest.index("--") + 1:] if "--" in rest else []
        elif head in _DASHDASH_WRAPPERS and "--" in argv:
            argv = argv[argv.index("--") + 1:]
        elif head in _RUN_WRAPPERS and argv[1:2] and argv[1] in ("run", "exec", "x", "dlx"):
            argv = argv[2:]
            _drop_options(argv, frozenset())
        elif head in _NPX:
            argv.pop(0)
            _drop_options(argv, frozenset(("-p", "--package", "-c")))
        elif head.startswith("python") and argv[1:2] and os.path.basename(argv[1]) == "crew":
            argv = ["crew"] + argv[2:]
        else:
            break
        _pull_assignments(argv, cmd.env)

    cmd.argv = argv
    if not argv:
        return ([cmd] if cmd.env or cmd.redirects else []) + extra
    cmd.dynamic = bool(dynamic.get(argv[0])) or "$" in argv[0] or "`" in argv[0]

    name = cmd.name
    if name in SHELLS:
        script = None
        for index, arg in enumerate(argv[1:], start=1):
            if arg.startswith("-") and not arg.startswith("--") and "c" in arg[1:]:
                script = argv[index + 1] if index + 1 < len(argv) else None
                break
        if script is not None:
            if depth < MAX_DEPTH:
                extra.extend(_parse_into(script, parsed, depth + 1, nested=True))
            else:
                parsed.uncertain = True
        if cmd.heredoc and depth < MAX_DEPTH:
            extra.extend(_parse_into(cmd.heredoc, parsed, depth + 1, nested=True))
    elif name in ("find", "gfind", "fd", "fdfind", "parallel"):
        # `find … -exec CMD … ;` and friends run another program per match.
        markers = ("-exec", "-execdir", "-ok", "-okdir") if name.endswith("find") else (("-x", "--exec", "-X", "--exec-batch") if name.startswith("fd") else ())
        start = next((i for i, arg in enumerate(argv) if arg in markers), None) if markers else 0
        if start is not None:
            inner = []
            for arg in argv[start + 1:]:
                if arg in (";", "+", ":::"):
                    break
                inner.append(arg)
            inner = [arg for arg in inner if not (name == "parallel" and arg.startswith("-"))]
            if inner and depth < MAX_DEPTH:
                hidden = Cmd(cmd.sep)
                hidden.nested = True
                extra.extend(_normalize(hidden, [(arg, "$" in arg) for arg in inner], parsed, depth + 1))
    elif name == "eval":
        if depth < MAX_DEPTH:
            extra.extend(_parse_into(" ".join(argv[1:]), parsed, depth + 1, nested=True))
        else:
            parsed.uncertain = True
    elif name == "ssh" and cmd.heredoc:
        parsed.uncertain = True
    return [cmd] + extra


def _parse_into(text: str, parsed: Parsed, depth: int, nested: bool) -> List[Cmd]:
    state = _State()
    tokens = _tokenize(text, state)
    if state.uncertain:
        parsed.uncertain = True
    commands: List[Cmd] = []
    for cmd, words in _group(tokens):
        cmd.nested = nested
        commands.extend(_normalize(cmd, words, parsed, depth))
    for source in state.nested:
        if depth < MAX_DEPTH:
            commands.extend(_parse_into(source, parsed, depth + 1, nested=True))
        else:
            parsed.uncertain = True
    return commands


def _collect_identity(parsed: Parsed) -> None:
    """Record which AWS profiles / kube contexts the command line selects."""
    for cmd in parsed.commands:
        for key in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
            if cmd.env.get(key):
                parsed.profiles.add(cmd.env[key])
        if cmd.env.get("AWS_SECRET_ACCESS_KEY") or cmd.env.get("AWS_SESSION_TOKEN"):
            parsed.inline_credentials = True
        argv, name = cmd.argv, cmd.name
        if not argv:
            continue
        if name == "assume":
            profile = next((a for a in argv[1:] if not a.startswith("-")), None)
            if profile:
                parsed.profiles.add(profile)
        if name in ("export", "declare", "typeset", "local", "readonly", "set"):
            for arg in argv[1:]:
                match = _ASSIGNMENT.match(arg)
                if not match:
                    continue
                if match.group(1) in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE") and match.group(2):
                    parsed.profiles.add(match.group(2))
                if match.group(1) in ("AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN") and match.group(2):
                    parsed.inline_credentials = True
        for index, arg in enumerate(argv[1:], start=1):
            value = None
            if "=" in arg and arg.startswith("--"):
                flag, value = arg.split("=", 1)
            else:
                flag = arg
                if index + 1 < len(argv):
                    value = argv[index + 1]
            if not value:
                continue
            if flag == "--profile" and name in _PROFILE_FLAG_TOOLS:
                parsed.profiles.add(value)
            elif flag in ("--context", "--kube-context") and name in ("kubectl", "oc", "helm", "k9s", "stern", "kustomize", "flux", "argocd"):
                parsed.kube_contexts.add(value)


def parse(command_line: str) -> Parsed:
    parsed = Parsed()
    if not command_line or not command_line.strip():
        return parsed
    try:
        parsed.commands = _parse_into(command_line, parsed, 0, nested=False)
    except (IndexError, ValueError, RecursionError):
        parsed.uncertain = True
    _collect_identity(parsed)
    return parsed
