"""Small shared helpers: subprocess, git, paths, JSON, globbing."""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Tuple


def run(cmd: List[str], cwd: Optional[str] = None, timeout: int = 30,
        env: Optional[Dict[str, str]] = None, stdin: Optional[str] = None) -> Tuple[int, str, str]:
    """Run a command without a shell. Never raises; returns (rc, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, env=env, input=stdin, capture_output=True, text=True,
            timeout=timeout, errors="replace",
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", "%s: command not found" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "%s: timed out after %ss" % (cmd[0], timeout)
    except OSError as exc:
        return 126, "", "%s: %s" % (cmd[0], exc)


def which(name: str) -> Optional[str]:
    from shutil import which as _which
    return _which(name)


def git(args: List[str], cwd: Optional[str] = None, timeout: int = 30) -> Optional[str]:
    """Run git and return stripped stdout, or None when the command fails."""
    rc, out, _ = run(["git"] + args, cwd=cwd, timeout=timeout)
    return out.strip() if rc == 0 else None


def find_root(start: str) -> Optional[str]:
    """Nearest ancestor of `start` that is a project: has `.crew/config.json` or is a git repository."""
    here = os.path.realpath(os.path.expanduser(start))
    while here and not os.path.isdir(here):
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent
    while True:
        if os.path.isfile(os.path.join(here, ".crew", "config.json")) or os.path.exists(os.path.join(here, ".git")):
            return here
        parent = os.path.dirname(here)
        if parent == here:
            return None
        here = parent


def project_root(start: Optional[str] = None) -> str:
    """The project a path belongs to.

    Resolved from the path itself, never from where the session happened to
    start: one session can move between repositories (or sit in a folder that
    merely contains several), and each repository keeps its own configuration,
    work items and reports.
    """
    here = start or os.getcwd()
    found = find_root(here)
    if found:
        return found
    env_root = os.environ.get("CLAUDE_PROJECT_DIR")
    if env_root and os.path.isdir(env_root):
        return os.path.realpath(env_root)
    here = os.path.realpath(here)
    return here if os.path.isdir(here) else os.path.dirname(here)


def current_branch(cwd: Optional[str] = None) -> Optional[str]:
    name = git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd)
    return None if name in (None, "HEAD") else name


def default_branch(cwd: Optional[str] = None, configured: str = "") -> str:
    if configured:
        return configured
    ref = git(["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"], cwd=cwd)
    if ref and "/" in ref:
        return ref.split("/", 1)[1]
    for candidate in ("main", "master"):
        if git(["rev-parse", "--verify", "--quiet", "refs/heads/" + candidate], cwd=cwd) is not None:
            return candidate
    return "main"


def merge_base(cwd: Optional[str], base_branch: str) -> Optional[str]:
    """Merge base of HEAD with the remote (preferred) or local base branch."""
    for ref in ("origin/" + base_branch, base_branch):
        if git(["rev-parse", "--verify", "--quiet", ref], cwd=cwd) is None:
            continue
        mb = git(["merge-base", "HEAD", ref], cwd=cwd)
        if mb:
            return mb
    return None


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(path: str, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def write_json(path: str, data: Any) -> None:
    """Atomic JSON write (temp file + rename) so a crash never leaves half a file."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".crew-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def ensure_private_dir(path: str) -> None:
    """Create a directory for local-only output that ignores itself in git.

    Reports and audit trails must never be committed by accident, whether or
    not the project's own .gitignore mentions them.
    """
    os.makedirs(path, exist_ok=True)
    marker = os.path.join(path, ".gitignore")
    if not os.path.exists(marker):
        try:
            with open(marker, "w", encoding="utf-8") as handle:
                handle.write("# local crew output - never commit\n*\n")
        except OSError:
            pass


def append_jsonl(path: str, record: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def sha256_file(path: str) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


_GLOB_CACHE: Dict[str, "re.Pattern[str]"] = {}


def _glob_regex(pattern: str) -> "re.Pattern[str]":
    """Translate a gitignore-ish glob: `**` crosses directories, `*` does not."""
    cached = _GLOB_CACHE.get(pattern)
    if cached is not None:
        return cached
    out, i = [], 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if pattern[i:i + 3] == "**/":
                out.append("(?:.*/)?")
                i += 3
                continue
            if pattern[i:i + 2] == "**":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    compiled = re.compile("^" + "".join(out) + "$")
    _GLOB_CACHE[pattern] = compiled
    return compiled


def glob_match(path: str, patterns: Iterable[str]) -> bool:
    """True when the posix-style relative path matches any pattern.

    A pattern without a slash matches the basename anywhere in the tree.
    """
    path = path.replace(os.sep, "/")
    while path.startswith("./"):
        path = path[2:]
    base = path.rsplit("/", 1)[-1]
    for pattern in patterns:
        if not pattern:
            continue
        if "/" not in pattern:
            if fnmatch.fnmatchcase(base, pattern):
                return True
            continue
        if _glob_regex(pattern.lstrip("/")).match(path):
            return True
    return False


def rel_to_root(path: str, root: str, cwd: Optional[str] = None) -> str:
    """Path relative to root with symlinks and `..` resolved; may start with `../`."""
    if not os.path.isabs(path):
        path = os.path.join(cwd or root, path)
    real = os.path.realpath(os.path.expanduser(path))
    return os.path.relpath(real, os.path.realpath(root)).replace(os.sep, "/")


def is_temp_path(path: str, extra: Iterable[str] = ()) -> bool:
    """Scratch locations where any persona may write freely."""
    real = os.path.realpath(os.path.expanduser(path))
    roots = [tempfile.gettempdir(), "/tmp", "/private/tmp", "/var/tmp"]
    roots.extend(p for p in extra if p)
    for candidate in roots:
        candidate = os.path.realpath(candidate)
        if real == candidate or real.startswith(candidate.rstrip("/") + "/"):
            return True
    return False


def truncate(text: str, limit: int = 300) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
