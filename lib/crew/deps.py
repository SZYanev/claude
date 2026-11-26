"""The dependency gate: what third-party code does this change bring in?

Compares dependency declarations on the branch with the merge base and lists
everything that is new or changed - packages, Terraform modules, GitHub
Actions and container base images. A new dependency is someone else's code
running with your permissions, so each one is shown to the reviewer, and the
gate fails on the cases that are wrong regardless of intent:

    * not pinned to something immutable (a floating version, a moving branch,
      an action on a tag, a base image without a tag)
    * a manifest changed but its lockfile did not
    * a known high or critical vulnerability (when trivy is installed)

Anything the approved plan does not mention is flagged, because the engineer
is not supposed to add dependencies the plan did not call for.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from . import rules_iac, util, workitem
from .config import Config

Dep = Dict[str, Any]

NODE_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
NODE_LOCKS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")
# manifest basename -> (ecosystem, lockfiles that must move with it)
OTHER_MANIFESTS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "pyproject.toml": ("python", ("poetry.lock", "uv.lock", "pdm.lock")),
    "Pipfile": ("python", ("Pipfile.lock",)),
    "setup.py": ("python", ()), "setup.cfg": ("python", ()),
    "Cargo.toml": ("rust", ("Cargo.lock",)),
    "Gemfile": ("ruby", ("Gemfile.lock",)),
    "composer.json": ("php", ("composer.lock",)),
    "pom.xml": ("java", ()), "build.gradle": ("java", ()), "build.gradle.kts": ("java", ()),
    "Chart.yaml": ("helm", ("Chart.lock",)),
}
BLOCKING = ("unpinned", "lockfile not updated", "known vulnerability")
_TRUSTED_ACTION_OWNERS = frozenset(("actions", "github"))
_MOVING_REFS = frozenset(("main", "master", "head", "develop", "dev", "latest", "trunk"))
_REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$")


def _show(root: str, rev: Optional[str], path: str) -> Optional[str]:
    """File content at a revision, or None when it did not exist there."""
    if not rev:
        return None
    rc, out, _ = util.run(["git", "show", "%s:%s" % (rev, path)], cwd=root, timeout=30)
    return out if rc == 0 else None


def _read(root: str, path: str) -> Optional[str]:
    try:
        with open(os.path.join(root, path), "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def _dep(ecosystem: str, name: str, version: str, path: str, change: str, flags: Optional[List[str]] = None) -> Dep:
    return {"ecosystem": ecosystem, "name": name, "version": version, "file": path, "change": change, "flags": list(flags or [])}


def _lock_flag(root: str, path: str, locks: Tuple[str, ...], changed: Set[str]) -> Optional[str]:
    """Did a lockfile move with the manifest? Looks next to it and at the repository root (workspaces)."""
    if not locks:
        return None
    directory = os.path.dirname(path)
    candidates = [os.path.join(directory, lock) if directory else lock for lock in locks] + list(locks)
    present = [c for c in candidates if os.path.exists(os.path.join(root, c))]
    if not present:
        return "no lockfile in the project"
    return None if any(c in changed for c in present) else "lockfile not updated"


# ------------------------------------------------------------- ecosystems ---

def _node(root: str, base: Optional[str], path: str, changed: Set[str]) -> List[Dep]:
    def sections(text: Optional[str]) -> Dict[str, Dict[str, str]]:
        try:
            data = json.loads(text) if text else {}
        except ValueError:
            data = {}
        return dict((s, data.get(s) or {}) for s in NODE_SECTIONS) if isinstance(data, dict) else {}

    head, before = sections(_read(root, path)), sections(_show(root, base, path))
    out: List[Dep] = []
    for section in NODE_SECTIONS:
        for name, spec in sorted((head.get(section) or {}).items()):
            previous = (before.get(section) or {}).get(name)
            if previous == spec:
                continue
            spec = str(spec)
            flags = []
            if spec.startswith(("workspace:", "file:", "link:", "portal:")):
                continue  # a package from this repository
            floating = spec in ("", "*", "x", "latest", "next") or spec.startswith(">")
            remote = re.match(r"^(git|github|gitlab|bitbucket|https?|git\+\w+)[:+]", spec) or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", spec)
            if floating or (remote and not re.search(r"#[0-9a-f]{7,40}$", spec)):
                flags.append("unpinned")
            out.append(_dep("npm", name, spec, path, "new" if previous is None else "changed", flags))
    lock = _lock_flag(root, path, NODE_LOCKS, changed) if out else None
    if lock:
        for dep in out:
            dep["flags"].append(lock)
    return out


def _requirements(root: str, base: Optional[str], path: str) -> List[Dep]:
    def parse(text: Optional[str]) -> Dict[str, str]:
        found: Dict[str, str] = {}
        for raw in (text or "").splitlines():
            line = raw.split(" #", 1)[0].strip()
            if not line or line.startswith(("#", "-r", "-c", "--")):
                continue
            if line.startswith(("-e", "git+", "http://", "https://")):
                found[line] = "direct reference"
                continue
            match = _REQUIREMENT.match(line)
            if match:
                found[match.group(1).lower()] = match.group(3).split(";", 1)[0].strip()
        return found

    head, before = parse(_read(root, path)), parse(_show(root, base, path))
    out: List[Dep] = []
    for name, spec in sorted(head.items()):
        if before.get(name) == spec:
            continue
        pinned = spec.startswith("==") or spec.startswith("===") or bool(re.search(r"@\s*\S+@[0-9a-f]{7,40}", spec))
        if spec == "direct reference":
            pinned = bool(re.search(r"@[0-9a-f]{7,40}(\b|#)", name))
        out.append(_dep("pip", name, spec or "(any version)", path, "new" if name not in before else "changed", [] if pinned else ["unpinned"]))
    return out


def _go(root: str, base: Optional[str], path: str, changed: Set[str]) -> List[Dep]:
    def parse(text: Optional[str]) -> Dict[str, str]:
        return dict(re.findall(r"(?m)^\s*(?:require\s+)?([\w.-]+\.[\w.-]+(?:/[\w./~-]+)?)\s+(v[\w.+-]+)", text or ""))

    head, before = parse(_read(root, path)), parse(_show(root, base, path))
    directory = os.path.dirname(path)
    sum_file = os.path.join(directory, "go.sum") if directory else "go.sum"
    flag = [] if sum_file in changed else ["lockfile not updated"]
    return [_dep("go", name, version, path, "new" if name not in before else "changed", list(flag))
            for name, version in sorted(head.items()) if before.get(name) != version]


def _terraform(root: str, base: Optional[str], path: str) -> List[Dep]:
    def modules(text: Optional[str]) -> Dict[str, Tuple[str, str]]:
        found = {}
        for kind, name, _, body, _ in rules_iac.tf_blocks(text or ""):
            if kind == "module":
                found[name] = ((rules_iac.attr(body, "source") or "").strip('"'), (rules_iac.attr(body, "version") or "").strip('"'))
        return found

    head, before = modules(_read(root, path)), modules(_show(root, base, path))
    out: List[Dep] = []
    for name, (source, version) in sorted(head.items()):
        if before.get(name) == (source, version) or not source or source.startswith(("./", "../")):
            continue
        flags = []
        if "git::" in source or source.startswith(("git@", "github.com/", "bitbucket.org/")) or "://" in source:
            ref = re.search(r"[?&]ref=([^&]+)", source)
            if not ref or ref.group(1).lower() in _MOVING_REFS:
                flags.append("unpinned")
        elif not version or re.match(r"^\s*(>=?|~>\s*\d+\s*$)", version):
            flags.append("unpinned")
        out.append(_dep("terraform", source, version or (re.search(r"ref=([^&]+)", source).group(1) if "ref=" in source else "(none)"),
                        path, "new" if name not in before else "changed", flags))
    return out


def _workflow(root: str, base: Optional[str], path: str) -> List[Dep]:
    def uses(text: Optional[str]) -> Set[str]:
        return set(re.findall(r"(?m)^\s*-?\s*uses:\s*[\"']?([^\s\"'#]+)", text or ""))

    out: List[Dep] = []
    for target in sorted(uses(_read(root, path)) - uses(_show(root, base, path))):
        if target.startswith(("./", "docker://")) or "@" not in target:
            continue
        action, ref = target.rsplit("@", 1)
        third_party = action.split("/", 1)[0].lower() not in _TRUSTED_ACTION_OWNERS
        flags = ["unpinned"] if third_party and not re.match(r"^[0-9a-f]{40}$", ref) else []
        out.append(_dep("github-action", action, ref, path, "new", flags))
    return out


def _dockerfile(root: str, base: Optional[str], path: str) -> List[Dep]:
    def images(text: Optional[str]) -> Set[str]:
        found, stages = set(), set()
        for line in (text or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].upper() == "FROM":
                image = next((p for p in parts[1:] if not p.startswith("--")), "")
                if len(parts) >= 4 and parts[-2].upper() == "AS":
                    stages.add(parts[-1].lower())
                if image and image.lower() not in stages and image != "scratch" and "$" not in image:
                    found.add(image)
        return found

    out: List[Dep] = []
    for image in sorted(images(_read(root, path)) - images(_show(root, base, path))):
        last = image.rsplit("/", 1)[-1]
        tag = last.split("@", 1)[0].split(":", 1)[1] if ":" in last.split("@", 1)[0] else ""
        flags = ["unpinned"] if "@sha256:" not in image and tag in ("", "latest") else []
        out.append(_dep("container-image", image.split("@", 1)[0].rsplit(":", 1)[0] if tag else image.split("@", 1)[0], tag or ("digest" if "@sha256:" in image else "(no tag)"), path, "new", flags))
    return out


# ------------------------------------------------------------------- gate ---

def _vulnerable(root: str) -> Tuple[Dict[str, List[str]], Optional[str]]:
    """Package name -> advisory IDs (high and critical), from trivy's local database."""
    exe = util.which("trivy")
    if not exe:
        return {}, "trivy is not installed - new packages were not checked for known vulnerabilities"
    rc, out, err = util.run([exe, "fs", "--scanners", "vuln", "--format", "json", "--quiet", "--exit-code", "0",
                             "--severity", "HIGH,CRITICAL", root], cwd=root, timeout=420)
    try:
        data = json.loads(out) if out.strip() else {}
    except ValueError:
        return {}, "trivy output could not be read (%s)" % util.truncate(err, 100)
    found: Dict[str, List[str]] = {}
    for result in (data.get("Results") or []) if isinstance(data, dict) else []:
        for item in result.get("Vulnerabilities") or []:
            found.setdefault(str(item.get("PkgName")).lower(), []).append(str(item.get("VulnerabilityID")))
    return found, None


def new_dependencies(cfg: Config, files: List[str], check_vulnerabilities: bool = True) -> Tuple[List[Dep], List[str]]:
    """Dependencies added or changed on this branch, and notes about what could not be analysed."""
    root = cfg.root
    base = util.merge_base(root, util.default_branch(root, cfg.get("git", "defaultBranch", default="")))
    changed = set(files)
    deps: List[Dep] = []
    notes: List[str] = []
    for path in files:
        name = os.path.basename(path)
        low = path.lower()
        if not os.path.isfile(os.path.join(root, path)):
            continue
        if name == "package.json":
            deps.extend(_node(root, base, path, changed))
        elif re.match(r"^(requirements|constraints)[\w.-]*\.(txt|in)$", name) or "/requirements/" in "/" + low and low.endswith(".txt"):
            deps.extend(_requirements(root, base, path))
        elif name == "go.mod":
            deps.extend(_go(root, base, path, changed))
        elif low.endswith(".tf"):
            deps.extend(_terraform(root, base, path))
        elif re.match(r"^\.github/workflows/[^/]+\.ya?ml$", path) or name in ("action.yml", "action.yaml"):
            deps.extend(_workflow(root, base, path))
        elif name.lower().startswith(("dockerfile", "containerfile")) or low.endswith(".dockerfile"):
            deps.extend(_dockerfile(root, base, path))
        elif name in OTHER_MANIFESTS:
            ecosystem, locks = OTHER_MANIFESTS[name]
            flag = _lock_flag(root, path, locks, changed)
            deps.append(_dep(ecosystem, "(manifest changed)", "", path, "changed", [flag] if flag else []))
            notes.append("%s is not analysed entry by entry - read its diff for new dependencies" % path)

    packages = [d for d in deps if d["ecosystem"] in ("npm", "pip", "go") and d["name"] != "(manifest changed)"]
    if packages and check_vulnerabilities:
        vulnerable, note = _vulnerable(root)
        if note:
            notes.append(note)
        for dep in packages:
            hits = vulnerable.get(dep["name"].lower())
            if hits:
                dep["flags"].append("known vulnerability: %s" % ", ".join(sorted(set(hits))[:4]))

    key = workitem.key_from_branch(util.current_branch(root))
    plan = _read(root, os.path.join(cfg.path("workDir"), key, "plan.md")) if key else None
    design = _read(root, os.path.join(cfg.path("workDir"), key, "design.md")) if key else None
    if plan is not None:
        approved_text = (plan + "\n" + (design or "")).lower()
        for dep in deps:
            if dep["name"] != "(manifest changed)" and dep["change"] == "new" and dep["name"].lower() not in approved_text:
                dep["flags"].append("not in the approved plan")
    return deps, notes


def blocking(dep: Dep) -> List[str]:
    return [flag for flag in dep["flags"] if flag.startswith(BLOCKING)]


def render(deps: List[Dep], notes: List[str]) -> str:
    lines = []
    for dep in sorted(deps, key=lambda d: (not blocking(d), d["ecosystem"], d["name"])):
        flags = ("  <- " + "; ".join(dep["flags"])) if dep["flags"] else ""
        lines.append("%s %s %s %s (%s)%s" % ("FAIL" if blocking(dep) else "new " if dep["change"] == "new" else "chg ",
                                             dep["ecosystem"], dep["name"], dep["version"], dep["file"], flags))
    lines.extend("note: %s" % note for note in notes)
    if deps:
        lines.append("Every new dependency needs a reason the reviewer accepts: who maintains it, why an existing one will not do.")
    return "\n".join(lines)
