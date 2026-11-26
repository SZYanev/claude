"""Project bootstrap (`crew init`) and environment check (`crew doctor`)."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
from typing import Any, Dict, List, Optional

from . import __version__, config, scan, util

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TEMPLATES = os.path.join(PLUGIN_ROOT, "templates")
RUNTIME_DIR = os.path.join(os.path.expanduser("~"), ".crew", "runtime")
HOOK_MARKER = "# crew safeguard hook"
GITIGNORE_BEGIN = "# >>> crew: secrets, state and local agent output"
GITIGNORE_END = "# <<< crew"
GITIGNORE_LINES = (
    ".env", ".env.*", "!.env.example", "!.env.sample", "!.env.template", ".envrc", "*.pem", "*.key", "*.p12", "*.pfx",
    "*.jks", "id_rsa*", "id_ed25519*", "!*.pub", "*.kubeconfig", "kubeconfig", "*.tfstate", "*.tfstate.*", "*.tfplan",
    ".terraform/", "crash.log", ".crew/reports/", ".crew/audit/",
)
TOOLS = (
    # (binary, why it matters, required, install hint)
    ("git", "version control", True, "https://git-scm.com"),
    ("gh", "GitHub tickets and pull requests", True, "brew install gh && gh auth login"),
    ("gitleaks", "secrets in git history", False, "brew install gitleaks"),
    ("trivy", "IaC misconfiguration and dependency CVEs", False, "brew install trivy"),
    ("terraform", "terraform fmt/validate/plan gates", False, "brew install hashicorp/tap/terraform"),
    ("tflint", "Terraform lint gate", False, "brew install tflint"),
    ("shellcheck", "shell script gate", False, "brew install shellcheck"),
    ("actionlint", "GitHub Actions lint gate", False, "brew install actionlint"),
    ("zizmor", "GitHub Actions security audit", False, "brew install zizmor"),
    ("hadolint", "Dockerfile gate", False, "brew install hadolint"),
    ("infracost", "cost estimate for Terraform changes", False, "brew install infracost"),
    ("pre-commit", "commit-time checks", False, "brew install pre-commit"),
    ("aws", "read-only cloud discovery", False, "brew install awscli"),
    ("kubectl", "read-only cluster discovery", False, "brew install kubectl"),
)


def plugin_manifest() -> Dict[str, Any]:
    return util.read_json(os.path.join(PLUGIN_ROOT, ".claude-plugin", "plugin.json"), {}) or {}


def plugin_repository() -> str:
    """`owner/repo` this plugin is published from, read from its own manifest."""
    url = str(plugin_manifest().get("repository") or "")
    match = re.search(r"[:/]([^/:]+/[^/]+?)(?:\.git)?/?$", url)
    return match.group(1) if match else ""


def recommended_settings(sandbox: bool = False) -> Dict[str, Any]:
    """Project settings to merge into .claude/settings.json (never applied silently)."""
    text = _read_template("project", "claude-settings.sandbox.json" if sandbox else "claude-settings.json")
    return json.loads(text.replace("__CREW_PLUGIN_REPO__", plugin_repository() or "OWNER/REPO"))


def template(name: str) -> Optional[str]:
    name = re.sub(r"[^a-z0-9_-]", "", name.lower())
    path = os.path.join(TEMPLATES, "work", name + ".md")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def template_names() -> List[str]:
    try:
        return sorted(name[:-3] for name in os.listdir(os.path.join(TEMPLATES, "work")) if name.endswith(".md"))
    except OSError:
        return []


def _write_if_absent(path: str, content: str, force: bool, actions: List[str], label: str) -> bool:
    if os.path.exists(path) and not force:
        actions.append("kept existing %s" % label)
        return False
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    actions.append("wrote %s" % label)
    return True


def _slurp(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _read_template(*parts: str) -> str:
    with open(os.path.join(TEMPLATES, *parts), "r", encoding="utf-8") as handle:
        return handle.read()


def _detect_formats(root: str) -> Dict[str, str]:
    """Adopt the project's existing commit convention when one is visible."""
    subjects = (util.git(["log", "-60", "--no-merges", "--format=%s"], cwd=root) or "").splitlines()
    scoped = sum(1 for s in subjects if re.match(r"^[a-z]+\([A-Z][A-Z0-9]+-\d+\): ", s))
    prefixed = sum(1 for s in subjects if re.match(r"^\[?[A-Z][A-Z0-9]+-\d+\]?[: ]", s))
    conventional = sum(1 for s in subjects if re.match(r"^[a-z]+(\([^)]+\))?!?: ", s))
    found: Dict[str, str] = {}
    if subjects and prefixed > scoped and prefixed >= len(subjects) / 3:
        found["commitFormat"] = "{ticket}: {summary}"
    if subjects and conventional < len(subjects) / 3 and scoped == 0:
        found["commitFormat"] = "{ticket}: {summary}"
    branches = [b.split("/", 1)[1] for b in (util.git(["for-each-ref", "--count=80", "--sort=-committerdate",
                "--format=%(refname:short)", "refs/remotes"], cwd=root) or "").splitlines() if "/" in b]
    typed = sum(1 for b in branches if re.match(r"^[a-z]+/[A-Za-z][A-Za-z0-9]+-\d+", b))
    bare = sum(1 for b in branches if re.match(r"^[A-Za-z][A-Za-z0-9]+-\d+", b))
    if bare > typed and bare >= 3:
        found["branchFormat"] = "{ticket}-{slug}"
    return found


def install_runtime() -> str:
    """Copy the runtime to a stable path so git hooks and schedulers survive plugin updates."""
    os.makedirs(RUNTIME_DIR, exist_ok=True)
    for name in ("bin", "lib", "templates"):
        target = os.path.join(RUNTIME_DIR, name)
        if os.path.isdir(target):
            shutil.rmtree(target)
        shutil.copytree(os.path.join(PLUGIN_ROOT, name), target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    with open(os.path.join(RUNTIME_DIR, "VERSION"), "w") as handle:
        handle.write(__version__ + "\n")
    return RUNTIME_DIR


def _install_git_hook(root: str, name: str, body: str, force: bool, actions: List[str]) -> None:
    hooks_dir = util.git(["rev-parse", "--git-path", "hooks"], cwd=root)
    if not hooks_dir:
        actions.append("skipped git %s hook (not a git repository)" % name)
        return
    path = os.path.join(root, hooks_dir, name) if not os.path.isabs(hooks_dir) else os.path.join(hooks_dir, name)
    if os.path.exists(path):
        if HOOK_MARKER not in _slurp(path) and not force:
            actions.append("kept existing git %s hook (not ours) - add `python3 %s/bin/crew scan --staged --strict` to it"
                           % (name, RUNTIME_DIR))
            return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    actions.append("installed git %s hook" % name)


def init(root: str, force: bool = False, git_hooks: bool = False, pre_commit: bool = False, ci: bool = False) -> List[str]:
    actions: List[str] = []
    crew_dir = os.path.join(root, ".crew")
    os.makedirs(crew_dir, exist_ok=True)

    config_path = os.path.join(root, config.CONFIG_RELPATH)
    if not os.path.exists(config_path) or force:
        data = json.loads(_read_template("project", "config.json"))
        data["git"]["defaultBranch"] = util.default_branch(root)
        data["git"].update(_detect_formats(root))
        util.write_json(config_path, data)
        actions.append("wrote .crew/config.json (review tracker, cloud.readOnlyProfiles and environments)")
    else:
        actions.append("kept existing .crew/config.json")

    ignore_path = os.path.join(root, ".gitignore")
    current = _slurp(ignore_path)
    if GITIGNORE_BEGIN not in current:
        block = "\n".join((GITIGNORE_BEGIN,) + GITIGNORE_LINES + (GITIGNORE_END,)) + "\n"
        with open(ignore_path, "a", encoding="utf-8") as handle:
            handle.write(("" if current.endswith("\n") or not current else "\n") + ("\n" if current else "") + block)
        actions.append("added secret/state patterns to .gitignore")
    else:
        actions.append(".gitignore already has the crew block")

    for sub in ("work", "reports", "audit"):
        os.makedirs(os.path.join(crew_dir, sub), exist_ok=True)
    keep = os.path.join(crew_dir, "work", ".gitkeep")
    if not os.path.exists(keep):
        with open(keep, "w"):
            pass

    if git_hooks:
        runtime = install_runtime()
        actions.append("installed the crew runtime at %s" % runtime)
        _install_git_hook(root, "pre-commit", _read_template("project", "pre-commit-hook.sh"), force, actions)
    if pre_commit:
        _write_if_absent(os.path.join(root, ".pre-commit-config.yaml"), _read_template("project", "pre-commit-config.yaml"), force, actions, ".pre-commit-config.yaml")
    if ci:
        _write_if_absent(os.path.join(root, ".github", "workflows", "crew-safeguard.yml"),
                         _read_template("github", "workflows", "crew-safeguard.yml"), force, actions, ".github/workflows/crew-safeguard.yml")
    return actions


def profile_checks(cfg: config.Config, verify_cloud: bool = False) -> List[Dict[str, Any]]:
    """Doctor checks about cloud identity: what is exported in the shell, and whether "read-only" was proven."""
    out: List[Dict[str, Any]] = []

    def add(check: str, status: str, detail: str = "", fix: str = "") -> None:
        out.append({"check": check, "status": status, "detail": detail, "fix": fix})

    from . import profilecheck
    profiles = cfg.get("cloud", "readOnlyProfiles", default=[])
    for warning in profilecheck.ambient_credentials(cfg):
        add("credentials in this shell", "warn", warning, "start Claude Code from a shell without exported cloud credentials")
    if profiles:
        add("read-only cloud profiles", "ok", ", ".join(profiles))
        if verify_cloud:
            results = [profilecheck.verify(name) for name in profilecheck.profiles_to_check(cfg)]
            profilecheck.save(cfg, results)
        cache = profilecheck.load_cache(cfg)
        for name in profilecheck.profiles_to_check(cfg):
            entry = cache.get(name)
            if not isinstance(entry, dict):
                add("verified read-only: " + name, "warn", "never verified - the profile is only assumed to be read-only", "crew verify-profile")
                continue
            age = profilecheck.age_days(entry)
            status = {"ok": "ok", "warn": "warn", "fail": "fail"}.get(str(entry.get("status")), "warn")
            detail = profilecheck.describe(entry).split(": ", 1)[-1]
            if status == "ok" and age is not None and age > profilecheck.STALE_DAYS:
                status, detail = "warn", "last verified %d days ago" % age
            add("verified read-only: " + name, status, detail, "" if status == "ok" else "fix the role, then `crew verify-profile %s`" % name)
    else:
        add("read-only cloud profiles", "warn", "none configured: personas are limited by command checks only",
            "create a read-only role (templates/iam) and list its profile in cloud.readOnlyProfiles")
    return out


def doctor(cfg: config.Config, verify_cloud: bool = False) -> List[Dict[str, Any]]:
    """Each check: {check, status: ok|warn|fail, detail, fix}."""
    root = cfg.root
    out: List[Dict[str, Any]] = []

    def add(check: str, status: str, detail: str = "", fix: str = "") -> None:
        out.append({"check": check, "status": status, "detail": detail, "fix": fix})

    add("python", "ok" if sys.version_info >= (3, 8) else "fail", "%d.%d.%d" % sys.version_info[:3], "Python 3.8+ is required")
    in_git = util.git(["rev-parse", "--git-dir"], cwd=root) is not None
    add("git repository", "ok" if in_git else "fail", root, "run inside a git repository")
    if not cfg.exists:
        add("crew config", "warn", "no .crew/config.json - defaults in use", "run /crew:init")
    elif cfg.problems:
        add("crew config", "warn", "; ".join(cfg.problems), "fix .crew/config.json")
    else:
        add("crew config", "ok", ".crew/config.json")

    for binary, why, required, hint in TOOLS:
        found = util.which(binary)
        add("tool: " + binary, "ok" if found else ("fail" if required else "warn"), why if found else "%s - not installed" % why, "" if found else hint)

    if util.which("gh"):
        rc, _, err = util.run(["gh", "auth", "status"], cwd=root, timeout=10)
        if rc == 124:
            add("GitHub auth", "warn", "could not check - GitHub did not answer within 10 seconds", "check the network or VPN, then `gh auth status`")
        else:
            add("GitHub auth", "ok" if rc == 0 else "warn", "" if rc == 0 else util.truncate(err, 120), "gh auth login")
    tracker = cfg.get("tracker", "type", default="auto")
    if tracker in ("auto", "jira"):
        base = cfg.get("tracker", "jiraBaseUrl", default="") or os.environ.get("JIRA_BASE_URL", "")
        creds = bool(os.environ.get("JIRA_PAT") or (os.environ.get("JIRA_EMAIL") and os.environ.get("JIRA_API_TOKEN")))
        if base and creds:
            add("Jira access", "ok", base)
        else:
            missing = [label for label, present in (("tracker.jiraBaseUrl", base), ("JIRA_EMAIL + JIRA_API_TOKEN or JIRA_PAT", creds)) if not present]
            add("Jira access", "warn" if tracker == "auto" else "fail", "missing: " + ", ".join(missing),
                "set them, or connect the Atlassian MCP server and let the session fetch tickets through it")

    out.extend(profile_checks(cfg, verify_cloud))

    if in_git:
        hooks_dir = util.git(["rev-parse", "--git-path", "hooks"], cwd=root) or ".git/hooks"
        hook = os.path.join(root, hooks_dir, "pre-commit") if not os.path.isabs(hooks_dir) else os.path.join(hooks_dir, "pre-commit")
        ours = HOOK_MARKER in _slurp(hook)
        managed = os.path.isfile(os.path.join(root, ".pre-commit-config.yaml"))
        add("commit-time secret scan", "ok" if ours or managed else "warn",
            "crew git hook" if ours else ("pre-commit framework" if managed else "no pre-commit hook"), "crew init --git-hooks")
        missing = [probe for probe in (".env", "private.pem", "terraform.tfstate") if util.run(["git", "check-ignore", "-q", probe], cwd=root)[0] != 0]
        add(".gitignore coverage", "ok" if not missing else "warn", "not ignored: " + ", ".join(missing) if missing else "", "crew init")

    latest = os.path.join(cfg.abspath("reportsDir"), "latest.json")
    report = util.read_json(latest)
    if isinstance(report, dict):
        add("last safeguard scan", "warn" if scan.is_stale(cfg) else "ok", "%s - %s" % (report.get("finished_at"), scan.worst(report) or "clean"), "crew scan")
    else:
        add("last safeguard scan", "warn", "never run in this project", "crew scan")
    workflow = os.path.join(root, ".github", "workflows", "crew-safeguard.yml")
    add("scheduled CI scan", "ok" if os.path.isfile(workflow) else "warn", "" if os.path.isfile(workflow) else "no scheduled workflow", "crew init --ci")
    version_file = os.path.join(RUNTIME_DIR, "VERSION")
    if os.path.isfile(version_file):
        installed = _slurp(version_file).strip()
        add("crew runtime (git hooks, schedulers)", "ok" if installed == __version__ else "warn",
            "%s at %s" % (installed, RUNTIME_DIR), "" if installed == __version__ else "crew init --git-hooks (refreshes the runtime)")
    return out


def render_doctor(checks: List[Dict[str, Any]]) -> str:
    icon = {"ok": " ok ", "warn": "WARN", "fail": "FAIL"}
    lines = []
    for check in checks:
        lines.append("[%s] %-34s %s" % (icon[check["status"]], check["check"], check["detail"]))
        if check["status"] != "ok" and check["fix"]:
            lines.append("       fix: %s" % check["fix"])
    bad = sum(1 for check in checks if check["status"] == "fail")
    warn = sum(1 for check in checks if check["status"] == "warn")
    lines.append("")
    lines.append("%d failing, %d warnings, %d ok" % (bad, warn, len(checks) - bad - warn))
    return "\n".join(lines)
