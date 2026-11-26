"""Quality gates: one command that runs every check the stack in front of it supports.

The engineer runs it before handing off; the reviewer runs it again and trusts
only its own run. A gate that cannot run because a tool is missing is reported
as `skip` with the reason - never silently passed.

Statuses: pass | fail | warn | skip. Only `fail` makes the run fail.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import deps, scan, secrets, tfplan, util, workitem
from .config import Config

Gate = Dict[str, Any]
LONG = 1200

_CONTROL_FILES = (
    ".github/workflows/**", ".github/CODEOWNERS", "CODEOWNERS", ".gitleaks.toml", ".gitleaksignore", ".trivyignore*",
    "trivy.yaml", ".checkov.y*ml", ".tfsec/**", ".tflint.hcl", ".pre-commit-config.yaml", ".crew/config.json",
    ".crew/baseline.json", ".semgrepignore", ".snyk", "sonar-project.properties", ".claude/settings*.json",
)
_SUPPRESSION = re.compile(
    r"crew:allow|gitleaks:allow|trufflehog:ignore|pragma: allowlist secret|tfsec:ignore|checkov:skip|trivy:ignore|"
    r"#\s*nosec|#\s*noqa|eslint-disable|@ts-ignore|@ts-expect-error|//\s*nolint|@pytest\.mark\.skip|"
    r"\b(it|test|describe)\.skip\(|\bxit\(|\bxdescribe\(|t\.Skip\(|@Disabled|@Ignore\b|continue-on-error:\s*true|\|\|\s*true\b")


def _gate(name: str, status: str, detail: str = "", seconds: float = 0.0) -> Gate:
    return {"name": name, "status": status, "detail": detail.strip(), "seconds": round(seconds, 1)}


def _tail(out: str, err: str, lines: int = 14) -> str:
    merged = [line for line in (out + "\n" + err).splitlines() if line.strip()]
    return "\n".join(merged[-lines:])


def _cmd(name: str, cmd: List[str], cwd: str, timeout: int = 600, ok: Callable[[int, str], bool] = lambda rc, out: rc == 0,
         env: Optional[Dict[str, str]] = None) -> Gate:
    if not util.which(cmd[0]):
        return _gate(name, "skip", "%s is not installed" % cmd[0])
    started = time.time()
    rc, out, err = util.run(cmd, cwd=cwd, timeout=timeout, env=env)
    elapsed = time.time() - started
    if rc == 124:
        return _gate(name, "fail", "timed out after %ss: %s" % (timeout, " ".join(cmd)), elapsed)
    if ok(rc, out):
        return _gate(name, "pass", "", elapsed)
    return _gate(name, "fail", "$ %s\n%s" % (" ".join(cmd), _tail(out, err)), elapsed)


def changed_files(cfg: Config) -> List[str]:
    return scan.list_files(cfg, "changed")


def _dirs(files: List[str], suffixes: Tuple[str, ...]) -> List[str]:
    return sorted(set(os.path.dirname(name) or "." for name in files if name.endswith(suffixes)))


def _base(cfg: Config) -> Optional[str]:
    return util.merge_base(cfg.root, util.default_branch(cfg.root, cfg.get("git", "defaultBranch", default="")))


# ----------------------------------------------------------------- gates ---

def gate_safeguard(cfg: Config) -> List[Gate]:
    report = scan.run(cfg, mode="changed", external=False, write=False)
    out: List[Gate] = []
    for category, name in (("secrets", "secrets"), ("iac", "exposure"), ("ci", "ci-hardening")):
        found = [f for f in report["findings"] if f["category"] == category]
        bad = [f for f in found if secrets.severity_at_least(f["severity"], "high" if category != "secrets" else "medium")]
        text = "\n".join("%s:%s [%s] %s (%s)" % (f["file"], f["line"], f["severity"], f["title"], f["fingerprint"]) for f in (bad or found)[:15])
        out.append(_gate(name, "fail" if bad else ("warn" if found else "pass"), text))
    return out


def gate_controls(cfg: Config, files: List[str]) -> Gate:
    """Changes that weaken a check must be visible to the reviewer, never incidental."""
    touched = [name for name in files if util.glob_match(name, _CONTROL_FILES)]
    added: List[str] = []
    base = _base(cfg)
    diff = util.git(["diff", "--no-color", "--unified=0", base or "HEAD", "--", "."], cwd=cfg.root, timeout=120) or ""
    current = ""
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
        elif line.startswith("+") and not line.startswith("+++") and _SUPPRESSION.search(line):
            added.append("%s: %s" % (current, util.truncate(line[1:].strip(), 110)))
    removed_tests = [name for name in (util.git(["diff", "--name-only", "--diff-filter=D", base or "HEAD"], cwd=cfg.root) or "").splitlines()
                     if secrets.is_test_path(name)]
    parts = []
    if touched:
        parts.append("control files changed: " + ", ".join(touched[:12]))
    if added:
        parts.append("suppressions added:\n  " + "\n  ".join(added[:15]))
    if removed_tests:
        parts.append("test files deleted: " + ", ".join(removed_tests[:12]))
    return _gate("controls", "warn" if parts else "pass", "\n".join(parts) + ("\nEach of these needs an explicit justification in the review." if parts else ""))


def gate_dependencies(cfg: Config, files: List[str]) -> Gate:
    """New third-party code: fail on what is wrong whatever the intent, show the rest to the reviewer."""
    started = time.time()
    found, notes = deps.new_dependencies(cfg, files)
    if not found:
        return _gate("dependencies", "pass", "", time.time() - started)
    status = "fail" if any(deps.blocking(dep) for dep in found) else "warn"
    return _gate("dependencies", status, deps.render(found, notes), time.time() - started)


def gate_terraform(cfg: Config, files: List[str], with_plan: bool) -> List[Gate]:
    dirs = _dirs(files, (".tf", ".tfvars"))
    roots = cfg.get("qualityGates", "terraformRoots", default=[])
    if not dirs and not (with_plan and roots):
        return []
    binary = "terraform" if util.which("terraform") else "tofu"
    out: List[Gate] = []
    env = dict(os.environ, TF_IN_AUTOMATION="1", TF_INPUT="0")
    failures, started = [], time.time()
    if not util.which(binary):
        return [_gate("terraform", "skip", "terraform is not installed")]
    for directory in dirs:
        rc, stdout, stderr = util.run([binary, "fmt", "-check", "-diff", "-no-color"], cwd=os.path.join(cfg.root, directory), timeout=120)
        if rc != 0:
            failures.append("%s:\n%s" % (directory, _tail(stdout, stderr, 10)))
    out.append(_gate("terraform-fmt", "fail" if failures else "pass", "\n".join(failures), time.time() - started))

    failures, skipped, started = [], [], time.time()
    for directory in [d for d in dirs if any(n.endswith(".tf") for n in os.listdir(os.path.join(cfg.root, d)))]:
        path = os.path.join(cfg.root, directory)
        if not os.path.isdir(os.path.join(path, ".terraform")):
            rc, stdout, stderr = util.run([binary, "init", "-backend=false", "-input=false", "-no-color"], cwd=path, timeout=600, env=env)
            if rc != 0:
                skipped.append("%s (init -backend=false failed: %s)" % (directory, util.truncate(stderr, 120)))
                continue
        rc, stdout, stderr = util.run([binary, "validate", "-no-color"], cwd=path, timeout=300, env=env)
        if rc != 0:
            failures.append("%s:\n%s" % (directory, _tail(stdout, stderr, 12)))
    status = "fail" if failures else ("warn" if skipped else "pass")
    out.append(_gate("terraform-validate", status, "\n".join(failures + ["not validated: " + s for s in skipped]), time.time() - started))

    if util.which("tflint"):
        failures, started = [], time.time()
        config_file = os.path.join(cfg.root, ".tflint.hcl")
        for directory in dirs:
            cmd = ["tflint", "--chdir=" + os.path.join(cfg.root, directory), "-f", "compact"]
            if os.path.isfile(config_file):
                cmd.append("--config=" + config_file)
            rc, stdout, stderr = util.run(cmd, cwd=cfg.root, timeout=300)
            if rc != 0:
                failures.append("%s:\n%s" % (directory, _tail(stdout, stderr, 10)))
        out.append(_gate("tflint", "fail" if failures else "pass", "\n".join(failures), time.time() - started))
    else:
        out.append(_gate("tflint", "skip", "tflint is not installed"))

    if with_plan:
        if not roots:
            out.append(_gate("terraform-plan", "skip", "no qualityGates.terraformRoots configured - run `terraform plan -lock=false -out=<file>` "
                                                       "yourself and summarise it with `crew tfplan <file>`"))
        for root in roots:
            spec = root if isinstance(root, dict) else {"dir": str(root)}
            directory = os.path.join(cfg.root, str(spec.get("dir") or "."))
            started = time.time()
            summary, error = tfplan.run_plan(directory, str(spec.get("varFile") or ""), list(spec.get("args") or []))
            name = "terraform-plan:%s" % (spec.get("name") or spec.get("dir") or ".")
            if summary is None:
                out.append(_gate(name, "fail", error, time.time() - started))
            else:
                status = "fail" if summary["blockers"] or summary["errored"] else ("warn" if summary["attention"] or summary["counts"]["destroy"] else "pass")
                out.append(_gate(name, status, tfplan.render(summary, limit=25), time.time() - started))
    return out


def gate_files(cfg: Config, files: List[str]) -> List[Gate]:
    out: List[Gate] = []
    root = cfg.root
    shell = [name for name in files if name.endswith((".sh", ".bash")) and os.path.isfile(os.path.join(root, name))]
    if shell:
        out.append(_cmd("shellcheck", ["shellcheck", "-S", "warning"] + shell, root))
    workflows = [name for name in files if re.match(r"^\.github/workflows/[^/]+\.ya?ml$", name) and os.path.isfile(os.path.join(root, name))]
    if workflows:
        out.append(_cmd("actionlint", ["actionlint"] + workflows, root))
        if util.which("zizmor"):
            out.append(_cmd("zizmor", ["zizmor", "--no-progress"] + workflows, root))
    dockerfiles = [name for name in files if re.search(r"(^|/)(Dockerfile|Containerfile)[^/]*$|\.dockerfile$", name) and os.path.isfile(os.path.join(root, name))]
    if dockerfiles:
        out.append(_cmd("hadolint", ["hadolint", "--failure-threshold", "warning"] + dockerfiles, root))
    charts = set()
    for name in files:
        directory = os.path.dirname(name)
        while directory:
            if os.path.isfile(os.path.join(root, directory, "Chart.yaml")):
                charts.add(directory)
                break
            directory = os.path.dirname(directory)
    for chart in sorted(charts):
        out.append(_cmd("helm-lint:%s" % chart, ["helm", "lint", chart], root))
    return out


def _package_manager(root: str) -> str:
    for lockfile, manager in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("bun.lockb", "bun")):
        if os.path.isfile(os.path.join(root, lockfile)):
            return manager
    return "npm"


def gate_languages(cfg: Config, files: List[str]) -> List[Gate]:
    out: List[Gate] = []
    root = cfg.root
    package = util.read_json(os.path.join(root, "package.json"))
    if isinstance(package, dict) and any(name.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".json")) for name in files):
        manager = _package_manager(root)
        scripts = package.get("scripts") or {}
        for script in ("lint", "typecheck", "type-check", "test"):
            body = str(scripts.get(script) or "")
            if not body or "no test specified" in body:
                continue
            env = dict(os.environ, CI="true")
            out.append(_cmd("node-%s" % script, [manager, "run", script], root, LONG, env=env))
    if any(name.endswith(".py") for name in files):
        python_files = [name for name in files if name.endswith(".py") and os.path.isfile(os.path.join(root, name))]
        if util.which("ruff"):
            out.append(_cmd("ruff", ["ruff", "check"] + python_files, root))
        else:
            out.append(_cmd("python-compile", ["python3", "-m", "py_compile"] + python_files, root))
        has_tests = any(os.path.exists(os.path.join(root, p)) for p in ("tests", "test", "pytest.ini", "conftest.py"))
        if has_tests:
            if util.run(["python3", "-c", "import pytest"], cwd=root)[0] == 0:
                out.append(_cmd("pytest", ["python3", "-m", "pytest", "-q", "-x"], root, LONG, ok=lambda rc, _out: rc in (0, 5)))
            else:
                out.append(_cmd("unittest", ["python3", "-m", "unittest", "discover", "-s", "tests" if os.path.isdir(os.path.join(root, "tests")) else "test", "-t", "."], root, LONG))
    if os.path.isfile(os.path.join(root, "go.mod")) and any(name.endswith(".go") for name in files):
        go_files = [name for name in files if name.endswith(".go") and os.path.isfile(os.path.join(root, name))]
        out.append(_cmd("gofmt", ["gofmt", "-l"] + go_files, root, ok=lambda rc, stdout: rc == 0 and not stdout.strip()))
        out.append(_cmd("go-vet", ["go", "vet", "./..."], root, LONG))
        out.append(_cmd("go-test", ["go", "test", "./..."], root, LONG))
    if os.path.isfile(os.path.join(root, ".pre-commit-config.yaml")):
        base = _base(cfg)
        if base:
            out.append(_cmd("pre-commit", ["pre-commit", "run", "--from-ref", base, "--to-ref", "HEAD"], root, LONG))
    return out


def gate_extra(cfg: Config) -> List[Gate]:
    out: List[Gate] = []
    for item in cfg.get("qualityGates", "extra", default=[]):
        if not isinstance(item, dict) or not item.get("run"):
            continue
        name = str(item.get("name") or item["run"])[:40]
        cwd = os.path.join(cfg.root, str(item.get("cwd") or "."))
        out.append(_cmd("extra:%s" % name, ["bash", "-c", str(item["run"])], cwd, int(item.get("timeout") or LONG)))
    return out


def run(cfg: Config, with_plan: bool = False, only: Optional[List[str]] = None) -> Dict[str, Any]:
    files = changed_files(cfg)
    skip = set(cfg.get("qualityGates", "skip", default=[]))
    wanted = set(only or [])
    # (gate families a producer can emit, producer). A producer whose families
    # were not asked for does not run at all - some of them reach the network.
    producers = (
        (("secrets", "exposure", "ci-hardening"), lambda: gate_safeguard(cfg)),
        (("controls",), lambda: [gate_controls(cfg, files)]),
        (("dependencies",), lambda: [gate_dependencies(cfg, files)]),
        (("terraform", "terraform-fmt", "terraform-validate", "tflint", "terraform-plan"), lambda: gate_terraform(cfg, files, with_plan)),
        (("shellcheck", "actionlint", "zizmor", "hadolint", "helm-lint"), lambda: gate_files(cfg, files)),
        (("node-lint", "node-typecheck", "node-type-check", "node-test", "ruff", "python-compile", "pytest", "unittest",
          "gofmt", "go-vet", "go-test", "pre-commit"), lambda: gate_languages(cfg, files)),
        (("extra",), lambda: gate_extra(cfg)),
    )
    gates: List[Gate] = []
    for families, produce in producers:
        if wanted and not wanted.intersection(families):
            continue
        gates.extend(produce())
    kept = []
    for gate in gates:
        family = gate["name"].split(":", 1)[0]
        if only and family not in only and gate["name"] not in only:
            continue
        if family in skip or gate["name"] in skip:
            gate = _gate(gate["name"], "skip", "skipped by qualityGates.skip in .crew/config.json")
        kept.append(gate)
    counts = dict((status, sum(1 for g in kept if g["status"] == status)) for status in ("pass", "fail", "warn", "skip"))
    result = {
        "at": util.now_iso(), "head": util.git(["rev-parse", "HEAD"], cwd=cfg.root), "branch": util.current_branch(cfg.root),
        "changed_files": len(files), "with_plan": with_plan, "counts": counts, "gates": kept, "ok": counts["fail"] == 0,
    }
    key = workitem.key_from_branch(result["branch"])
    if key and os.path.isdir(workitem.item_dir(cfg, key)):
        result["key"] = key
        try:
            util.write_json(os.path.join(workitem.item_dir(cfg, key), "gates", "latest.json"), result)
        except OSError:
            pass
    return result


def render(result: Dict[str, Any]) -> str:
    icon = {"pass": "PASS", "fail": "FAIL", "warn": "WARN", "skip": "SKIP"}
    counts = result["counts"]
    lines = ["crew gates on %s @ %s - %d changed file(s): %d pass, %d fail, %d warn, %d skip" % (
        result.get("branch"), (result.get("head") or "")[:10], result["changed_files"], counts["pass"], counts["fail"], counts["warn"], counts["skip"]), ""]
    for gate in result["gates"]:
        lines.append("[%s] %-28s %s" % (icon[gate["status"]], gate["name"], ("%.1fs" % gate["seconds"]) if gate["seconds"] else ""))
        if gate["detail"] and gate["status"] != "pass":
            lines.extend("       " + line for line in gate["detail"].splitlines()[:30])
    lines.append("")
    lines.append("RESULT: %s" % ("OK" if result["ok"] else "FAILED - fix the failing gates before handing off"))
    return "\n".join(lines)
