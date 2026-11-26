"""The safeguard scanner: one pass over a repository, one normalised report.

Layers, each optional except the first:
  1. built-in rules  - secrets, IaC exposure, CI hardening, git hygiene (no dependencies)
  2. external tools  - gitleaks (git history), trivy or checkov (IaC, dependencies) when installed
  3. live cloud      - read-only AWS posture checks, only when asked for

Findings carry a fingerprint that survives line shifts. A human can accept a
finding into `.crew/baseline.json` with a reason and an expiry; accepted
findings are reported separately and resurface when they expire.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import cloudcheck, config, rules_ci, rules_iac, secrets, util

Finding = Dict[str, Any]

DEFAULT_EXCLUDES = (
    ".git/**", "**/node_modules/**", "**/.terraform/**", "**/vendor/**", "**/dist/**", "**/build/**",
    "**/.venv/**", "**/venv/**", "**/__pycache__/**", "**/.next/**", "**/target/**", "**/coverage/**",
    "**/.terragrunt-cache/**", "**/.pytest_cache/**", "**/.mypy_cache/**", "*.min.js", "*.min.css", "*.map",
    "*.svg", "*.lock", ".crew/reports/**", ".crew/audit/**",
)
LOCKFILES = frozenset((
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "poetry.lock", "uv.lock", "cargo.lock",
    "composer.lock", "gemfile.lock", ".terraform.lock.hcl", "pipfile.lock", "bun.lockb", "flake.lock",
))
MAX_FILE_BYTES = 1_500_000
MAX_FILES = 25_000
LOCK_STALE_SECONDS = 1800
HISTORY_KEEP = 20
_SEVERITY_FROM_TOOL = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low", "unknown": "low", "info": "info"}
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _fingerprint(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()[:20]


def _finding(category: str, raw: Dict[str, Any], rel: str, source: str = "builtin", fingerprint: Optional[str] = None) -> Finding:
    return {
        "category": category, "rule": raw["rule"], "severity": raw["severity"], "title": raw["title"],
        "file": rel, "line": int(raw.get("line") or 0), "evidence": raw.get("evidence", ""),
        "remediation": raw.get("remediation", ""), "source": source,
        "fingerprint": fingerprint or _fingerprint(category, raw["rule"], rel, str(raw.get("anchor", ""))),
    }


# --------------------------------------------------------- file selection ---

def _excluded(rel: str, cfg: config.Config) -> bool:
    return util.glob_match(rel, DEFAULT_EXCLUDES) or util.glob_match(rel, cfg.get("safeguards", "exclude", default=[]))


def list_files(cfg: config.Config, mode: str = "all") -> List[str]:
    """Project-relative paths to scan. mode: all | changed | staged."""
    root = cfg.root
    in_git = util.git(["rev-parse", "--git-dir"], cwd=root) is not None
    names: List[str] = []
    if in_git and mode == "staged":
        names = (util.git(["diff", "--cached", "--name-only", "--diff-filter=ACMR"], cwd=root) or "").splitlines()
    elif in_git and mode == "changed":
        base = util.merge_base(root, util.default_branch(root, cfg.get("git", "defaultBranch", default="")))
        seen = set((util.git(["diff", "--name-only", "--diff-filter=ACMR", base or "HEAD"], cwd=root) or "").splitlines())
        seen.update((util.git(["ls-files", "--others", "--exclude-standard"], cwd=root) or "").splitlines())
        names = sorted(seen)
    elif in_git:
        names = (util.git(["ls-files", "--cached", "--others", "--exclude-standard"], cwd=root, timeout=120) or "").splitlines()
    else:
        for directory, subdirs, files in os.walk(root):
            subdirs[:] = [d for d in subdirs if d not in (".git", "node_modules", ".terraform", ".venv", "__pycache__")]
            for name in files:
                names.append(os.path.relpath(os.path.join(directory, name), root).replace(os.sep, "/"))
    return [name for name in names if name and not _excluded(name, cfg)][:MAX_FILES]


def _read(cfg: config.Config, rel: str, staged: bool) -> Optional[str]:
    if staged:
        rc, out, _ = util.run(["git", "show", ":" + rel], cwd=cfg.root, timeout=20)
        text = out if rc == 0 else None
    else:
        path = os.path.join(cfg.root, rel)
        try:
            if os.path.islink(path) or os.path.getsize(path) > MAX_FILE_BYTES:
                return None
            with open(path, "rb") as handle:
                blob = handle.read()
        except OSError:
            return None
        if b"\0" in blob[:4096]:
            return None
        text = blob.decode("utf-8", "replace")
    if text is None or len(text) > MAX_FILE_BYTES or "\0" in text[:4096]:
        return None
    return text


# ------------------------------------------------------------ built-in pass ---

def scan_content(rel: str, text: str, strict: bool = False) -> Tuple[List[Finding], int]:
    """Findings for one file, plus how many secret findings inline markers suppressed."""
    out: List[Finding] = []
    low = rel.lower()
    base = low.rsplit("/", 1)[-1]
    generic = base not in LOCKFILES
    found = secrets.scan_text(text, rel, generic=generic, honor_allow=not strict)
    suppressed = 0
    if not strict and any(marker in text for marker in secrets.ALLOW_MARKERS):
        suppressed = len(secrets.scan_text(text, rel, generic=generic, honor_allow=False)) - len(found)
    for item in found:
        out.append({
            "category": "secrets", "rule": item["rule"], "severity": item["severity"], "title": item["description"],
            "file": rel, "line": item["line"], "evidence": item["preview"], "source": "builtin",
            "remediation": "Remove the value, rotate it if it was ever real, and load it from a secret manager.",
            "fingerprint": item["fingerprint"],
        })
    if low.endswith((".tf", ".tf.json")) or base.endswith(".tofu"):
        out.extend(_finding("iac", raw, rel) for raw in rules_iac.terraform_findings(text))
    elif low.endswith((".yml", ".yaml")):
        if "/.github/workflows/" in "/" + low or base in ("action.yml", "action.yaml"):
            out.extend(_finding("ci", raw, rel) for raw in rules_ci.workflow_findings(text, rel))
        else:
            out.extend(_finding("iac", raw, rel) for raw in rules_iac.kubernetes_findings(text, rel))
    elif base.startswith(("dockerfile", "containerfile")) or base.endswith(".dockerfile"):
        out.extend(_finding("iac", raw, rel) for raw in rules_iac.dockerfile_findings(text))
    return out, max(suppressed, 0)


def hygiene(cfg: config.Config, files: Iterable[str]) -> List[Finding]:
    """Tracked secret-bearing files and missing ignore rules."""
    root = cfg.root
    out: List[Finding] = []
    if util.git(["rev-parse", "--git-dir"], cwd=root) is None:
        return out
    patterns = cfg.get("safeguards", "sensitiveFilePatterns", default=[])
    allow = cfg.get("safeguards", "sensitiveFileAllow", default=[])
    for rel in (util.git(["ls-files"], cwd=root, timeout=120) or "").splitlines():
        if not rel or _excluded(rel, cfg):
            continue
        why = secrets.sensitive_path_reason(os.path.join(root, rel), patterns, allow)
        if why:
            out.append(_finding("git", {
                "rule": "tracked-sensitive-file", "severity": "high", "title": "A file that normally holds secrets is tracked by git",
                "line": 0, "anchor": rel, "evidence": why,
                "remediation": "Rotate what it contains, `git rm --cached` it, add it to .gitignore, and purge it from history if it was pushed.",
            }, rel))
    probes = [".env", "private.pem", "id_rsa"]
    if any(name.endswith(".tf") for name in files):
        probes += ["terraform.tfstate", ".terraform/providers"]
    missing = [probe for probe in probes if util.run(["git", "check-ignore", "-q", probe], cwd=root)[0] != 0]
    if missing:
        out.append(_finding("git", {
            "rule": "gitignore-gaps", "severity": "low", "title": ".gitignore does not cover common secret-bearing files",
            "line": 0, "anchor": "gitignore", "evidence": "not ignored: " + ", ".join(missing),
            "remediation": "Add the patterns to .gitignore (`crew init` can do this).",
        }, ".gitignore"))
    return out


# ----------------------------------------------------------- external tools ---

def _tool_json(cmd: List[str], cwd: str, timeout: int, report: Optional[str] = None) -> Tuple[Optional[Any], str]:
    rc, out, err = util.run(cmd, cwd=cwd, timeout=timeout)
    if rc in (124, 126, 127):
        return None, "%s: %s" % (os.path.basename(cmd[0]), util.truncate(err, 120))
    payload = out
    if report:
        try:
            with open(report, "r", encoding="utf-8", errors="replace") as handle:
                payload = handle.read()
        except OSError:
            payload = ""
    try:
        return json.loads(payload) if payload.strip() else [], ""
    except ValueError:
        return None, "%s: output was not JSON (exit %d: %s)" % (os.path.basename(cmd[0]), rc, util.truncate(err, 120))


def _gitleaks(root: str, strict: bool) -> Tuple[List[Finding], str]:
    exe = util.which("gitleaks")
    if not exe:
        return [], "gitleaks not installed - git history was not scanned for secrets"
    handle, report = tempfile.mkstemp(prefix="crew-gitleaks-", suffix=".json")
    os.close(handle)
    try:
        common = ["--redact", "--no-banner", "--exit-code", "0", "--report-format", "json", "--report-path", report]
        if strict:
            common.append("--ignore-gitleaks-allow")
        data, note = None, ""
        # `gitleaks git` replaced the deprecated `detect` in 8.19; fall back for older installs.
        for cmd in ([exe, "git"] + common + [root], [exe, "detect", "--source", root] + common):
            with open(report, "w"):
                pass
            data, note = _tool_json(cmd, root, 900, report)
            if isinstance(data, list) and not note:
                break
        if not isinstance(data, list):
            return [], note or "gitleaks: no usable report"
        out = []
        for item in data:
            if not isinstance(item, dict):
                continue
            commit = str(item.get("Commit") or "")
            out.append({
                "category": "secrets", "rule": "gitleaks/" + str(item.get("RuleID")), "severity": "high",
                "title": "%s%s" % (item.get("Description") or "Secret", (" in git history (commit %s)" % commit[:10]) if commit else ""),
                "file": str(item.get("File") or ""), "line": int(item.get("StartLine") or 0), "evidence": "redacted by gitleaks",
                "remediation": "Rotate the credential first - deleting or rewriting history does not un-leak it.",
                "source": "gitleaks", "fingerprint": _fingerprint("gitleaks", str(item.get("Fingerprint") or json.dumps(item, sort_keys=True))),
            })
        return out, ""
    finally:
        try:
            os.unlink(report)
        except OSError:
            pass


def _trivy(root: str) -> Tuple[List[Finding], List[str]]:
    exe = util.which("trivy")
    if not exe:
        return [], []
    out: List[Finding] = []
    notes: List[str] = []
    data, note = _tool_json([exe, "config", "--format", "json", "--quiet", "--exit-code", "0", "--skip-dirs", "**/.terraform", root], root, 600)
    if note:
        notes.append(note)
    for result in (data or {}).get("Results") or [] if isinstance(data, dict) else []:
        target = str(result.get("Target") or "")
        for item in result.get("Misconfigurations") or []:
            if item.get("Status") not in (None, "FAIL"):
                continue
            cause = item.get("CauseMetadata") or {}
            out.append(_finding("iac", {
                "rule": "trivy/" + str(item.get("ID")), "severity": _SEVERITY_FROM_TOOL.get(str(item.get("Severity")).lower(), "low"),
                "title": str(item.get("Title") or item.get("ID")), "line": cause.get("StartLine") or 0,
                "anchor": str(cause.get("Resource") or cause.get("StartLine") or ""), "evidence": util.truncate(str(item.get("Message") or ""), 200),
                "remediation": util.truncate(str(item.get("Resolution") or ""), 200),
            }, target, "trivy"))
    data, note = _tool_json([exe, "fs", "--scanners", "vuln", "--format", "json", "--quiet", "--exit-code", "0", "--severity", "HIGH,CRITICAL", root], root, 600)
    if note:
        notes.append(note)
    for result in (data or {}).get("Results") or [] if isinstance(data, dict) else []:
        target = str(result.get("Target") or "")
        for item in result.get("Vulnerabilities") or []:
            fixed = item.get("FixedVersion")
            out.append(_finding("deps", {
                "rule": "trivy/" + str(item.get("VulnerabilityID")), "severity": _SEVERITY_FROM_TOOL.get(str(item.get("Severity")).lower(), "medium"),
                "title": "%s in %s %s" % (item.get("VulnerabilityID"), item.get("PkgName"), item.get("InstalledVersion")),
                "line": 0, "anchor": "%s@%s" % (item.get("PkgName"), item.get("InstalledVersion")),
                "evidence": util.truncate(str(item.get("Title") or ""), 160),
                "remediation": ("Upgrade to %s." % fixed) if fixed else "No fixed version yet - assess exposure or replace the dependency.",
            }, target, "trivy"))
    return out, notes


def _checkov(root: str) -> Tuple[List[Finding], List[str]]:
    exe = util.which("checkov")
    if not exe:
        return [], []
    data, note = _tool_json([exe, "-d", root, "--quiet", "--compact", "-o", "json", "--soft-fail", "--skip-path", ".terraform"], root, 900)
    if note:
        return [], [note]
    out: List[Finding] = []
    for block in data if isinstance(data, list) else [data]:
        if not isinstance(block, dict):
            continue
        for item in (block.get("results") or {}).get("failed_checks") or []:
            lines = item.get("file_line_range") or [0]
            out.append(_finding("iac", {
                "rule": "checkov/" + str(item.get("check_id")), "severity": _SEVERITY_FROM_TOOL.get(str(item.get("severity")).lower(), "medium"),
                "title": str(item.get("check_name") or item.get("check_id")), "line": lines[0] or 0, "anchor": str(item.get("resource") or ""),
                "evidence": str(item.get("resource") or ""), "remediation": str(item.get("guideline") or ""),
            }, str(item.get("file_path") or "").lstrip("/"), "checkov"))
    return out, []


# ---------------------------------------------------------------- baseline ---

def baseline_path(cfg: config.Config) -> str:
    return os.path.join(cfg.root, config.BASELINE_RELPATH)


def load_baseline(cfg: config.Config) -> Dict[str, Any]:
    data = util.read_json(baseline_path(cfg), {})
    accepted = data.get("accepted") if isinstance(data, dict) else None
    return accepted if isinstance(accepted, dict) else {}


def baseline_add(cfg: config.Config, fingerprint: str, reason: str, by: str, expires: str, finding: Optional[Finding] = None) -> Dict[str, Any]:
    if not reason.strip():
        raise ValueError("a reason is required to accept a finding")
    try:
        datetime.datetime.strptime(expires, "%Y-%m-%d")
    except ValueError:
        raise ValueError("expiry must be a date in YYYY-MM-DD form")
    accepted = load_baseline(cfg)
    entry = {"reason": reason.strip(), "by": by, "at": util.now_iso(), "expires": expires}
    if finding:
        entry.update(rule=finding.get("rule"), file=finding.get("file"), title=finding.get("title"))
    accepted[fingerprint] = entry
    util.write_json(baseline_path(cfg), {"version": 1, "accepted": accepted})
    return entry


def baseline_remove(cfg: config.Config, fingerprint: str) -> bool:
    accepted = load_baseline(cfg)
    if fingerprint not in accepted:
        return False
    del accepted[fingerprint]
    util.write_json(baseline_path(cfg), {"version": 1, "accepted": accepted})
    return True


def _expired(entry: Dict[str, Any]) -> bool:
    try:
        return datetime.datetime.strptime(str(entry.get("expires")), "%Y-%m-%d").date() < datetime.date.today()
    except ValueError:
        return True


# ------------------------------------------------------------------ run ---

def is_stale(cfg: config.Config) -> bool:
    hours = cfg.get("safeguards", "intervalHours", default=24)
    if not cfg.exists or not hours or hours <= 0:
        return False
    reports = cfg.abspath("reportsDir")
    try:
        lock_age = time.time() - os.path.getmtime(os.path.join(reports, ".scan.lock"))
        if lock_age < LOCK_STALE_SECONDS:
            return False  # a scan is already running
    except OSError:
        pass
    try:
        return time.time() - os.path.getmtime(os.path.join(reports, "latest.json")) > hours * 3600
    except OSError:
        return True


def run(cfg: config.Config, mode: str = "all", external: bool = True, cloud: bool = False, strict: bool = False,
        write: bool = True, report_dir: Optional[str] = None) -> Dict[str, Any]:
    """Scan and return the report. mode: all | changed | staged."""
    started = util.now_iso()
    reports = report_dir or cfg.abspath("reportsDir")
    lock = os.path.join(reports, ".scan.lock")
    if write:
        util.ensure_private_dir(reports)
        with open(lock, "w") as handle:
            handle.write("%d %s\n" % (os.getpid(), started))
    try:
        files = list_files(cfg, mode)
        findings: List[Finding] = []
        notes: List[str] = []
        suppressed = 0
        scanned = 0
        for rel in files:
            text = _read(cfg, rel, staged=(mode == "staged"))
            if text is None:
                continue
            scanned += 1
            found, hidden = scan_content(rel, text, strict)
            findings.extend(found)
            suppressed += hidden
        if mode == "all":
            findings.extend(hygiene(cfg, files))
        if suppressed:
            notes.append("%d secret finding(s) are suppressed by inline allow markers; `--strict` shows them (CI should run strict)." % suppressed)
        if external and mode == "all":
            leaks, note = _gitleaks(cfg.root, strict)
            if note:
                notes.append(note)
            known = set((f["file"], f["line"]) for f in findings if f["category"] == "secrets")
            findings.extend(f for f in leaks if (f["file"], f["line"]) not in known)
            found, more = _trivy(cfg.root)
            findings.extend(found)
            notes.extend(more)
            if not util.which("trivy"):
                found, more = _checkov(cfg.root)
                findings.extend(found)
                notes.extend(more)
                if not util.which("checkov"):
                    notes.append("trivy/checkov not installed - IaC and dependency coverage is limited to the built-in rules")
        if cloud:
            found, skipped = cloudcheck.run(cfg.get("safeguards", "liveCloudProfile", default=""),
                                            cfg.get("safeguards", "liveCloudRegions", default=[]))
            findings.extend(_finding("cloud", raw, "", "aws") for raw in found)
            notes.extend("cloud check skipped - " + item for item in skipped)

        accepted_map = load_baseline(cfg)
        active: List[Finding] = []
        accepted: List[Finding] = []
        seen = set()
        for finding in findings:
            if finding["fingerprint"] in seen:
                continue
            seen.add(finding["fingerprint"])
            entry = accepted_map.get(finding["fingerprint"])
            if entry and not _expired(entry):
                accepted.append(dict(finding, accepted=entry))
            else:
                if entry:
                    finding = dict(finding, note="baseline acceptance expired on %s" % entry.get("expires"))
                active.append(finding)
        order = dict((sev, index) for index, sev in enumerate(reversed(secrets.SEVERITIES)))
        active.sort(key=lambda f: (order.get(f["severity"], 9), f["category"], f["file"], f["line"]))
        counts = dict((sev, sum(1 for f in active if f["severity"] == sev)) for sev in secrets.SEVERITIES)
        previous = util.read_json(os.path.join(reports, "latest.json"), {}) if write else {}
        before = set(f.get("fingerprint") for f in (previous.get("findings") or [])) if isinstance(previous, dict) else set()
        report = {
            "id": "%s-%s" % (time.strftime("%Y%m%d-%H%M%S"), _fingerprint(cfg.root, started)[:6]),
            "started_at": started, "finished_at": util.now_iso(), "mode": mode, "strict": strict, "root": cfg.root,
            "files_scanned": scanned, "counts": counts, "findings": active, "accepted": accepted, "notes": notes,
            "new": [f["fingerprint"] for f in active if f["fingerprint"] not in before],
            "layers": {"external": bool(external and mode == "all"), "cloud": bool(cloud)},
        }
        if write and mode == "all":
            util.write_json(os.path.join(reports, "latest.json"), report)
            with open(os.path.join(reports, "latest.md"), "w", encoding="utf-8") as handle:
                handle.write(render_markdown(report))
            util.write_json(os.path.join(reports, "latest.sarif"), render_sarif(report))
            util.write_json(os.path.join(reports, "scan-%s.json" % report["id"]), report)
            history = sorted(name for name in os.listdir(reports) if name.startswith("scan-") and name.endswith(".json"))
            for name in history[:-HISTORY_KEEP]:
                try:
                    os.unlink(os.path.join(reports, name))
                except OSError:
                    pass
        return report
    finally:
        if write:
            try:
                os.unlink(lock)
            except OSError:
                pass


def worst(report: Dict[str, Any]) -> Optional[str]:
    for severity in reversed(secrets.SEVERITIES):
        if (report.get("counts") or {}).get(severity):
            return severity
    return None


def is_serious(finding: Finding, threshold: str) -> bool:
    """At or above the project's threshold - and any credential finding from medium up.

    A hardcoded `password = "…"` is only "medium" as a pattern match, but it is
    exactly what must never be committed, so credentials do not wait for the
    configured threshold.
    """
    if secrets.severity_at_least(finding["severity"], threshold):
        return True
    return finding.get("category") == "secrets" and secrets.severity_at_least(finding["severity"], "medium")


def serious(report: Dict[str, Any], threshold: str) -> List[Finding]:
    return [f for f in report.get("findings") or [] if is_serious(f, threshold)]


def fails(report: Dict[str, Any], threshold: str) -> bool:
    return bool(serious(report, threshold))


# ------------------------------------------------------------- rendering ---

def render_markdown(report: Dict[str, Any], limit: int = 200) -> str:
    counts = report.get("counts") or {}
    lines = [
        "# crew safeguard report",
        "",
        "- Scan `%s` (%s%s) finished %s" % (report.get("id"), report.get("mode"), ", strict" if report.get("strict") else "", report.get("finished_at")),
        "- Files scanned: %s" % report.get("files_scanned"),
        "- Findings: " + (", ".join("**%d %s**" % (counts[s], s) for s in reversed(secrets.SEVERITIES) if counts.get(s)) or "none"),
        "- Accepted in baseline: %d ; new since the previous scan: %d" % (len(report.get("accepted") or []), len(report.get("new") or [])),
        "",
    ]
    findings = report.get("findings") or []
    if not findings:
        lines.append("No open findings.")
    current = None
    for finding in findings[:limit]:
        if finding["severity"] != current:
            current = finding["severity"]
            lines += ["", "## %s" % current.capitalize(), ""]
        where = finding["file"] + (":%d" % finding["line"] if finding.get("line") else "") if finding.get("file") else "live cloud"
        lines.append("- **%s** - `%s` (%s/%s, %s)" % (finding["title"], where, finding["category"], finding["rule"], finding["source"]))
        if finding.get("evidence"):
            lines.append("  - evidence: %s" % finding["evidence"])
        if finding.get("remediation"):
            lines.append("  - fix: %s" % finding["remediation"])
        lines.append("  - fingerprint: `%s`%s" % (finding["fingerprint"], " - " + finding["note"] if finding.get("note") else ""))
    if len(findings) > limit:
        lines.append("\n… %d more in latest.json" % (len(findings) - limit))
    if report.get("notes"):
        lines += ["", "## Coverage notes", ""] + ["- %s" % note for note in report["notes"]]
    lines += ["", "A finding is closed by fixing it. Accepting one needs a human: `crew baseline add <fingerprint> --reason … --expires YYYY-MM-DD`.", ""]
    return "\n".join(lines)


def render_sarif(report: Dict[str, Any]) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    for finding in report.get("findings") or []:
        rule_id = "%s/%s" % (finding["category"], finding["rule"])
        rules.setdefault(rule_id, {"id": rule_id, "shortDescription": {"text": finding["title"]},
                                   "help": {"text": finding.get("remediation") or finding["title"]}})
        result: Dict[str, Any] = {
            "ruleId": rule_id, "level": _SARIF_LEVEL.get(finding["severity"], "warning"),
            "message": {"text": "%s. %s" % (finding["title"], finding.get("remediation", ""))},
            "partialFingerprints": {"crew/v1": finding["fingerprint"]},
        }
        if finding.get("file"):
            result["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": finding["file"]}, "region": {"startLine": max(int(finding.get("line") or 1), 1)}}}]
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "crew-safeguard", "rules": list(rules.values())}},
                  "results": results}],
    }


def render_text(report: Dict[str, Any], limit: int = 40) -> str:
    counts = report.get("counts") or {}
    summary = ", ".join("%d %s" % (counts[s], s) for s in reversed(secrets.SEVERITIES) if counts.get(s)) or "no findings"
    lines = ["crew safeguard: %s (%d files, mode %s)" % (summary, report.get("files_scanned") or 0, report.get("mode"))]
    for finding in (report.get("findings") or [])[:limit]:
        where = finding["file"] + (":%d" % finding["line"] if finding.get("line") else "") if finding.get("file") else "cloud"
        lines.append("  [%-8s] %s - %s  (%s, %s)" % (finding["severity"], where, finding["title"], finding["rule"], finding["fingerprint"]))
    extra = len(report.get("findings") or []) - limit
    if extra > 0:
        lines.append("  … %d more" % extra)
    for note in report.get("notes") or []:
        lines.append("  note: %s" % note)
    return "\n".join(lines)
