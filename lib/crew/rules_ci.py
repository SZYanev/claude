"""Built-in hardening rules for GitHub Actions workflows.

Line-oriented on purpose (no YAML dependency). The rules follow GitHub's
"secure use" guidance: untrusted input must never reach a shell, untrusted
code must never run with secrets, and third-party code is pinned.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

Finding = Dict[str, Any]

# Attacker-controlled contexts: free text and ref names from issues, PRs and commits.
_UNTRUSTED = re.compile(
    r"\$\{\{[^}]*\bgithub\.(head_ref|event\.(issue|pull_request|comment|review|review_comment|discussion|head_commit|"
    r"commits|pages|pull_request_target)\b[^}]*\b(title|body|message|name|email|label|head_ref|ref|"
    r"default_branch|page_name)\b"
    r"|event\.workflow_run\.(head_branch|display_title|head_commit\.[a-z_.]*(message|name|email)))[^}]*\}\}")
_SEMI_TRUSTED = re.compile(r"\$\{\{[^}]*\b(github\.ref_name|github\.event\.inputs\.|inputs\.|steps\.[\w-]+\.outputs\.)[^}]*\}\}")
_SECRET_REF = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}")
_USES = re.compile(r"^\s*-?\s*uses:\s*[\"']?([^\s\"'#]+)")
_PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|refs/pull/|github\.head_ref")
_RUN_HEAD = re.compile(r"github\.event\.workflow_run\.head_(sha|branch|commit)")
_TRUSTED_OWNERS = frozenset(("actions", "github"))


def _f(rule: str, severity: str, title: str, line: int, anchor: str, evidence: str, remediation: str) -> Finding:
    return {"rule": rule, "severity": severity, "title": title, "line": line, "anchor": anchor,
            "evidence": evidence[:160], "remediation": remediation}


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _run_blocks(lines: List[str]) -> List[Tuple[int, List[str]]]:
    """(first line number, script lines) for every `run:` step."""
    blocks: List[Tuple[int, List[str]]] = []
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)(-\s*)?run:\s*(.*)$", lines[index])
        if not match:
            index += 1
            continue
        base = len(match.group(1)) + len(match.group(2) or "")
        inline = match.group(3).strip()
        if inline and not re.match(r"^[|>][+-]?\d*\s*(#.*)?$", inline):
            blocks.append((index + 1, [inline]))
            index += 1
            continue
        body: List[str] = []
        cursor = index + 1
        while cursor < len(lines) and (not lines[cursor].strip() or _indent(lines[cursor]) > base):
            body.append(lines[cursor])
            cursor += 1
        blocks.append((index + 2, body))
        index = cursor
    return blocks


def workflow_findings(text: str, path: str = "") -> List[Finding]:
    out: List[Finding] = []
    lines = text.split("\n")
    anchor = path.rsplit("/", 1)[-1] or "workflow"
    triggers = ""
    for index, line in enumerate(lines):
        if re.match(r"^[\"']?on[\"']?\s*:", line):
            block = [line]
            cursor = index + 1
            while cursor < len(lines) and (not lines[cursor].strip() or lines[cursor].startswith((" ", "\t"))):
                block.append(lines[cursor])
                cursor += 1
            triggers = "\n".join(block)
            break

    def first_line(pattern: "re.Pattern[str]") -> Optional[int]:
        return next((n for n, raw in enumerate(lines, start=1) if pattern.search(raw) and not raw.lstrip().startswith("#")), None)

    # Untrusted code running with secrets
    if "pull_request_target" in triggers:
        where = first_line(_PR_HEAD)
        if where:
            out.append(_f("gha-pwn-request", "critical", "pull_request_target workflow checks out the pull request's code", where, anchor,
                          lines[where - 1].strip(), "Never build or run PR code in pull_request_target. Split into an unprivileged pull_request "
                          "workflow and a privileged workflow_run that only consumes artifacts."))
    if "workflow_run" in triggers:
        where = first_line(_RUN_HEAD)
        if where and any("actions/checkout" in raw for raw in lines):
            out.append(_f("gha-workflow-run-checkout", "high", "workflow_run workflow checks out the triggering run's code", where, anchor,
                          lines[where - 1].strip(), "Treat the triggering run's code and artifacts as untrusted; do not execute them with secrets."))

    # Script injection and secret handling inside run steps
    for start, body in _run_blocks(lines):
        for offset, raw in enumerate(body):
            number = start + offset
            if raw.lstrip().startswith("#"):
                continue
            if _UNTRUSTED.search(raw):
                out.append(_f("gha-script-injection", "high", "Attacker-controlled input is interpolated into a shell script", number,
                              "%s:%d" % (anchor, number), raw.strip(),
                              "Pass the value through `env:` and reference it as a quoted shell variable; never put ${{ … }} of event data in `run:`."))
            elif _SEMI_TRUSTED.search(raw):
                out.append(_f("gha-expression-in-run", "low", "Workflow expression is interpolated into a shell script", number,
                              "%s:%d" % (anchor, number), raw.strip(),
                              "Bind the expression to an environment variable in `env:` and use \"$VAR\" in the script."))
            if _SECRET_REF.search(raw) and re.search(r"\b(echo|printf|cat|tee)\b", raw) and ">>" not in raw and "|" not in raw:
                out.append(_f("gha-secret-echoed", "high", "A secret is printed to the job log", number, "%s:%d" % (anchor, number), raw.strip(),
                              "Never echo secrets; pass them through `env:` to the tool that needs them."))
            if re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba)?sh\b", raw):
                out.append(_f("gha-pipe-to-shell", "medium", "Workflow pipes a download into a shell", number, "%s:%d" % (anchor, number), raw.strip(),
                              "Pin a version, verify its checksum, then execute - or use a pinned action."))

    # Token permissions
    if re.search(r"(?m)^\s*permissions:\s*write-all\b", text):
        where = first_line(re.compile(r"^\s*permissions:\s*write-all\b")) or 1
        out.append(_f("gha-write-all", "medium", "GITHUB_TOKEN has write-all permissions", where, anchor, "permissions: write-all",
                      "Grant the minimum scopes per job (start from `contents: read`)."))
    elif not re.search(r"(?m)^\s*permissions:", text) and re.search(r"(?m)^jobs:", text):
        out.append(_f("gha-no-permissions", "low", "Workflow does not restrict GITHUB_TOKEN permissions", 1, anchor, "no `permissions:` block",
                      "Add a top-level `permissions: { contents: read }` and widen per job only where needed."))

    # Supply chain
    seen = set()
    for number, raw in enumerate(lines, start=1):
        match = _USES.match(raw)
        if not match:
            if re.match(r"^\s*secrets:\s*inherit\b", raw):
                out.append(_f("gha-secrets-inherit", "low", "Reusable workflow inherits every secret", number, anchor, raw.strip(),
                              "Pass only the secrets the called workflow needs."))
            if "ACTIONS_ALLOW_UNSECURE_COMMANDS" in raw and re.search(r"true", raw, re.I):
                out.append(_f("gha-unsecure-commands", "medium", "Deprecated insecure workflow commands are enabled", number, anchor, raw.strip(),
                              "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and use environment files."))
            continue
        target = match.group(1)
        if target.startswith(("./", "docker://")) or "@" not in target:
            continue
        action, ref = target.rsplit("@", 1)
        owner = action.split("/", 1)[0].lower()
        if owner in _TRUSTED_OWNERS or re.match(r"^[0-9a-f]{40}$", ref) or action in seen:
            continue
        seen.add(action)
        floating = ref in ("main", "master", "latest", "HEAD", "develop")
        out.append(_f("gha-unpinned-action", "medium" if floating else "low",
                      "Third-party action is not pinned to a commit", number, action, raw.strip(),
                      "Pin to a full commit SHA (with the version in a comment); tags and branches can be moved."))

    # Static cloud credentials
    static = first_line(re.compile(r"aws-access-key-id\s*:|AWS_ACCESS_KEY_ID\s*:\s*\$\{\{\s*secrets\.|AZURE_CREDENTIALS|GOOGLE_CREDENTIALS|credentials_json\s*:"))
    if static:
        out.append(_f("gha-static-cloud-credentials", "medium", "Workflow authenticates to the cloud with long-lived keys", static, anchor,
                      lines[static - 1].strip(), "Use OIDC federation (id-token: write + role assumption) so no long-lived key exists to leak."))
    return out
