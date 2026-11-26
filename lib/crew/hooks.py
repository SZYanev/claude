"""Claude Code hook entrypoints (`crew hook <event>`).

Each handler takes the hook payload and returns the JSON to print, or None.
The PreToolUse guard is registered with `onFailure: "block"`, so a crash or a
missing interpreter blocks the tool call instead of waving it through; inside
the process an unexpected error degrades to "ask a human".
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional

from . import PERSONAS, config, guard, secrets, util, workitem

_WRITE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
_STOP_BLOCK_CAP = 2


def _load(event: Dict[str, Any]) -> config.Config:
    """Configuration of the project this call touches.

    A file tool belongs to the project that owns the file; everything else to
    the project the shell is standing in. That keeps the right rules in force
    when a session spans several repositories.
    """
    cwd = str(event.get("cwd") or "") or os.getcwd()
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    target = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
    if target:
        target = os.path.expanduser(target)
        if not os.path.isabs(target):
            target = os.path.join(cwd, target)
        found = util.find_root(target)
        if found:
            return config.load(found)
    else:
        command = str(tool_input.get("command") or "")
        match = re.match(r"^\s*cd\s+(\"[^\"]+\"|'[^']+'|[^\s;&|]+)\s*(&&|;)", command)
        if match:
            moved = os.path.join(cwd, os.path.expanduser(match.group(1).strip("\"'")))
            if os.path.isdir(moved):
                cwd = moved
    return config.load(util.project_root(cwd))


# ------------------------------------------------------------ audit trail ---

def _summary(event: Dict[str, Any]) -> str:
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    text = tool_input.get("command") or tool_input.get("file_path") or tool_input.get("notebook_path") or ""
    if not text and tool_input:
        text = json.dumps(sorted(tool_input.keys()))
    return util.truncate(secrets.redact_text(str(text)), 400)


def audit(cfg: config.Config, event: Dict[str, Any], decision: Optional[guard.Decision] = None, note: str = "") -> None:
    """Append one line to the local audit trail. Never raises."""
    if not cfg.exists or not cfg.get("safeguards", "audit", default=True):
        return
    try:
        record = {
            "at": util.now_iso(), "session": event.get("session_id"), "event": event.get("hook_event_name"),
            "persona": guard.persona_of(event), "agent_id": event.get("agent_id"),
            "tool": event.get("tool_name"), "summary": _summary(event),
        }
        if decision is not None:
            record.update(decision=decision.action, rule=decision.rule)
        if note:
            record["note"] = note
        audit_dir = os.path.join(cfg.root, ".crew", "audit")
        util.ensure_private_dir(audit_dir)
        util.append_jsonl(os.path.join(audit_dir, time.strftime("%Y-%m-%d") + ".jsonl"), record)
    except OSError:
        pass


def warn(cfg: config.Config, severity: str, rule: str, message: str, where: str = "") -> None:
    """Record a real-time warning next to the scan reports. Never raises."""
    if not cfg.exists:
        return
    try:
        util.ensure_private_dir(cfg.abspath("reportsDir"))
        util.append_jsonl(os.path.join(cfg.abspath("reportsDir"), "warnings.jsonl"), {
            "at": util.now_iso(), "severity": severity, "rule": rule, "message": message, "where": where})
    except OSError:
        pass


# ------------------------------------------------------------ PreToolUse ---

def pre_tool_use(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cfg = _load(event)
    decision = guard.evaluate(event, cfg)
    if decision is None:
        return None
    audit(cfg, event, decision)
    if "secret" in decision.rule:
        warn(cfg, "high", decision.rule, "blocked: %s" % util.truncate(decision.reason, 200), _summary(event))
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision.action,
        "permissionDecisionReason": decision.reason,
    }}


# ----------------------------------------------------------- PostToolUse ---

def _quick_check(path: str) -> List[str]:
    """Fast syntax/format checks for the file that was just written."""
    problems: List[str] = []
    base = os.path.basename(path)
    low = base.lower()
    try:
        if os.path.getsize(path) > 1024 * 1024:
            return problems
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return problems

    def tool(cmd: List[str], label: str, bad=lambda rc: rc != 0, lines: int = 8) -> None:
        if not util.which(cmd[0]):
            return
        rc, out, err = util.run(cmd, cwd=os.path.dirname(path) or None, timeout=20)
        if rc in (124, 126, 127) or not bad(rc):
            return
        output = [line for line in (out + "\n" + err).splitlines() if line.strip()][:lines]
        problems.append("%s:\n%s" % (label, "\n".join(output) or "failed with exit code %d" % rc))

    if low.endswith(".json"):
        try:
            json.loads(text)
        except ValueError as exc:
            problems.append("invalid JSON: %s" % exc)
    elif low.endswith(".py"):
        try:
            compile(text, path, "exec")
        except SyntaxError as exc:
            problems.append("Python syntax error at line %s: %s" % (exc.lineno, exc.msg))
    elif low.endswith((".sh", ".bash")) or text.startswith(("#!/bin/sh", "#!/bin/bash", "#!/usr/bin/env bash", "#!/usr/bin/env sh")):
        tool(["bash", "-n", path], "bash -n")
        tool(["shellcheck", "-S", "warning", "-f", "gcc", path], "shellcheck")
    elif low.endswith((".tf", ".tfvars")):
        binary = "terraform" if util.which("terraform") else "tofu"
        tool([binary, "fmt", "-check", "-diff", path], "%s fmt (run `%s fmt`)" % (binary, binary), lines=14)
    elif low.endswith((".yml", ".yaml")):
        normalized = path.replace(os.sep, "/")
        if "/.github/workflows/" in normalized:
            tool(["actionlint", path], "actionlint")
        elif "{{" not in text:
            try:
                import yaml  # type: ignore  # optional: only used when the machine has it
                try:
                    list(yaml.safe_load_all(text))
                except yaml.YAMLError as exc:
                    problems.append("invalid YAML: %s" % util.truncate(str(exc), 240))
            except ImportError:
                pass
    elif low.startswith("dockerfile") or low.endswith(".dockerfile") or low == "containerfile":
        tool(["hadolint", "--failure-threshold", "warning", path], "hadolint")
    return problems


def post_tool_use(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cfg = _load(event)
    tool_name = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    response = event.get("tool_response")
    notes: List[str] = []
    specific: Dict[str, Any] = {"hookEventName": "PostToolUse"}

    if tool_name == "Bash" and isinstance(response, dict):
        stdout, stderr = str(response.get("stdout") or ""), str(response.get("stderr") or "")
        clean_out, clean_err = secrets.redact_output(stdout), secrets.redact_output(stderr)
        if clean_out != stdout or clean_err != stderr:
            specific["updatedToolOutput"] = dict(response, stdout=clean_out, stderr=clean_err)
            notes.append(
                "crew: the command output contained credential-like values, which were redacted before reaching you. "
                "Treat the originals as exposed: do not try to recover or re-print them, and tell the user which "
                "secret appeared where so they can decide whether to rotate it.")
            warn(cfg, "high", "secret-in-output", "credential-like value in command output (redacted)", _summary(event))
    elif tool_name in _WRITE_TOOLS:
        path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
        if path and not os.path.isabs(path):
            path = os.path.join(str(event.get("cwd") or cfg.root), path)
        if path and os.path.isfile(path):
            rel = util.rel_to_root(path, cfg.root)
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    content = handle.read(secrets.MAX_SCAN_CHARS)
            except OSError:
                content = ""
            accepted = (util.read_json(os.path.join(cfg.root, config.BASELINE_RELPATH), {}) or {}).get("accepted", {})
            findings = [f for f in secrets.scan_text(content, rel)
                        if secrets.severity_at_least(f["severity"], "medium") and f["fingerprint"] not in accepted]
            if findings:
                notes.append("crew: %s now contains credential-like values:\n%s\nRemove them and reference a secret store instead."
                             % (rel, secrets.summarize(findings, rel)))
                warn(cfg, "high", "secret-in-file", "%d credential-like value(s)" % len(findings), rel)
            problems = _quick_check(path)
            if problems:
                notes.append("crew post-edit check failed for %s - fix before moving on:\n%s" % (rel, "\n".join(problems)))
    elif tool_name == "Read" and response is not None:
        try:
            dumped = json.dumps(response, ensure_ascii=False)
        except (TypeError, ValueError):
            dumped = str(response)
        leaked = secrets.blocking(secrets.scan_text(dumped, generic=False))
        if leaked:
            where = str(tool_input.get("file_path") or "")
            notes.append("crew: the file you just read contains credential material (%s). Do not repeat, copy or "
                         "store those values anywhere; tell the user the file holds a hardcoded secret."
                         % ", ".join(sorted(set(f["description"] for f in leaked))))
            warn(cfg, "high", "secret-in-file", "credential material found while reading", where)

    if tool_name == "Bash" or tool_name in _WRITE_TOOLS or tool_name.startswith("mcp__"):
        audit(cfg, event)
    if not notes and len(specific) == 1:
        return None
    if notes:
        specific["additionalContext"] = "\n\n".join(notes)
    return {"hookSpecificOutput": specific}


# ------------------------------------------------------ UserPromptSubmit ---

def _scan_notice(cfg: config.Config) -> Optional[str]:
    """One-time notice when a scan produced findings nobody has been told about."""
    if not cfg.exists:
        return None
    reports = cfg.abspath("reportsDir")
    latest = util.read_json(os.path.join(reports, "latest.json"))
    if not isinstance(latest, dict):
        return None
    marker = os.path.join(reports, ".notified")
    if util.read_json(marker, {}).get("scan") == latest.get("id"):
        return None
    from . import scan
    counts = latest.get("counts") or {}
    threshold = cfg.get("safeguards", "failOn", default="high")
    serious = len(scan.serious(latest, threshold))
    try:
        util.write_json(marker, {"scan": latest.get("id"), "at": util.now_iso()})
    except OSError:
        pass
    if not serious:
        return None
    parts = ", ".join("%d %s" % (counts[sev], sev) for sev in reversed(secrets.SEVERITIES) if counts.get(sev))
    return ("crew safeguard: the last scan (%s) has %d finding(s) that need attention (%s in total). Report: %s/latest.md. "
            "Run /crew:safeguard to triage." % (latest.get("finished_at"), serious, parts, cfg.path("reportsDir")))


def user_prompt_submit(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cfg = _load(event)
    mode = cfg.get("safeguards", "prompt", default="block")
    prompt = str(event.get("prompt") or "")
    context: List[str] = []
    out: Dict[str, Any] = {}
    if mode != "off" and prompt:
        leaked = secrets.blocking(secrets.scan_text(prompt, generic=False))
        if leaked:
            names = ", ".join(sorted(set(f["description"] for f in leaked)))
            warn(cfg, "high", "secret-in-prompt", "credential-like value pasted into a prompt", names)
            if mode == "block":
                return {
                    "decision": "block",
                    "reason": ("crew: your message appears to contain a credential (%s), so it was not sent to the model. "
                               "If the value is real, rotate it - it is already in your terminal scrollback and may be in "
                               "prompt history. Refer to secrets by name instead. (Change this with safeguards.prompt in "
                               ".crew/config.json.)" % names),
                    "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True},
                }
            context.append("crew: the user's message contains credential-like values (%s). Do not repeat or store "
                           "them, and advise the user to rotate them." % names)
    notice = _scan_notice(cfg)
    if notice:
        context.append(notice)
        out["systemMessage"] = notice
    if context:
        out["hookSpecificOutput"] = {"hookEventName": "UserPromptSubmit", "additionalContext": "\n".join(context)}
    return out or None


# ---------------------------------------------------------- SessionStart ---

def _spawn_background_scan(cfg: config.Config) -> bool:
    from . import scan
    if not scan.is_stale(cfg):
        return False
    crew_bin = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "bin", "crew")
    launcher = ("import subprocess, sys; subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, "
                "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)")
    command = [sys.executable, crew_bin, "scan", "--quick", "--quiet", "--if-stale", "--root", cfg.root]
    try:
        # The launcher starts the scan and exits at once; waiting for it leaves no
        # child of this process behind, and the scan carries on by itself.
        done = subprocess.run([sys.executable, "-c", launcher] + command, cwd=cfg.root, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        return done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def session_start(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    cfg = _load(event)
    lines: List[str] = []
    if not cfg.exists:
        lines.append("crew plugin: guardrails are active with default settings. This project is not initialised for "
                     "crew yet - `/crew:init` sets up the config, .gitignore entries, git hooks and scheduled scans.")
    else:
        if cfg.problems:
            lines.append("crew: problems in .crew/config.json (defaults used for these): " + "; ".join(cfg.problems[:4]))
        items = []
        for key in workitem.list_keys(cfg)[-6:]:
            try:
                items.append("%s (%s)" % (key, workitem.status(cfg, key)["phase"]))
            except Exception:  # a broken work item must not break the session
                items.append("%s (unreadable)" % key)
        if items:
            lines.append("crew work items: " + ", ".join(items) + ". `crew status <KEY>` shows the next step.")
        latest = util.read_json(os.path.join(cfg.abspath("reportsDir"), "latest.json"))
        if isinstance(latest, dict):
            counts = latest.get("counts") or {}
            shown = ", ".join("%d %s" % (counts[s], s) for s in reversed(secrets.SEVERITIES) if counts.get(s)) or "no findings"
            lines.append("crew safeguard: last scan %s - %s." % (latest.get("finished_at"), shown))
        try:
            if _spawn_background_scan(cfg):
                lines.append("crew safeguard: the last scan is older than the configured interval; a quick scan is running in the background.")
        except Exception:
            pass
    from . import profilecheck
    exposed = profilecheck.ambient_credentials(cfg)
    for warning in exposed:
        lines.append("crew warning: " + warning)
    if not lines:
        return None
    output: Dict[str, Any] = {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": "\n".join(lines)}}
    if exposed:
        output["systemMessage"] = "crew: " + " ".join(exposed)
    return output


# ---------------------------------------------------------- SubagentStart ---

def subagent_start(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    persona = guard.persona_of(event)
    if persona not in PERSONAS:
        return None
    cfg = _load(event)
    git_cfg = cfg.get("git", default={})
    profiles = cfg.get("cloud", "readOnlyProfiles", default=[])
    contexts = cfg.get("cloud", "readOnlyKubeContexts", default=[])
    environments = [str(env.get("name")) for env in cfg.get("environments", default=[]) if isinstance(env, dict)]
    lines = [
        "crew project context (resolved from .crew/config.json%s):" % ("" if cfg.exists else " - file missing, defaults in use"),
        "- project root: %s" % cfg.root,
        "- work items: %s/<KEY>/ ; ADRs: %s/ ; safeguard reports: %s/" % (cfg.path("workDir"), cfg.path("adrDir"), cfg.path("reportsDir")),
        "- default branch: %s ; protected: %s" % (util.default_branch(cfg.root, git_cfg.get("defaultBranch", "")), ", ".join(git_cfg.get("protectedBranches", []))),
        "- branch format: %s ; commit/PR title format: %s ; AI attribution in commits: %s"
        % (git_cfg.get("branchFormat"), git_cfg.get("commitFormat"), "allowed" if git_cfg.get("aiAttribution") else "forbidden"),
        "- read-only cloud profiles you must select explicitly: %s" % (", ".join(profiles) if profiles else "none configured - use only the credentials the user points you to, read-only"),
    ]
    if contexts:
        lines.append("- read-only kube contexts (pass --context): %s" % ", ".join(contexts))
    if environments:
        lines.append("- environments: %s (details and health checks in .crew/config.json)" % ", ".join(environments))
    lines.append("- review rounds before escalating to the human: %s" % cfg.get("review", "maxRounds", default=3))
    from .project import PLUGIN_ROOT
    lines.append("- plugin root: %s (skill reference files: skills/<skill>/reference/ under it)" % PLUGIN_ROOT)
    lines.append("- templates: `crew template <design|adr|plan|discovery|implementation|review|pr>` prints one; `crew status <KEY>` shows state.")
    lines.append("A guard hook enforces your role's boundaries. If it blocks something, do not look for another route: "
                 "use the alternative it names, or report the block in your final message.")
    return {"hookSpecificOutput": {"hookEventName": "SubagentStart", "additionalContext": "\n".join(lines)}}


# ----------------------------------------------------------- SubagentStop ---

def _changed_files(cfg: config.Config) -> List[str]:
    root = cfg.root
    names = set()
    base = util.merge_base(root, util.default_branch(root, cfg.get("git", "defaultBranch", default="")))
    for args in (["diff", "--name-only", "--diff-filter=ACMR", base or "HEAD"],
                 ["ls-files", "--others", "--exclude-standard"]):
        names.update(line for line in (util.git(args, cwd=root) or "").splitlines() if line)
    return sorted(names)


def subagent_stop(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The engineer may not hand back work that contains secrets or tracked secret files."""
    if guard.persona_of(event) != "engineer":
        return None
    cfg = _load(event)
    if util.git(["rev-parse", "--git-dir"], cwd=cfg.root) is None:
        return None
    problems: List[str] = []
    work = cfg.path("workDir") + "/"
    for rel in _changed_files(cfg)[:400]:
        if rel.startswith((work, cfg.path("reportsDir") + "/")):
            continue
        path = os.path.join(cfg.root, rel)
        why = secrets.sensitive_path_reason(path, cfg.get("safeguards", "sensitiveFilePatterns", default=[]),
                                            cfg.get("safeguards", "sensitiveFileAllow", default=[]))
        tracked = util.git(["ls-files", "--error-unmatch", "--", rel], cwd=cfg.root) is not None
        if why and tracked:
            problems.append("- %s is tracked by git but looks like a %s" % (rel, why))
            continue
        try:
            if os.path.getsize(path) > 1024 * 1024:
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                content = handle.read()
        except OSError:
            continue
        findings = [f for f in secrets.scan_text(content, rel) if secrets.severity_at_least(f["severity"], "medium")]
        if findings:
            problems.append(secrets.summarize(findings, rel, limit=3))
    if not problems:
        return None
    counter = os.path.join(tempfile.gettempdir(), "crew-stop-%s" % re.sub(r"[^A-Za-z0-9_-]", "", str(event.get("agent_id") or "x")))
    seen = 0
    try:
        if os.path.exists(counter):
            with open(counter, "r") as handle:
                seen = int(handle.read().strip() or 0)
        with open(counter, "w") as handle:
            handle.write(str(seen + 1))
    except (OSError, ValueError):
        seen = 0
    warn(cfg, "high", "secret-in-change", "engineer hand-off contained credential-like values", "; ".join(problems)[:300])
    if seen >= _STOP_BLOCK_CAP:
        return None  # do not loop forever; the reviewer and the scanner will still flag it
    return {"decision": "block", "reason": (
        "crew: this change cannot be handed off yet - it contains credential material:\n%s\n"
        "Remove the values (reference a secret store or environment variable), untrack secret files and add them to "
        ".gitignore, then finish again." % "\n".join(problems[:8]))}


# ------------------------------------------------------------- dispatcher ---

HANDLERS: Dict[str, Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = {
    "pre-tool-use": pre_tool_use,
    "post-tool-use": post_tool_use,
    "user-prompt-submit": user_prompt_submit,
    "session-start": session_start,
    "subagent-start": subagent_start,
    "subagent-stop": subagent_stop,
}


def _debug(name: str, event: Dict[str, Any]) -> None:
    """With CREW_HOOK_DEBUG=<file>, record which hook fired for whom (no content)."""
    target = os.environ.get("CREW_HOOK_DEBUG")
    if not target:
        return
    try:
        util.append_jsonl(target, {
            "hook": name, "agent_type": event.get("agent_type"), "agent_id": event.get("agent_id"),
            "tool": event.get("tool_name"), "permission_mode": event.get("permission_mode"), "at": util.now_iso()})
    except OSError:
        pass


def main(name: str, stream: Any = None) -> int:
    handler = HANDLERS.get(name)
    if handler is None:
        sys.stderr.write("crew hook: unknown event %r\n" % name)
        return 1
    raw = (stream or sys.stdin).read()
    try:
        event = json.loads(raw) if raw.strip() else {}
        if not isinstance(event, dict):
            event = {}
    except ValueError:
        event = {}
    _debug(name, event)
    try:
        output = handler(event)
    except Exception as exc:  # noqa: BLE001 - a guard must never die silently
        if name != "pre-tool-use":
            sys.stderr.write("crew hook %s failed: %s\n" % (name, exc))
            return 0
        no_prompt = str(event.get("permission_mode") or "") in ("bypassPermissions", "dontAsk")
        output = {"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny" if no_prompt else "ask",
            "permissionDecisionReason": "crew guard hit an internal error (%s: %s) and could not check this call. "
                                        "Confirm it yourself, and please report the error." % (type(exc).__name__, exc),
        }}
    if output:
        sys.stdout.write(json.dumps(output))
        sys.stdout.write("\n")
    return 0
