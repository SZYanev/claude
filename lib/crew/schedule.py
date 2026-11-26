"""Interval scanning outside a single command: session monitor, launchd, cron.

Three ways to get "checks on an interval, warnings when something is wrong":

  monitor   a plugin monitor that lives as long as a Claude Code session and
            prints one line when a scan turns up something new
  launchd   a macOS LaunchAgent (optional, per project)
  cron      a line you add to your crontab on Linux

Scheduled runs execute the plain scanner, never an agent: a headless agent run
would execute the repository's hooks with nobody watching.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import sys
import time
from typing import Any, Dict, List, Optional

from . import config, project, scan, secrets, util

LABEL_PREFIX = "com.crew.safeguard."
MONITOR_POLL_SECONDS = 300


def _slug(root: str) -> str:
    name = "".join(ch if ch.isalnum() else "-" for ch in os.path.basename(root.rstrip("/")).lower()).strip("-") or "project"
    return "%s-%s" % (name, hashlib.sha256(root.encode("utf-8")).hexdigest()[:8])


def notify(title: str, message: str) -> None:
    """Best-effort desktop notification. Never raises."""
    if sys.platform == "darwin" and util.which("osascript"):
        script = 'display notification %s with title %s' % (_applescript(message), _applescript(title))
        util.run(["osascript", "-e", script], timeout=10)
    elif util.which("notify-send"):
        util.run(["notify-send", title, message], timeout=10)


def _applescript(text: str) -> str:
    return '"%s"' % text.replace("\\", "\\\\").replace('"', '\\"')


def summary_line(cfg: config.Config, report: Dict[str, Any]) -> Optional[str]:
    """One line when the report has new findings at or above the threshold."""
    threshold = cfg.get("safeguards", "failOn", default="high")
    fresh = set(report.get("new") or [])
    serious = [f for f in scan.serious(report, threshold) if f["fingerprint"] in fresh]
    if not serious:
        return None
    by_severity: Dict[str, int] = {}
    for finding in serious:
        by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1
    parts = ", ".join("%d %s" % (by_severity[s], s) for s in reversed(secrets.SEVERITIES) if s in by_severity)
    sample = "; ".join("%s (%s)" % (f["title"], f["file"] or "cloud") for f in serious[:2])
    return "crew safeguard: %d new finding(s) in %s - %s. e.g. %s. Report: %s/latest.md - run /crew:safeguard to triage." % (
        len(serious), os.path.basename(cfg.root), parts, sample, cfg.path("reportsDir"))


def monitor(root: str, once: bool = False) -> int:
    """Session-lifetime loop: scan when stale, print one line per new problem."""
    parent = os.getppid()
    while True:
        try:
            cfg = config.load(root)
            if scan.is_stale(cfg):
                report = scan.run(cfg, mode="all", external=False)
                line = summary_line(cfg, report)
                if line:
                    util.write_json(os.path.join(cfg.abspath("reportsDir"), ".notified"), {"scan": report["id"], "at": util.now_iso()})
                    sys.stdout.write(line + "\n")
                    sys.stdout.flush()
        except (BrokenPipeError, KeyboardInterrupt):
            return 0
        except Exception as exc:  # noqa: BLE001 - a monitor must not die on one bad scan
            sys.stderr.write("crew monitor: %s\n" % exc)
        if once:
            return 0
        for _ in range(MONITOR_POLL_SECONDS // 5):
            time.sleep(5)
            if os.getppid() != parent:  # the session that started us is gone
                return 0


def _plist_path(root: str) -> str:
    return os.path.join(os.path.expanduser("~"), "Library", "LaunchAgents", LABEL_PREFIX + _slug(root) + ".plist")


def _tcc_note(root: str) -> Optional[str]:
    home = os.path.expanduser("~")
    for protected in ("Documents", "Desktop", "Downloads"):
        if os.path.realpath(root).startswith(os.path.join(home, protected) + os.sep):
            return ("macOS privacy protection (TCC) blocks background jobs from reading ~/%s. Grant Full Disk Access to %s "
                    "(System Settings > Privacy & Security), or rely on the in-session monitor and the scheduled CI workflow instead."
                    % (protected, os.path.realpath(sys.executable)))
    return None


def install(root: str, hours: float, cloud: bool = False) -> List[str]:
    messages: List[str] = []
    runtime = project.install_runtime()
    crew_bin = os.path.join(runtime, "bin", "crew")
    args = [os.path.realpath(sys.executable), crew_bin, "scan", "--root", root, "--quiet", "--notify", "--no-external"]
    if cloud:
        args.append("--cloud")
    if sys.platform != "darwin":
        minutes = max(int(hours * 60), 15)
        every = "*/%d * * * *" % minutes if minutes < 60 else "0 */%d * * *" % max(int(hours), 1)
        messages.append("Add this line to your crontab (`crontab -e`):")
        messages.append("%s %s >> %s 2>&1" % (every, " ".join(args), os.path.join(os.path.expanduser("~"), ".crew", "safeguard.log")))
        return messages
    path = _plist_path(root)
    label = LABEL_PREFIX + _slug(root)
    log = os.path.join(os.path.expanduser("~"), ".crew", "logs", _slug(root) + ".log")
    os.makedirs(os.path.dirname(log), exist_ok=True)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload: Dict[str, Any] = {
        "Label": label, "ProgramArguments": args, "StartInterval": max(int(hours * 3600), 900), "RunAtLoad": False,
        "StandardOutPath": log, "StandardErrorPath": log, "ProcessType": "Background", "LowPriorityIO": True, "Nice": 10,
        "EnvironmentVariables": {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"},
    }
    with open(path, "wb") as handle:
        plistlib.dump(payload, handle)
    domain = "gui/%d" % os.getuid()
    util.run(["launchctl", "bootout", domain, path], timeout=20)
    rc, _, err = util.run(["launchctl", "bootstrap", domain, path], timeout=20)
    if rc != 0:
        messages.append("wrote %s but launchctl could not load it: %s" % (path, util.truncate(err, 160)))
    else:
        messages.append("scheduled a scan of %s every %g hour(s) (%s); log: %s" % (root, hours, label, log))
    note = _tcc_note(root)
    if note:
        messages.append("WARNING: " + note)
    return messages


def uninstall(root: str) -> List[str]:
    path = _plist_path(root)
    if sys.platform != "darwin":
        return ["remove the crew line from your crontab (`crontab -e`)"]
    if not os.path.exists(path):
        return ["no scheduled scan is installed for %s" % root]
    util.run(["launchctl", "bootout", "gui/%d" % os.getuid(), path], timeout=20)
    os.unlink(path)
    return ["removed %s" % path]


def status(root: str) -> List[str]:
    if sys.platform != "darwin":
        return ["scheduled scans on this platform are managed through your crontab"]
    path = _plist_path(root)
    if not os.path.exists(path):
        return ["no scheduled scan is installed for %s" % root]
    with open(path, "rb") as handle:
        payload = plistlib.load(handle)
    rc, out, _ = util.run(["launchctl", "print", "gui/%d/%s" % (os.getuid(), payload.get("Label"))], timeout=20)
    lines = ["%s: every %d min, %s" % (payload.get("Label"), int(payload.get("StartInterval", 0)) // 60, "loaded" if rc == 0 else "NOT loaded")]
    note = _tcc_note(root)
    if note:
        lines.append("note: " + note)
    return lines
