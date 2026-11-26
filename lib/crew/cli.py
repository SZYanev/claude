"""`crew` command line: the deterministic half of the framework.

Personas and skills call these commands instead of improvising shell, so the
same checks run the same way for every ticket.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from typing import Any, List, Optional

from . import __version__


def _cfg(args: argparse.Namespace):
    from . import config, util
    root = os.path.realpath(args.root) if getattr(args, "root", None) else util.project_root()
    return config.load(root)


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, indent=2, sort_keys=True) + "\n")


def _key(args: argparse.Namespace, cfg: Any) -> Optional[str]:
    from . import util, workitem
    if getattr(args, "key", None):
        return workitem.normalize_key(args.key) or args.key
    return workitem.key_from_branch(util.current_branch(cfg.root))


# ---------------------------------------------------------------- commands ---

def cmd_hook(args: argparse.Namespace) -> int:
    from . import hooks
    return hooks.main(args.event)


def cmd_scan(args: argparse.Namespace) -> int:
    from . import scan, schedule
    cfg = _cfg(args)
    if args.if_stale and not scan.is_stale(cfg):
        return 0
    mode = "staged" if args.staged else ("changed" if args.changed else "all")
    cloud = args.cloud or (mode == "all" and not args.quick and bool(cfg.get("safeguards", "liveCloudChecks", default=False)))
    report = scan.run(cfg, mode=mode, external=not (args.quick or args.no_external), cloud=cloud,
                      strict=args.strict, write=not args.no_write and mode == "all", report_dir=args.report_dir)
    threshold = args.fail_on or cfg.get("safeguards", "failOn", default="high")
    failed = scan.fails(report, threshold)
    if args.notify:
        line = schedule.summary_line(cfg, report)
        if line:
            schedule.notify("crew safeguard", line)
    if args.json:
        _print_json(report)
    elif not args.quiet or (failed and mode != "all"):
        sys.stdout.write(scan.render_text(report) + "\n")
        if mode == "all" and not args.no_write:
            sys.stdout.write("report: %s/latest.md\n" % (args.report_dir or cfg.path("reportsDir")))
    return 1 if failed else 0


def cmd_baseline(args: argparse.Namespace) -> int:
    from . import scan, util
    cfg = _cfg(args)
    if args.action == "list":
        accepted = scan.load_baseline(cfg)
        if args.json:
            _print_json(accepted)
        elif not accepted:
            sys.stdout.write("baseline is empty\n")
        for fingerprint, entry in sorted(accepted.items()):
            sys.stdout.write("%s  expires %s  by %s  %s  - %s\n" % (fingerprint, entry.get("expires"), entry.get("by"),
                                                                 entry.get("file") or "", entry.get("reason")))
        return 0
    if args.action == "add":
        if not args.fingerprint or not args.reason or not args.expires:
            sys.stderr.write("usage: crew baseline add <fingerprint> --reason TEXT --expires YYYY-MM-DD\n")
            return 2
        latest = util.read_json(os.path.join(cfg.abspath("reportsDir"), "latest.json"), {}) or {}
        finding = next((f for f in latest.get("findings") or [] if f.get("fingerprint") == args.fingerprint), None)
        try:
            scan.baseline_add(cfg, args.fingerprint, args.reason, args.by or getpass.getuser(), args.expires, finding)
        except ValueError as exc:
            sys.stderr.write("crew baseline: %s\n" % exc)
            return 2
        sys.stdout.write("accepted %s until %s%s\n" % (args.fingerprint, args.expires, "" if finding else " (not in the latest report - check the fingerprint)"))
        return 0
    removed = scan.baseline_remove(cfg, args.fingerprint or "")
    sys.stdout.write("removed\n" if removed else "no such fingerprint\n")
    return 0 if removed else 1


def cmd_ticket(args: argparse.Namespace) -> int:
    from . import tickets, workitem
    cfg = _cfg(args)
    try:
        ticket = tickets.fetch(args.reference, cfg)
    except tickets.TicketError as exc:
        sys.stderr.write("crew ticket: %s\n" % exc)
        return 2
    markdown = tickets.render_markdown(ticket)
    if args.save:
        directory = workitem.item_dir(cfg, ticket["key"])
        os.makedirs(directory, exist_ok=True)
        path = os.path.join(directory, "ticket.md")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(markdown)
        sys.stdout.write("saved %s\n" % os.path.relpath(path, cfg.root))
        gaps = ticket.get("readiness_gaps") or []
        sys.stdout.write("key: %s\ntitle: %s\nstatus: %s\nreadiness: %s\n" % (
            ticket["key"], ticket.get("title"), ticket.get("status"), "ready" if not gaps else "%d gap(s)" % len(gaps)))
        for gap in gaps:
            sys.stdout.write("  - %s\n" % gap)
    elif args.json:
        _print_json(ticket)
    else:
        sys.stdout.write(markdown)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from . import workitem
    cfg = _cfg(args)
    key = _key(args, cfg)
    keys = [key] if key else workitem.list_keys(cfg)
    if not keys:
        sys.stdout.write("no crew work items yet - start one with /crew:deliver <ticket>\n")
        return 0
    states = [workitem.status(cfg, item) for item in keys]
    if args.json:
        _print_json(states if len(states) > 1 else states[0])
        return 0
    for state in states:
        sys.stdout.write("%s  phase: %s\n  next: %s\n" % (state["key"], state["phase"], state.get("next", "")))
        if state.get("design_approval"):
            sys.stdout.write("  design: %s\n" % state["design_approval"])
        if state.get("review"):
            sys.stdout.write("  review: round %s -> %s\n" % (state["review"].get("round"), state["review"].get("verdict")))
        if state.get("pr"):
            sys.stdout.write("  pr: %s\n" % state["pr"])
        sys.stdout.write("  artifacts (%s): %s\n" % (state["dir"], ", ".join(state["artifacts"]) or "none"))
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    from . import workitem
    cfg = _cfg(args)
    key = _key(args, cfg)
    if not key:
        sys.stderr.write("crew approve: no work item key given and none found in the branch name\n")
        return 2
    try:
        record = workitem.approve(cfg, key, args.by or getpass.getuser(), args.note or "")
    except ValueError as exc:
        sys.stderr.write("crew approve: %s\n" % exc)
        return 2
    sys.stdout.write("design for %s approved by %s at %s (bound to the current design.md and plan.md)\n" % (key, record["approver"], record["approved_at"]))
    return 0


def cmd_verdict(args: argparse.Namespace) -> int:
    from . import workitem
    cfg = _cfg(args)
    key = _key(args, cfg)
    if not key:
        sys.stderr.write("crew verdict: no work item key\n")
        return 2
    report = os.path.join(workitem.item_dir(cfg, key), "review", "round-%d.md" % args.round)
    if not os.path.isfile(report):
        sys.stderr.write("crew verdict: write the review report first (%s)\n" % os.path.relpath(report, cfg.root))
        return 2
    try:
        record = workitem.record_verdict(cfg, key, args.verdict, args.round, args.summary or "")
    except ValueError as exc:
        sys.stderr.write("crew verdict: %s\n" % exc)
        return 2
    sys.stdout.write("recorded %s for %s round %d (bound to change %s)\n" % (record["verdict"], key, args.round, (record.get("fingerprint") or "?")[:12]))
    if record.get("uncommitted"):
        sys.stdout.write("note: %d uncommitted change(s) outside the work directory were part of what was reviewed\n" % len(record["uncommitted"]))
    return 0


def cmd_gate_check(args: argparse.Namespace) -> int:
    from . import workitem
    cfg = _cfg(args)
    key = _key(args, cfg)
    if not key:
        sys.stderr.write("crew gate-check: no work item key\n")
        return 2
    ok, why = (workitem.design_approved if args.gate == "design" else workitem.review_approved)(cfg, key)
    sys.stdout.write("%s: %s\n" % ("PASS" if ok else "BLOCKED", why))
    return 0 if ok else 1


def cmd_gates(args: argparse.Namespace) -> int:
    from . import gates
    cfg = _cfg(args)
    result = gates.run(cfg, with_plan=args.with_plan, only=[item for item in (args.only or "").split(",") if item] or None)
    if args.json:
        _print_json(result)
    else:
        sys.stdout.write(gates.render(result) + "\n")
    return 0 if result["ok"] else 1


def cmd_tfplan(args: argparse.Namespace) -> int:
    from . import tfplan
    try:
        plan = tfplan.load(args.plan, args.dir, sys.stdin.read() if args.plan == "-" else None)
    except (ValueError, OSError) as exc:
        sys.stderr.write("crew tfplan: %s\n" % exc)
        return 2
    summary = tfplan.summarise(plan)
    if args.json:
        _print_json(summary)
    else:
        sys.stdout.write(tfplan.render(summary))
    return 3 if summary["blockers"] else 0


def cmd_template(args: argparse.Namespace) -> int:
    from . import project
    if not args.name:
        sys.stdout.write("templates: %s\n" % ", ".join(project.template_names()))
        return 0
    text = project.template(args.name)
    if text is None:
        sys.stderr.write("crew template: unknown template %r (have: %s)\n" % (args.name, ", ".join(project.template_names())))
        return 2
    sys.stdout.write(text)
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    from . import project, util
    if args.print_settings or args.print_sandbox_settings:
        _print_json(project.recommended_settings(sandbox=args.print_sandbox_settings))
        return 0
    root = os.path.realpath(args.root) if args.root else util.project_root()
    for action in project.init(root, force=args.force, git_hooks=args.git_hooks, pre_commit=args.pre_commit, ci=args.ci):
        sys.stdout.write("- %s\n" % action)
    sys.stdout.write("next: edit .crew/config.json, then run `crew doctor`\n")
    return 0


def cmd_verify_profile(args: argparse.Namespace) -> int:
    from . import profilecheck
    cfg = _cfg(args)
    names = args.profiles or profilecheck.profiles_to_check(cfg)
    if not names:
        sys.stderr.write("crew verify-profile: no profile given and none configured (cloud.readOnlyProfiles, environments[].awsProfile)\n")
        return 2
    results = [profilecheck.verify(name) for name in names]
    if cfg.exists:
        profilecheck.save(cfg, results)
    if args.json:
        _print_json(results)
    else:
        for result in results:
            sys.stdout.write("[%s] %s\n" % ({"ok": " ok ", "warn": "WARN", "fail": "FAIL"}.get(result["status"], " ?? "), profilecheck.describe(result)))
    return 1 if any(result["status"] == "fail" for result in results) else 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from . import project
    checks = project.doctor(_cfg(args), verify_cloud=args.verify_cloud)
    if args.json:
        _print_json(checks)
    else:
        sys.stdout.write(project.render_doctor(checks) + "\n")
    return 1 if any(check["status"] == "fail" for check in checks) else 0


def cmd_schedule(args: argparse.Namespace) -> int:
    from . import schedule
    cfg = _cfg(args)
    if args.action == "install":
        hours = args.every or float(cfg.get("safeguards", "intervalHours", default=24) or 24)
        lines = schedule.install(cfg.root, hours, cloud=args.cloud)
    elif args.action == "uninstall":
        lines = schedule.uninstall(cfg.root)
    else:
        lines = schedule.status(cfg.root)
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    from . import schedule, util
    return schedule.monitor(os.path.realpath(args.root) if args.root else util.project_root(), once=args.once)


def cmd_audit(args: argparse.Namespace) -> int:
    from . import audit, scan
    cfg = _cfg(args)
    try:
        target = audit.resolve_target(cfg, args.env or "", args.profile or "", args.region or [])
    except ValueError as exc:
        sys.stderr.write("crew audit: %s\n" % exc)
        return 2
    problem = audit.check_profile_allowed(cfg, target["profile"], force=args.force_profile)
    if problem:
        sys.stderr.write("crew audit: %s\n" % problem)
        return 2
    result = audit.run_audit(target["profile"], target["regions"], max_buckets=args.max_buckets)
    if not result.get("identity"):
        sys.stderr.write("crew audit: %s\n" % "; ".join(result.get("skipped") or ["could not start"]))
        return 2
    report = audit.build_report(cfg, target["label"], result)
    path = None if args.no_write else audit.write_report(cfg, report)
    if args.json:
        _print_json(report)
    else:
        counts = report["counts"]
        from .secrets import SEVERITIES
        summary = ", ".join("%d %s" % (counts[s], s) for s in reversed(SEVERITIES) if counts.get(s)) or "no findings"
        sys.stdout.write("crew audit %s: %s (account %s as %s)\n" % (report["label"], summary, report["identity"].get("account"), report["identity"].get("arn")))
        sys.stdout.write("examined: %s\n" % (", ".join("%s %s" % (v, k.replace("_", " ")) for k, v in sorted(report["inventory"].items())) or "nothing"))
        for finding in report["findings"][:30]:
            sys.stdout.write("  [%-8s] %-8s %s - %s  (%s)\n" % (finding["severity"], finding["area"], finding["resource"], finding["title"], finding["fingerprint"]))
        if len(report["findings"]) > 30:
            sys.stdout.write("  … %d more in the report\n" % (len(report["findings"]) - 30))
        for item in report["skipped"]:
            sys.stdout.write("  not checked: %s\n" % item)
        if target.get("kube_context"):
            sys.stdout.write("kube context for this environment: %s (cluster checks are done by the sentinel, read-only)\n" % target["kube_context"])
        if path:
            sys.stdout.write("report: %s\n" % os.path.relpath(path, cfg.root))
    threshold = cfg.get("safeguards", "failOn", default="high")
    return 1 if scan.fails(report, threshold) else 0


def cmd_classify(args: argparse.Namespace) -> int:
    """Explain what the guard would decide for a command - for debugging rules."""
    from . import guard
    cfg = _cfg(args)
    event = {"tool_name": "Bash", "tool_input": {"command": args.command}, "cwd": os.getcwd()}
    if args.persona and args.persona != "main":
        event["agent_type"] = "crew:" + args.persona
    decision = guard.evaluate(event, cfg)
    sys.stdout.write("%s\n" % ("no opinion (normal permission flow)" if decision is None else "%s [%s]\n%s" % (decision.action, decision.rule, decision.reason)))
    return 0


# ------------------------------------------------------------------ parser ---

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="crew", description="Guardrails and workflow runtime for the crew Claude Code plugin.")
    parser.add_argument("--version", action="version", version="crew " + __version__)
    sub = parser.add_subparsers(dest="command")

    def add(name: str, handler: Any, help_text: str) -> argparse.ArgumentParser:
        child = sub.add_parser(name, help=help_text)
        child.set_defaults(handler=handler)
        child.add_argument("--root", help="project root (default: the current project)")
        return child

    p = add("hook", cmd_hook, "run a Claude Code hook handler (reads the payload on stdin)")
    p.add_argument("event")

    p = add("scan", cmd_scan, "run the safeguard scan")
    p.add_argument("--quick", action="store_true", help="built-in rules only (no external tools, no cloud)")
    p.add_argument("--staged", action="store_true", help="only staged content (pre-commit)")
    p.add_argument("--changed", action="store_true", help="only files changed on this branch")
    p.add_argument("--cloud", action="store_true", help="add live read-only AWS posture checks")
    p.add_argument("--strict", action="store_true", help="ignore inline allow markers (use in CI and schedules)")
    p.add_argument("--no-external", action="store_true", help="skip gitleaks/trivy/checkov even when installed")
    p.add_argument("--no-write", action="store_true", help="do not write report files")
    p.add_argument("--report-dir", help="write reports here instead of the project's reports directory")
    p.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info"))
    p.add_argument("--if-stale", action="store_true", help="do nothing unless the last scan is older than the interval")
    p.add_argument("--notify", action="store_true", help="desktop notification when there are new findings")
    p.add_argument("--json", action="store_true")
    p.add_argument("--quiet", action="store_true")

    p = add("baseline", cmd_baseline, "list, accept or un-accept findings (accepting is a human decision)")
    p.add_argument("action", choices=("list", "add", "remove"))
    p.add_argument("fingerprint", nargs="?")
    p.add_argument("--reason")
    p.add_argument("--expires")
    p.add_argument("--by")
    p.add_argument("--json", action="store_true")

    p = add("ticket", cmd_ticket, "fetch and normalise a Jira or GitHub ticket")
    p.add_argument("reference")
    p.add_argument("--save", action="store_true", help="write ticket.md into the work item directory")
    p.add_argument("--json", action="store_true")

    p = add("status", cmd_status, "show the phase and next step of work items")
    p.add_argument("key", nargs="?")
    p.add_argument("--json", action="store_true")

    p = add("approve", cmd_approve, "record human approval of a design (human gate)")
    p.add_argument("key", nargs="?")
    p.add_argument("--note")
    p.add_argument("--by")

    p = add("verdict", cmd_verdict, "record the reviewer's verdict, bound to the reviewed change")
    p.add_argument("key")
    p.add_argument("verdict", choices=("approve", "changes_requested", "blocked"))
    p.add_argument("--round", type=int, required=True)
    p.add_argument("--summary")

    p = add("gate-check", cmd_gate_check, "exit 0 when a gate is satisfied")
    p.add_argument("gate", choices=("design", "review"))
    p.add_argument("key", nargs="?")

    p = add("gates", cmd_gates, "run every quality gate this stack supports on the branch's changes")
    p.add_argument("--with-plan", action="store_true", help="also run terraform plan for configured roots")
    p.add_argument("--only", help="comma-separated gate names")
    p.add_argument("--json", action="store_true")

    p = add("tfplan", cmd_tfplan, "summarise a terraform plan by address (never prints values)")
    p.add_argument("plan", help="plan file, plan JSON file, or - for JSON on stdin")
    p.add_argument("--dir", help="terraform working directory")
    p.add_argument("--json", action="store_true")

    p = add("template", cmd_template, "print a work-item template")
    p.add_argument("name", nargs="?")

    p = add("init", cmd_init, "set up crew in this project")
    p.add_argument("--force", action="store_true")
    p.add_argument("--git-hooks", action="store_true", help="install a pre-commit secret scan")
    p.add_argument("--pre-commit", action="store_true", help="write a .pre-commit-config.yaml")
    p.add_argument("--ci", action="store_true", help="add the scheduled GitHub Actions safeguard workflow")
    p.add_argument("--print-settings", action="store_true", help="print recommended .claude/settings.json entries and exit")
    p.add_argument("--print-sandbox-settings", action="store_true", help="print optional sandbox hardening settings and exit")

    p = add("doctor", cmd_doctor, "check tools, credentials and guardrail coverage")
    p.add_argument("--verify-cloud", action="store_true", help="also re-verify that the read-only profiles are read-only")
    p.add_argument("--json", action="store_true")

    p = add("verify-profile", cmd_verify_profile, "prove a cloud profile is read-only by simulating what its role may do")
    p.add_argument("profiles", nargs="*", help="profiles to check (default: every profile the project treats as read-only)")
    p.add_argument("--json", action="store_true")

    p = add("schedule", cmd_schedule, "manage the scheduled scan for this project")
    p.add_argument("action", choices=("install", "uninstall", "status"))
    p.add_argument("--every", type=float, help="hours between scans")
    p.add_argument("--cloud", action="store_true")

    p = add("audit", cmd_audit, "read-only security audit of a live AWS environment: identity, network, storage, logging")
    p.add_argument("--env", help="environment name from .crew/config.json")
    p.add_argument("--profile", help="AWS profile to audit with (must be on the read-only list when one is configured)")
    p.add_argument("--region", action="append", help="region to audit (repeatable)")
    p.add_argument("--max-buckets", type=int, default=60)
    p.add_argument("--force-profile", action="store_true", help="allow a profile that is not on the read-only list (human only)")
    p.add_argument("--no-write", action="store_true")
    p.add_argument("--json", action="store_true")

    p = add("monitor", cmd_monitor, "session monitor: scan when stale and print new findings")
    p.add_argument("--once", action="store_true")

    p = add("classify", cmd_classify, "explain the guard's decision for a shell command")
    p.add_argument("command")
    p.add_argument("--persona", choices=("main", "architect", "engineer", "reviewer", "sentinel"), default="main")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "handler", None):
        parser.print_help()
        return 0
    try:
        return int(args.handler(args) or 0)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130
