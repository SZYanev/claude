"""Work items: the file-based handoff contract between personas.

    <workDir>/<KEY>/
        ticket.md            intake snapshot                      (orchestrator)
        discovery.md         current-state evidence               (architect)
        design.md            design + diagrams                    (architect)
        plan.md              implementation plan                  (architect)
        adr/                 ticket-scoped decision records       (architect)
        approval.json        human approval, bound to plan+design (crew approve)
        implementation.md    engineer's log + deviations          (engineer)
        gates/latest.json    quality gate evidence                (crew gates)
        review/round-N.md    review reports                       (reviewer)
        review/verdict.json  verdict, bound to the code reviewed  (crew verdict)
        pr.md / pr.json      PR body draft / created PR           (engineer)

The phase is derived from these files instead of being stored, so it cannot
drift from reality. Approvals are bound to content hashes: editing the plan
after approval, or the code after review, invalidates them.

These files are tamper-evident, not tamper-proof - anything that can write to
the working tree can forge them. The enforceable gates are the pull request,
branch protection and CI.
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from . import util
from .config import Config

KEY_PATTERN = re.compile(r"(?<![A-Za-z0-9])([A-Z][A-Z0-9]{1,14}-\d{1,7})(?![A-Za-z0-9])")
GH_KEY_PATTERN = re.compile(r"(?i)(?<![A-Za-z0-9])gh-(\d{1,7})(?![A-Za-z0-9])")
VERDICTS = ("approve", "changes_requested", "blocked")
DESIGN_FILES = ("design.md", "plan.md")


def normalize_key(reference: str) -> Optional[str]:
    """Canonical work-item key for a ticket reference, e.g. PROJ-12 or GH-34."""
    reference = (reference or "").strip()
    match = KEY_PATTERN.search(reference.upper() if re.match(r"^[a-z][a-z0-9]+-\d+$", reference) else reference)
    if match:
        return match.group(1)
    match = GH_KEY_PATTERN.search(reference)
    if match:
        return "GH-%s" % match.group(1)
    match = re.search(r"(?:#|/issues/|/pull/)(\d{1,7})\b", reference) or re.match(r"^(\d{1,7})$", reference)
    return "GH-%s" % match.group(1) if match else None


def key_from_branch(branch: Optional[str]) -> Optional[str]:
    if not branch:
        return None
    match = KEY_PATTERN.search(branch) or KEY_PATTERN.search(branch.upper())
    if match:
        return match.group(1)
    match = GH_KEY_PATTERN.search(branch)
    return "GH-%s" % match.group(1) if match else None


def item_dir(cfg: Config, key: str) -> str:
    return os.path.join(cfg.abspath("workDir"), key)


def list_keys(cfg: Config) -> List[str]:
    base = cfg.abspath("workDir")
    try:
        return sorted(name for name in os.listdir(base) if os.path.isdir(os.path.join(base, name)) and not name.startswith("."))
    except OSError:
        return []


def _design_hashes(cfg: Config, key: str) -> Dict[str, Optional[str]]:
    return dict((name, util.sha256_file(os.path.join(item_dir(cfg, key), name))) for name in DESIGN_FILES)


def code_fingerprint(cfg: Config) -> Tuple[Optional[str], Dict[str, Any]]:
    """Hash of everything this branch changes outside the work directory.

    Committing review artifacts must not invalidate the review, so the work
    directory is excluded; any other change - committed or not - changes the hash.
    """
    root = cfg.root
    work = cfg.path("workDir")
    exclude = ":(exclude)%s" % work
    base_branch = util.default_branch(root, cfg.get("git", "defaultBranch", default=""))
    base = util.merge_base(root, base_branch)
    info: Dict[str, Any] = {"base": base, "base_branch": base_branch, "head": util.git(["rev-parse", "HEAD"], cwd=root)}
    if info["head"] is None:
        return None, info
    digest = hashlib.sha256()
    rc, diff, _ = util.run(["git", "diff", "--no-ext-diff", "--no-color", "--binary", base or "HEAD", "--", ".", exclude],
                           cwd=root, timeout=120)
    if rc != 0:
        return None, info
    digest.update(diff.encode("utf-8", "replace"))
    untracked = util.git(["ls-files", "--others", "--exclude-standard", "--", ".", exclude], cwd=root) or ""
    names = sorted(line for line in untracked.splitlines() if line)
    for name in names:
        digest.update(("\0%s\0%s" % (name, util.sha256_file(os.path.join(root, name)) or "")).encode("utf-8", "replace"))
    dirty = util.git(["status", "--porcelain", "--", ".", exclude], cwd=root) or ""
    info["dirty"] = [line for line in dirty.splitlines() if line]
    return digest.hexdigest(), info


def approve(cfg: Config, key: str, approver: str, note: str = "") -> Dict[str, Any]:
    hashes = _design_hashes(cfg, key)
    missing = [name for name, value in hashes.items() if value is None]
    if missing:
        raise ValueError("cannot approve %s: missing %s" % (key, ", ".join(missing)))
    record = {"key": key, "approved_at": util.now_iso(), "approver": approver, "note": note, "hashes": hashes}
    util.write_json(os.path.join(item_dir(cfg, key), "approval.json"), record)
    return record


def design_approved(cfg: Config, key: str) -> Tuple[bool, str]:
    record = util.read_json(os.path.join(item_dir(cfg, key), "approval.json"))
    if not isinstance(record, dict):
        return False, "the design for %s has not been approved by a human yet" % key
    current = _design_hashes(cfg, key)
    changed = [name for name in DESIGN_FILES if current.get(name) != (record.get("hashes") or {}).get(name)]
    if changed:
        return False, "%s changed after approval (%s); it needs to be approved again" % (", ".join(changed), record.get("approved_at"))
    return True, "approved by %s at %s" % (record.get("approver"), record.get("approved_at"))


def record_verdict(cfg: Config, key: str, verdict: str, round_no: int, summary: str = "") -> Dict[str, Any]:
    if verdict not in VERDICTS:
        raise ValueError("verdict must be one of: %s" % ", ".join(VERDICTS))
    fingerprint, info = code_fingerprint(cfg)
    record = {
        "key": key, "verdict": verdict, "round": round_no, "summary": summary, "at": util.now_iso(),
        "fingerprint": fingerprint, "head": info.get("head"), "base": info.get("base"),
        "branch": util.current_branch(cfg.root), "uncommitted": info.get("dirty", []),
    }
    util.write_json(os.path.join(item_dir(cfg, key), "review", "verdict.json"), record)
    return record


def review_approved(cfg: Config, key: str) -> Tuple[bool, str]:
    record = util.read_json(os.path.join(item_dir(cfg, key), "review", "verdict.json"))
    if not isinstance(record, dict):
        return False, "no review verdict recorded for %s" % key
    if record.get("verdict") != "approve":
        return False, "the latest review verdict for %s is %s (round %s)" % (key, record.get("verdict"), record.get("round"))
    fingerprint, info = code_fingerprint(cfg)
    if fingerprint is None or fingerprint != record.get("fingerprint"):
        return False, "the code changed after the review approved it (round %s); it needs to be reviewed again" % record.get("round")
    if info.get("dirty"):
        return False, "there are uncommitted changes outside the work directory; commit them and have them reviewed"
    return True, "review round %s approved this exact change" % record.get("round")


def status(cfg: Config, key: str) -> Dict[str, Any]:
    """Derive the phase of a work item from the artifacts that exist."""
    directory = item_dir(cfg, key)
    has = lambda *parts: os.path.exists(os.path.join(directory, *parts))  # noqa: E731
    out: Dict[str, Any] = {"key": key, "dir": os.path.relpath(directory, cfg.root), "artifacts": sorted(
        name for name in ("ticket.md", "discovery.md", "design.md", "plan.md", "approval.json", "implementation.md",
                          "gates/latest.json", "review/verdict.json", "pr.md", "pr.json") if has(*name.split("/")))}
    if not os.path.isdir(directory):
        out.update(phase="new", next="run /crew:design %s" % key)
        return out
    if not (has("design.md") and has("plan.md")):
        out.update(phase="design", next="architect: finish design.md and plan.md")
        return out
    approved, why = design_approved(cfg, key)
    out["design_approval"] = why
    if not approved:
        out.update(phase="awaiting-design-approval", next="human: review design.md and plan.md, then `crew approve %s`" % key)
        return out
    pr = util.read_json(os.path.join(directory, "pr.json"))
    if isinstance(pr, dict) and pr.get("url"):
        out.update(phase="pr-open", pr=pr.get("url"), next="human: review and merge the pull request")
        return out
    verdict = util.read_json(os.path.join(directory, "review", "verdict.json"))
    if isinstance(verdict, dict):
        out["review"] = {"verdict": verdict.get("verdict"), "round": verdict.get("round"), "at": verdict.get("at")}
        if verdict.get("verdict") == "approve":
            ok, why = review_approved(cfg, key)
            out["review"]["current"] = ok
            out.update(phase="ready-for-pr" if ok else "review-stale", next=("run /crew:pr %s" % key) if ok else why)
            return out
        if verdict.get("verdict") == "blocked":
            out.update(phase="blocked", next="human: resolve the blocker in review/round-%s.md" % verdict.get("round"))
            return out
        max_rounds = int(cfg.get("review", "maxRounds", default=3))
        over = int(verdict.get("round") or 0) >= max_rounds
        out.update(phase="changes-requested",
                   next="human: review round limit reached - decide how to proceed" if over
                   else "engineer: address review/round-%s.md, then re-run the review" % verdict.get("round"))
        return out
    if has("implementation.md"):
        out.update(phase="implementing", next="engineer: finish, then run /crew:review %s" % key)
        return out
    out.update(phase="ready-to-implement", next="run /crew:implement %s" % key)
    return out
