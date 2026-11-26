"""Prove that a "read-only" cloud profile really is read-only.

A profile name on a list is a claim. This asks the provider: it resolves the
profile to its role and runs IAM policy simulation for a set of mutating,
secret-reading, shell-opening and data-reading actions. Nothing is attempted
for real - simulation evaluates policies without calling the services.

Verdicts:
    ok       none of the probed actions is allowed
    warn     only data-plane reads are allowed (objects, records, logs)
    fail     something can be changed, a secret can be read, or a shell opened
    unknown  the check could not run (no session, or simulation is not permitted)

Limits, stated in every result: simulation evaluates identity policies and
permission boundaries. Organisation SCPs and resource policies are not part of
it, so `ok` means "the role's own policies grant none of this".
"""

from __future__ import annotations

import calendar
import os
import re
import time
from typing import Any, Dict, List, Mapping, Optional

from . import util
from .cloudcheck import Aws, Runner
from .config import Config

MUTATING = (
    "ec2:RunInstances", "ec2:TerminateInstances", "ec2:AuthorizeSecurityGroupIngress", "ec2:ModifyInstanceAttribute",
    "s3:PutObject", "s3:DeleteObject", "s3:DeleteBucket", "s3:PutBucketPolicy", "iam:CreateUser", "iam:CreateAccessKey",
    "iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:PassRole", "sts:AssumeRole",
    "rds:DeleteDBInstance", "rds:ModifyDBInstance", "lambda:UpdateFunctionCode", "lambda:InvokeFunction",
    "ecs:UpdateService", "eks:UpdateClusterConfig", "cloudformation:DeleteStack", "kms:ScheduleKeyDeletion",
    "secretsmanager:PutSecretValue", "dynamodb:DeleteTable", "route53:ChangeResourceRecordSets",
)
SECRETS = ("secretsmanager:GetSecretValue", "ssm:GetParameter", "kms:Decrypt", "ecr:GetAuthorizationToken")
SHELLS = ("ssm:StartSession", "ssm:SendCommand", "ecs:ExecuteCommand")
DATA = ("s3:GetObject", "dynamodb:Scan", "dynamodb:GetItem", "logs:GetLogEvents", "sqs:ReceiveMessage")
CACHE_NAME = "profile-check.json"
STALE_DAYS = 7
CAVEAT = "identity policies and permission boundaries only - organisation SCPs and resource policies are not simulated"
_PRIVILEGED_NAME = re.compile(r"(?i)admin|power|root|owner|full|write|deploy|terraform-apply|breakglass")


def _role_arn(aws: Aws, identity_arn: str) -> Optional[str]:
    """The IAM role behind a caller identity, with its path; None for users, root and federated users."""
    match = re.match(r"^arn:(aws[a-z-]*):sts::(\d+):assumed-role/([^/]+)/", identity_arn)
    if match:
        partition, account, name = match.groups()
        found = aws.call(["iam", "get-role", "--role-name", name, "--query", "Role.Arn"])
        return found if isinstance(found, str) and found else "arn:%s:iam::%s:role/%s" % (partition, account, name)
    return identity_arn if ":role/" in identity_arn else None


def verify(profile: str, runner: Optional[Runner] = None) -> Dict[str, Any]:
    """Simulate what the profile's role may do. Read-only: three describe/simulate calls."""
    result: Dict[str, Any] = {"profile": profile, "status": "unknown", "checked_at": util.now_iso(), "identity": "",
                              "allowed": {"mutating": [], "secrets": [], "shells": [], "data": []}, "note": "", "caveat": CAVEAT}
    aws = Aws(profile, runner)
    if runner is None and not util.which("aws"):
        result["note"] = "the aws CLI is not installed"
        return result
    identity = aws.call(["sts", "get-caller-identity"])
    if not isinstance(identity, dict) or not identity.get("Arn"):
        result["note"] = "no usable session for this profile (%s) - log in and run the check again" % util.truncate(aws.last_error or "no identity", 120)
        return result
    arn = str(identity["Arn"])
    result["identity"] = arn
    role = _role_arn(aws, arn)
    if role is None:
        result.update(status="fail", note="the profile resolves to %s, not to a role - use a dedicated read-only role"
                      % ("the root account" if arn.endswith(":root") else "an IAM or federated user"))
        return result
    result["role"] = role
    actions = list(MUTATING + SECRETS + SHELLS + DATA)
    evaluated = aws.call(["iam", "simulate-principal-policy", "--policy-source-arn", role, "--action-names"] + actions
                         + ["--query", "EvaluationResults[].[EvalActionName,EvalDecision]"])
    if not isinstance(evaluated, list):
        result["note"] = ("could not simulate the role's permissions (%s). Grant iam:SimulatePrincipalPolicy to the role "
                          "(the SecurityAudit managed policy includes it), or verify it by hand" % util.truncate(aws.last_error or "no result", 120))
        return result
    allowed = set(str(row[0]) for row in evaluated if isinstance(row, list) and len(row) == 2 and str(row[1]).lower() == "allowed")
    for group, names in (("mutating", MUTATING), ("secrets", SECRETS), ("shells", SHELLS), ("data", DATA)):
        result["allowed"][group] = [name for name in names if name in allowed]
    if len(evaluated) < len(actions):
        result["note"] = "only %d of %d actions were evaluated" % (len(evaluated), len(actions))
    if result["allowed"]["mutating"] or result["allowed"]["secrets"] or result["allowed"]["shells"]:
        result["status"] = "fail"
    elif result["allowed"]["data"]:
        result["status"] = "warn"
    else:
        result["status"] = "ok"
    return result


def describe(result: Mapping[str, Any]) -> str:
    """One line a person can act on."""
    allowed = result.get("allowed") or {}
    profile, status = result.get("profile"), result.get("status")
    if status == "ok":
        return "%s: read-only confirmed for %s (%d actions simulated; %s)" % (
            profile, result.get("role") or result.get("identity"), len(MUTATING + SECRETS + SHELLS + DATA), CAVEAT)
    if status == "warn":
        return "%s: no changes or secrets possible, but it can read data: %s" % (profile, ", ".join(allowed.get("data", [])))
    if status == "fail":
        parts = []
        for label, group in (("can change", "mutating"), ("can read secrets", "secrets"), ("can open shells", "shells")):
            if allowed.get(group):
                shown = allowed[group][:6]
                parts.append("%s: %s%s" % (label, ", ".join(shown), " (+%d more)" % (len(allowed[group]) - 6) if len(allowed[group]) > 6 else ""))
        return "%s: NOT read-only - %s" % (profile, "; ".join(parts) or result.get("note", ""))
    return "%s: not verified - %s" % (profile, result.get("note") or "unknown reason")


def profiles_to_check(cfg: Config) -> List[str]:
    """Every profile the project treats as read-only."""
    names = list(cfg.get("cloud", "readOnlyProfiles", default=[]))
    live = cfg.get("safeguards", "liveCloudProfile", default="")
    if live:
        names.append(live)
    for environment in cfg.get("environments", default=[]):
        if isinstance(environment, dict) and environment.get("awsProfile"):
            names.append(str(environment["awsProfile"]))
    seen, ordered = set(), []
    for name in names:
        if name and name not in seen:
            seen.add(name)
            ordered.append(str(name))
    return ordered


def cache_path(cfg: Config) -> str:
    return os.path.join(cfg.abspath("reportsDir"), CACHE_NAME)


def load_cache(cfg: Config) -> Dict[str, Any]:
    data = util.read_json(cache_path(cfg), {})
    return data if isinstance(data, dict) else {}


def save(cfg: Config, results: List[Dict[str, Any]]) -> None:
    cache = load_cache(cfg)
    for result in results:
        cache[str(result["profile"])] = result
    util.ensure_private_dir(cfg.abspath("reportsDir"))
    util.write_json(cache_path(cfg), cache)


def cached_failure(cfg: Config, profile: str) -> Optional[str]:
    """Why a profile is known not to be read-only, from the last verification."""
    entry = load_cache(cfg).get(profile)
    if isinstance(entry, dict) and entry.get("status") == "fail":
        return describe(entry)
    return None


def age_days(entry: Mapping[str, Any]) -> Optional[float]:
    try:
        then = calendar.timegm(time.strptime(str(entry.get("checked_at")), "%Y-%m-%dT%H:%M:%SZ"))
    except (ValueError, TypeError):
        return None
    return max(0.0, (time.time() - then) / 86400.0)


def ambient_credentials(cfg: Config, env: Optional[Mapping[str, str]] = None) -> List[str]:
    """Warnings about cloud credentials exported in the environment the session runs in.

    Whatever is exported there is what a command gets when it names no profile,
    so a privileged identity in the environment undoes the read-only setup.
    Reports names only - never a value.
    """
    env = os.environ if env is None else env
    allowed = cfg.get("cloud", "readOnlyProfiles", default=[])
    profile = env.get("AWS_PROFILE") or env.get("AWS_DEFAULT_PROFILE") or ""
    out: List[str] = []
    if env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"):
        kind = "temporary" if env.get("AWS_SESSION_TOKEN") else "long-lived"
        if not (profile and profile in allowed):
            out.append("%s AWS access keys are exported in this shell%s. Any command that names no profile uses them. "
                       "Start Claude Code from a shell without exported credentials."
                       % (kind.capitalize(), (" (profile %s)" % profile) if profile else ""))
    elif profile:
        if allowed and profile not in allowed:
            out.append("AWS_PROFILE is set to %s, which is not on this project's read-only list (%s). Commands that name no "
                       "profile will use it." % (profile, ", ".join(allowed)))
        elif not allowed and _PRIVILEGED_NAME.search(profile):
            out.append("AWS_PROFILE is set to %s, which looks privileged, and this project has no read-only profiles configured." % profile)
    return out
