"""Optional live AWS posture checks: exposed environments and leaked roles.

Read-only by construction - every call is a describe/get/list that returns
configuration, never data or secret values. Run it with a read-only profile.
Each check is isolated: a permission error or a missing service is reported as
"skipped" and never aborts the scan.
"""

from __future__ import annotations

import base64
import csv
import io
import json
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import util
from .rules_iac import SENSITIVE_PORTS

Finding = Dict[str, Any]
Runner = Callable[[List[str]], Tuple[int, str, str]]


def _f(rule: str, severity: str, title: str, anchor: str, evidence: str, remediation: str) -> Finding:
    return {"rule": rule, "severity": severity, "title": title, "line": 0, "anchor": anchor,
            "evidence": evidence, "remediation": remediation}


class Aws(object):
    def __init__(self, profile: str = "", runner: Optional[Runner] = None):
        self.profile = profile
        self.runner = runner or (lambda cmd: util.run(cmd, timeout=60))
        self.skipped: List[str] = []
        self.last_error = ""

    def call(self, args: List[str], region: str = "", quiet: Tuple[str, ...] = ()) -> Optional[Any]:
        """Run one read-only AWS CLI call. `quiet` lists error markers that mean
        "this thing does not exist" rather than "the check could not run"."""
        cmd = ["aws"] + args + ["--output", "json", "--no-cli-pager"]
        if self.profile:
            cmd += ["--profile", self.profile]
        if region:
            cmd += ["--region", region]
        rc, out, err = self.runner(cmd)
        self.last_error = ""
        if rc != 0:
            reason = (err.strip().splitlines() or ["exit %d" % rc])[-1]
            self.last_error = reason
            if not any(marker in reason for marker in quiet):
                self.skipped.append("%s: %s" % (" ".join(args[:2]), util.truncate(reason, 140)))
            return None
        try:
            return json.loads(out) if out.strip() else {}
        except ValueError:
            self.skipped.append("%s: unreadable output" % " ".join(args[:2]))
            return None


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _wildcard_principal(statement: Dict[str, Any]) -> bool:
    principal = statement.get("Principal")
    if principal == "*":
        return True
    return isinstance(principal, dict) and "*" in _as_list(principal.get("AWS"))


def check_account(aws: Aws) -> List[Finding]:
    out: List[Finding] = []
    identity = aws.call(["sts", "get-caller-identity"]) or {}
    account = str(identity.get("Account") or "")

    # S3 account-level public access block
    if account:
        block = aws.call(["s3control", "get-public-access-block", "--account-id", account])
        config = (block or {}).get("PublicAccessBlockConfiguration") or {}
        off = [key for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if not config.get(key)]
        if block is None or off:
            out.append(_f("aws-s3-account-public-access", "medium", "Account-level S3 public access block is not fully enabled", "s3control/" + account,
                          "disabled: %s" % (", ".join(off) or "not configured"),
                          "Enable all four account-level settings unless a bucket is public by documented design."))

    # Publicly readable buckets
    buckets = (aws.call(["s3api", "list-buckets"]) or {}).get("Buckets") or []
    for bucket in buckets[:200]:
        name = bucket.get("Name")
        status = aws.call(["s3api", "get-bucket-policy-status", "--bucket", name])
        if status and (status.get("PolicyStatus") or {}).get("IsPublic"):
            out.append(_f("aws-s3-public-bucket", "high", "S3 bucket policy makes the bucket public", "s3/" + str(name), "PolicyStatus.IsPublic = true",
                          "Remove the public statement or serve the content through CloudFront with origin access control."))
    aws.skipped = [s for s in aws.skipped if "get-bucket-policy-status" not in s]  # no policy is the normal case

    # IAM credential report: root keys, MFA, stale access keys
    aws.call(["iam", "generate-credential-report"])
    report = aws.call(["iam", "get-credential-report"])
    if report and report.get("Content"):
        try:
            rows = list(csv.DictReader(io.StringIO(base64.b64decode(report["Content"]).decode("utf-8", "replace"))))
        except (ValueError, TypeError):
            rows = []
        for row in rows:
            user = row.get("user", "")
            if user == "<root_account>":
                if row.get("access_key_1_active") == "true" or row.get("access_key_2_active") == "true":
                    out.append(_f("aws-root-access-key", "critical", "The root account has an active access key", "iam/root", "root access key active",
                                  "Delete root access keys; use roles and SSO."))
                if row.get("mfa_active") != "true":
                    out.append(_f("aws-root-no-mfa", "critical", "The root account has no MFA", "iam/root", "mfa_active = false", "Enable MFA on the root account."))
                continue
            if row.get("password_enabled") == "true" and row.get("mfa_active") != "true":
                out.append(_f("aws-user-no-mfa", "high", "IAM user has a console password without MFA", "iam/user/" + user, "password_enabled, mfa_active = false",
                              "Enforce MFA or move the person to SSO."))
            for slot in ("1", "2"):
                rotated = row.get("access_key_%s_last_rotated" % slot, "")
                if row.get("access_key_%s_active" % slot) == "true" and rotated[:4].isdigit():
                    age = _age_days(rotated)
                    if age is not None and age > 90:
                        out.append(_f("aws-stale-access-key", "medium", "IAM user access key is older than 90 days", "iam/user/%s/key%s" % (user, slot),
                                      "last rotated %d days ago" % age, "Replace long-lived keys with roles; otherwise rotate now."))

    # Roles anyone can assume, and CI roles any repository can assume
    roles = (aws.call(["iam", "list-roles", "--max-items", "1000"]) or {}).get("Roles") or []
    for role in roles:
        document = role.get("AssumeRolePolicyDocument") or {}
        name = str(role.get("RoleName"))
        for statement in _as_list(document.get("Statement")):
            if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
                continue
            conditions = json.dumps(statement.get("Condition") or {})
            if _wildcard_principal(statement):
                out.append(_f("aws-role-assumable-by-anyone", "medium" if statement.get("Condition") else "critical",
                              "IAM role trusts every AWS principal", "iam/role/" + name, 'Principal "*"%s' % (" with conditions" if statement.get("Condition") else ""),
                              "Name the trusted accounts or roles in the trust policy."))
            federated = " ".join(str(v) for v in _as_list((statement.get("Principal") or {}).get("Federated") if isinstance(statement.get("Principal"), dict) else None))
            if "token.actions.githubusercontent.com" in federated:
                if "token.actions.githubusercontent.com:sub" not in conditions:
                    out.append(_f("aws-oidc-role-without-subject", "high", "GitHub OIDC role can be assumed from any repository", "iam/role/" + name,
                                  "no :sub condition", "Pin the :sub claim to the repository and branch or environment."))
                elif '"repo:' in conditions and '/*' in conditions.split('"repo:', 1)[1].split('"', 1)[0].split(":", 1)[0]:
                    out.append(_f("aws-oidc-role-wildcard-subject", "medium", "GitHub OIDC role trusts every repository in the organisation", "iam/role/" + name,
                                  "wildcard repository in :sub", "Pin the :sub claim to the specific repository."))

    # IAM Access Analyzer external-access findings
    analyzers = (aws.call(["accessanalyzer", "list-analyzers", "--type", "ACCOUNT"]) or {}).get("analyzers")
    if analyzers:
        active = aws.call(["accessanalyzer", "list-findings", "--analyzer-arn", analyzers[0].get("arn"),
                           "--filter", json.dumps({"status": {"eq": ["ACTIVE"]}}), "--max-results", "100"]) or {}
        for item in active.get("findings") or []:
            public = bool(item.get("isPublic"))
            out.append(_f("aws-access-analyzer", "high" if public else "medium",
                          "Access Analyzer: %s is shared %s" % (item.get("resourceType"), "publicly" if public else "outside the account"),
                          "accessanalyzer/" + str(item.get("id")), str(item.get("resource")),
                          "Review the resource policy; archive the finding only if the access is intended."))
    elif analyzers is not None:
        out.append(_f("aws-no-access-analyzer", "low", "IAM Access Analyzer is not enabled in this region", "accessanalyzer", "no ACCOUNT analyzer",
                      "Create an account analyzer in every active region (CIS)."))
    return out


def check_region(aws: Aws, region: str) -> List[Finding]:
    out: List[Finding] = []
    groups = (aws.call(["ec2", "describe-security-groups"], region) or {}).get("SecurityGroups") or []
    for group in groups:
        for permission in group.get("IpPermissions") or []:
            world = [r for r in permission.get("IpRanges") or [] if r.get("CidrIp") == "0.0.0.0/0"] + \
                    [r for r in permission.get("Ipv6Ranges") or [] if r.get("CidrIpv6") == "::/0"]
            if not world:
                continue
            low, high, protocol = permission.get("FromPort"), permission.get("ToPort"), str(permission.get("IpProtocol"))
            if protocol == "-1" or low is None:
                exposed = "all ports"
            else:
                ports = sorted(p for p in SENSITIVE_PORTS if int(low) <= p <= int(high))
                if not ports:
                    continue
                exposed = "port %s" % ", ".join(str(p) for p in ports[:4])
            out.append(_f("aws-sg-open-to-world", "high", "Security group allows %s from the internet" % exposed,
                          "ec2/%s/%s" % (region, group.get("GroupId")), "%s (%s)" % (group.get("GroupName"), exposed),
                          "Restrict the source CIDR in Terraform; do not patch it by hand."))
    for database in (aws.call(["rds", "describe-db-instances"], region) or {}).get("DBInstances") or []:
        if database.get("PubliclyAccessible"):
            out.append(_f("aws-rds-public", "high", "RDS instance is publicly accessible", "rds/%s/%s" % (region, database.get("DBInstanceIdentifier")),
                          "PubliclyAccessible = true", "Set publicly_accessible = false and use private networking."))
        if database.get("StorageEncrypted") is False:
            out.append(_f("aws-rds-unencrypted", "medium", "RDS instance storage is not encrypted", "rds/%s/%s" % (region, database.get("DBInstanceIdentifier")),
                          "StorageEncrypted = false", "Encrypt via snapshot copy and restore."))
    for kind, args, key, ident in (
            ("EBS snapshot", ["ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all"], "Snapshots", "SnapshotId"),
            ("AMI", ["ec2", "describe-images", "--owners", "self", "--filters", "Name=is-public,Values=true"], "Images", "ImageId"),
            ("RDS snapshot", ["rds", "describe-db-snapshots", "--snapshot-type", "public", "--include-public"], "DBSnapshots", "DBSnapshotIdentifier")):
        for item in ((aws.call(args, region) or {}).get(key) or [])[:50]:
            out.append(_f("aws-public-snapshot", "high", "%s is shared publicly" % kind, "%s/%s" % (region, item.get(ident)), "public %s" % kind,
                          "Make it private; assume the data in it has been copied."))
    encryption = aws.call(["ec2", "get-ebs-encryption-by-default"], region)
    if encryption is not None and not encryption.get("EbsEncryptionByDefault"):
        out.append(_f("aws-ebs-default-encryption-off", "low", "EBS encryption by default is off", "ec2/%s/ebs-default" % region, "EbsEncryptionByDefault = false",
                      "Enable EBS encryption by default (CIS)."))
    for name in ((aws.call(["eks", "list-clusters"], region) or {}).get("clusters") or [])[:30]:
        vpc = (((aws.call(["eks", "describe-cluster", "--name", name, "--query", "cluster.resourcesVpcConfig"], region)) or {}))
        if vpc.get("endpointPublicAccess") and "0.0.0.0/0" in (vpc.get("publicAccessCidrs") or ["0.0.0.0/0"]):
            out.append(_f("aws-eks-public-endpoint", "medium", "EKS API endpoint is reachable from the whole internet", "eks/%s/%s" % (region, name),
                          "endpointPublicAccess with 0.0.0.0/0", "Restrict public_access_cidrs or disable the public endpoint."))
    for trail in (aws.call(["cloudtrail", "describe-trails"], region) or {}).get("trailList") or []:
        if trail.get("HomeRegion") == region and not trail.get("LogFileValidationEnabled"):
            out.append(_f("aws-cloudtrail-no-validation", "medium", "CloudTrail log file validation is disabled", "cloudtrail/%s/%s" % (region, trail.get("Name")),
                          "LogFileValidationEnabled = false", "Enable log file validation (CIS)."))
    return out


def _age_days(timestamp: str) -> Optional[int]:
    import datetime
    try:
        then = datetime.datetime.strptime(timestamp[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    return (datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - then).days


def run(profile: str = "", regions: Optional[List[str]] = None, runner: Optional[Runner] = None) -> Tuple[List[Finding], List[str]]:
    """Return (findings, skipped-check notes)."""
    aws = Aws(profile, runner)
    if runner is None and not util.which("aws"):
        return [], ["aws CLI is not installed"]
    if aws.call(["sts", "get-caller-identity"]) is None:
        return [], ["no usable AWS credentials (%s)" % "; ".join(aws.skipped[-1:])]
    aws.skipped = []
    findings = check_account(aws)
    if not regions:
        rc, out, _ = (runner or (lambda cmd: util.run(cmd, timeout=15)))(["aws", "configure", "get", "region"] + (["--profile", profile] if profile else []))
        regions = [out.strip()] if rc == 0 and out.strip() else []
    if not regions:
        aws.skipped.append("regional checks: no region configured (set safeguards.liveCloudRegions)")
    for region in regions or []:
        findings.extend(check_region(aws, region))
    return findings, sorted(set(aws.skipped))
