"""Read-only security audit of a live AWS environment (`crew audit`).

Goes deeper than the posture checks in the interval scan: every role, policy,
security group, bucket and network path in scope is examined, and the report
says how much was looked at so "no findings" can be told apart from "not checked".

Areas: identity (roles, trust, permissions), network (security groups, ports,
ACLs, public addresses, load balancers, flow logs), storage (bucket access),
logging and detection.

Every call is a describe/get/list of configuration. Nothing is changed, and no
object contents, secret values or log events are read. A test asserts this.
"""

from __future__ import annotations

import datetime
import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from . import cloudcheck, scan, secrets, util
from .cloudcheck import Aws, Finding, Runner, _as_list, _f
from .config import Config
from .rules_iac import SENSITIVE_PORTS, WEB_PORTS

ADMIN_POLICIES = ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess")
PUBLIC_GROUPS = ("http://acs.amazonaws.com/groups/global/AllUsers", "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")
WEAK_TLS = ("ELBSecurityPolicy-2015-05", "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS-1-0-2015-04", "ELBSecurityPolicy-TLS-1-1-2017-01")
UNUSED_ROLE_DAYS = 180
_NOT_THERE = ("NoSuch", "NotFound", "does not exist", "ResourceNotFoundException")
_AREA = {
    "aws-s3": "storage", "aws-public-snapshot": "storage", "aws-ebs": "storage", "aws-rds": "storage",
    "aws-root": "identity", "aws-user": "identity", "aws-stale": "identity", "aws-role": "identity", "aws-oidc": "identity",
    "aws-access-analyzer": "identity", "aws-no-access-analyzer": "identity", "aws-policy": "identity", "aws-iam": "identity",
    "aws-sg": "network", "aws-eks": "network", "aws-nacl": "network", "aws-instance": "network", "aws-lb": "network",
    "aws-vpc": "network", "aws-cloudtrail": "logging", "aws-no-cloudtrail": "logging", "aws-guardduty": "logging",
}
AREAS = ("identity", "network", "storage", "logging")


def area_of(rule: str) -> str:
    for prefix, area in sorted(_AREA.items(), key=lambda item: -len(item[0])):
        if rule.startswith(prefix):
            return area
    return "other"


def _statements(document: Any) -> List[Dict[str, Any]]:
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError:
            return []
    if not isinstance(document, dict):
        return []
    return [s for s in _as_list(document.get("Statement")) if isinstance(s, dict)]


def _wildcard_grants(document: Any) -> List[str]:
    """Human-readable over-permissive grants in an identity policy."""
    out = []
    for statement in _statements(document):
        if statement.get("Effect") != "Allow" or "NotAction" in statement and "Action" not in statement:
            continue
        actions = [str(a) for a in _as_list(statement.get("Action"))]
        resources = [str(r) for r in _as_list(statement.get("Resource"))]
        if "*" not in resources:
            continue
        if any(action in ("*", "*:*") for action in actions):
            out.append("every action on every resource")
        elif any(action.lower() == "iam:*" for action in actions):
            out.append("iam:* on every resource")
        elif any(action.lower() == "iam:passrole" for action in actions) and not statement.get("Condition"):
            out.append("iam:PassRole on every role")
        elif any(action.lower() in ("sts:assumerole", "sts:*") for action in actions):
            out.append("sts:AssumeRole on every role")
    return out


def _external_accounts(statement: Dict[str, Any], own_account: str) -> List[str]:
    principal = statement.get("Principal")
    if not isinstance(principal, dict):
        return []
    accounts = set()
    for arn in _as_list(principal.get("AWS")):
        text = str(arn)
        account = text.split(":")[4] if text.startswith("arn:") and len(text.split(":")) > 4 else (text if text.isdigit() and len(text) == 12 else "")
        if account and account != own_account:
            accounts.add(account)
    return sorted(accounts)


def _days_since(timestamp: Any) -> Optional[int]:
    try:
        then = datetime.datetime.strptime(str(timestamp)[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    return (datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) - then).days


# --------------------------------------------------------------- identity ---

def check_identity(aws: Aws, account: str, inventory: Dict[str, int]) -> List[Finding]:
    out: List[Finding] = []
    details = aws.call(["iam", "get-account-authorization-details"])
    if details is None:
        return out
    roles = details.get("RoleDetailList") or []
    users = details.get("UserDetailList") or []
    policies = details.get("Policies") or []
    inventory.update(roles=len(roles), users=len(users), customer_policies=len(policies))

    for policy in policies:
        document = next((v.get("Document") for v in policy.get("PolicyVersionList") or [] if v.get("IsDefaultVersion")), None)
        for grant in _wildcard_grants(document):
            attached = int(policy.get("AttachmentCount") or 0)
            out.append(_f("aws-policy-wildcard", "high" if attached else "medium",
                          "Customer-managed policy allows %s" % grant, "iam/policy/" + str(policy.get("PolicyName")),
                          "attached to %d principal(s)" % attached,
                          "Replace the wildcard with the specific actions and resource ARNs the workload uses; IAM Access Analyzer can generate a policy from activity."))

    for role in roles:
        name, path = str(role.get("RoleName")), str(role.get("Path") or "/")
        managed_by_aws = path.startswith(("/aws-service-role/", "/aws-reserved/", "/service-role/"))
        attached = [str(p.get("PolicyName")) for p in role.get("AttachedManagedPolicies") or []]
        broad = [p for p in attached if p in ADMIN_POLICIES]
        if broad and not path.startswith("/aws-reserved/"):
            out.append(_f("aws-role-admin", "medium", "Role has %s" % ", ".join(broad), "iam/role/" + name, "attached managed policy",
                          "Confirm this role needs administrator-level access; scope it down or restrict who can assume it."))
        for inline in role.get("RolePolicyList") or []:
            for grant in _wildcard_grants(inline.get("PolicyDocument")):
                out.append(_f("aws-role-wildcard-inline", "high", "Role inline policy allows %s" % grant, "iam/role/%s/%s" % (name, inline.get("PolicyName")),
                              "inline policy %s" % inline.get("PolicyName"), "Scope the inline policy to specific actions and resources."))
        for statement in _statements(role.get("AssumeRolePolicyDocument")):
            if statement.get("Effect") != "Allow":
                continue
            conditional = bool(statement.get("Condition"))
            if cloudcheck._wildcard_principal(statement):
                out.append(_f("aws-role-assumable-by-anyone", "medium" if conditional else "critical", "IAM role trusts every AWS principal",
                              "iam/role/" + name, 'Principal "*"%s' % (" with conditions" if conditional else ""),
                              "Name the trusted accounts or roles in the trust policy."))
            external = _external_accounts(statement, account)
            if external and not managed_by_aws:
                out.append(_f("aws-role-cross-account", "low" if conditional else "medium", "Role can be assumed from another AWS account",
                              "iam/role/%s/%s" % (name, ",".join(external)),
                              "trusts account %s%s" % (", ".join(external), " (with conditions)" if conditional else " without an ExternalId or other condition"),
                              "Confirm each external account is expected; require an ExternalId or organisation condition for third parties."))
        last_used = (role.get("RoleLastUsed") or {}).get("LastUsedDate")
        age = _days_since(last_used) if last_used else _days_since(role.get("CreateDate"))
        if not managed_by_aws and age is not None and age > UNUSED_ROLE_DAYS:
            out.append(_f("aws-role-unused", "low", "Role has not been used for more than %d days" % UNUSED_ROLE_DAYS, "iam/role/unused/" + name,
                          "last used %s" % (str(last_used)[:10] if last_used else "never (created %d days ago)" % age),
                          "Remove unused roles; every dormant role is standing access."))

    for user in users:
        name = str(user.get("UserName"))
        attached = [str(p.get("PolicyName")) for p in user.get("AttachedManagedPolicies") or []]
        broad = [p for p in attached if p in ADMIN_POLICIES]
        inline = [g for item in user.get("UserPolicyList") or [] for g in _wildcard_grants(item.get("PolicyDocument"))]
        if broad or inline:
            out.append(_f("aws-user-admin", "high", "IAM user holds administrator-level permissions directly", "iam/user/admin/" + name,
                          ", ".join(broad + inline), "Move people to SSO roles and workloads to roles; remove direct administrator access from users."))

    policy = aws.call(["iam", "get-account-password-policy"], quiet=_NOT_THERE)
    if policy is None and any(marker in aws.last_error for marker in _NOT_THERE):
        out.append(_f("aws-iam-no-password-policy", "low", "No account password policy is set", "iam/password-policy", "NoSuchEntity",
                      "Set a password policy (length 14+, reuse prevention) or remove console passwords in favour of SSO."))
    return out


# ---------------------------------------------------------------- storage ---

def check_buckets(aws: Aws, account_block_on: bool, inventory: Dict[str, int], limit: int) -> List[Finding]:
    out: List[Finding] = []
    buckets = [str(b.get("Name")) for b in (aws.call(["s3api", "list-buckets"]) or {}).get("Buckets") or []]
    inventory["buckets"] = len(buckets)
    inventory["buckets_examined"] = min(len(buckets), limit)
    for name in buckets[:limit]:
        if not account_block_on:
            block = aws.call(["s3api", "get-public-access-block", "--bucket", name], quiet=_NOT_THERE)
            config = (block or {}).get("PublicAccessBlockConfiguration") or {}
            off = [key for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if not config.get(key)]
            if off and (block is not None or any(m in aws.last_error for m in _NOT_THERE)):
                out.append(_f("aws-s3-bucket-public-access-block", "medium", "Bucket public access block is not fully enabled", "s3/pab/" + name,
                              "disabled: %s" % ", ".join(off), "Enable all four settings unless the bucket is public by documented design."))
        acl = aws.call(["s3api", "get-bucket-acl", "--bucket", name])
        public = sorted(set(str(g.get("Permission")) for g in (acl or {}).get("Grants") or []
                            if (g.get("Grantee") or {}).get("URI") in PUBLIC_GROUPS))
        if public:
            out.append(_f("aws-s3-public-acl", "high", "Bucket ACL grants access to everyone", "s3/acl/" + name, "public grants: %s" % ", ".join(public),
                          "Remove the public grants and disable ACLs (BucketOwnerEnforced)."))
        policy = aws.call(["s3api", "get-bucket-policy", "--bucket", name, "--query", "Policy"], quiet=_NOT_THERE)
        statements = _statements(policy)
        for statement in statements:
            if statement.get("Effect") == "Allow" and cloudcheck._wildcard_principal(statement):
                conditional = bool(statement.get("Condition"))
                actions = ", ".join(str(a) for a in _as_list(statement.get("Action"))[:4])
                out.append(_f("aws-s3-policy-wildcard-principal", "medium" if conditional else "high",
                              "Bucket policy allows any principal%s" % (" (limited by conditions)" if conditional else ""),
                              "s3/policy/%s/%s" % (name, statement.get("Sid") or actions), "actions: %s" % actions,
                              "Name the principals, or serve public content through a CDN with origin access control."))
        enforces_tls = any(s.get("Effect") == "Deny" and "aws:SecureTransport" in json.dumps(s.get("Condition") or {}) for s in statements)
        if not enforces_tls:
            out.append(_f("aws-s3-no-tls-enforcement", "low", "Bucket policy does not deny requests without TLS", "s3/tls/" + name,
                          "no Deny on aws:SecureTransport = false", "Add a Deny statement for aws:SecureTransport false (CIS)."))
    return out


# ---------------------------------------------------------------- network ---

def _port_label(low: Any, high: Any, protocol: str) -> Tuple[str, List[int]]:
    if protocol == "-1" or low is None:
        return "all ports", list(SENSITIVE_PORTS)[:1]
    low, high = int(low), int(high)
    sensitive = sorted(p for p in SENSITIVE_PORTS if low <= p <= high)
    return ("port %d" % low if low == high else "ports %d-%d" % (low, high)), sensitive


def check_network(aws: Aws, region: str, inventory: Dict[str, int]) -> List[Finding]:
    out: List[Finding] = []
    groups = (aws.call(["ec2", "describe-security-groups"], region) or {}).get("SecurityGroups") or []
    inventory["security_groups"] = inventory.get("security_groups", 0) + len(groups)
    for group in groups:
        group_id, name = str(group.get("GroupId")), str(group.get("GroupName"))
        if name == "default" and (group.get("IpPermissions") or group.get("IpPermissionsEgress")):
            out.append(_f("aws-sg-default-has-rules", "low", "Default security group carries rules", "ec2/%s/%s/default" % (region, group_id),
                          "%d ingress, %d egress rule(s)" % (len(group.get("IpPermissions") or []), len(group.get("IpPermissionsEgress") or [])),
                          "Remove all rules from default security groups (CIS) and use purpose-built groups."))
        for permission in group.get("IpPermissions") or []:
            world = [r for r in permission.get("IpRanges") or [] if r.get("CidrIp") == "0.0.0.0/0"] + \
                    [r for r in permission.get("Ipv6Ranges") or [] if r.get("CidrIpv6") == "::/0"]
            if not world:
                continue
            label, sensitive = _port_label(permission.get("FromPort"), permission.get("ToPort"), str(permission.get("IpProtocol")))
            if sensitive:
                continue  # reported as aws-sg-open-to-world by the posture check
            low, high = permission.get("FromPort"), permission.get("ToPort")
            if low == high and low in WEB_PORTS:
                continue
            out.append(_f("aws-sg-open-port", "medium", "Security group allows %s from the internet" % label,
                          "ec2/%s/%s/%s" % (region, group_id, label), "%s (%s)" % (name, label),
                          "Confirm this port is meant to be public; otherwise restrict the source in code."))

    for acl in (aws.call(["ec2", "describe-network-acls"], region) or {}).get("NetworkAcls") or []:
        for entry in acl.get("Entries") or []:
            if entry.get("Egress") or entry.get("RuleAction") != "allow" or entry.get("CidrBlock") != "0.0.0.0/0":
                continue
            ports = entry.get("PortRange") or {}
            low, high = ports.get("From"), ports.get("To")
            admin = [p for p in (22, 3389) if low is None or int(low) <= p <= int(high)]
            if admin and not acl.get("IsDefault"):
                out.append(_f("aws-nacl-admin-ports", "low", "Network ACL allows remote-administration ports from the internet",
                              "ec2/%s/%s/%s" % (region, acl.get("NetworkAclId"), entry.get("RuleNumber")),
                              "rule %s allows %s" % (entry.get("RuleNumber"), ", ".join(str(p) for p in admin)),
                              "Tighten the rule if these subnets do not need inbound administration from the internet. NACLs are stateless - do not add blanket denies that break return traffic."))

    reservations = (aws.call(["ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=running",
                              "--query", "Reservations[].Instances[].{id:InstanceId,ip:PublicIpAddress,imds:MetadataOptions.HttpTokens,name:Tags[?Key==`Name`]|[0].Value}"],
                             region) or [])
    inventory["instances"] = inventory.get("instances", 0) + len(reservations)
    for instance in reservations:
        if not isinstance(instance, dict):
            continue
        label = "%s (%s)" % (instance.get("id"), instance.get("name") or "unnamed")
        if instance.get("ip"):
            out.append(_f("aws-instance-public-ip", "low", "Instance has a public IP address", "ec2/%s/%s/public-ip" % (region, instance.get("id")), label,
                          "Place workloads in private subnets behind a load balancer unless a public address is required."))
        if instance.get("imds") == "optional":
            out.append(_f("aws-instance-imdsv1", "medium", "Instance allows instance metadata service v1", "ec2/%s/%s/imds" % (region, instance.get("id")), label,
                          'Require IMDSv2 (http_tokens = "required").'))

    balancers = (aws.call(["elbv2", "describe-load-balancers"], region) or {}).get("LoadBalancers") or []
    inventory["load_balancers"] = inventory.get("load_balancers", 0) + len(balancers)
    for balancer in balancers[:40]:
        if balancer.get("Scheme") != "internet-facing":
            continue
        name = str(balancer.get("LoadBalancerName"))
        for listener in (aws.call(["elbv2", "describe-listeners", "--load-balancer-arn", str(balancer.get("LoadBalancerArn"))], region) or {}).get("Listeners") or []:
            protocol, port = str(listener.get("Protocol")), listener.get("Port")
            redirects = any(action.get("Type") == "redirect" for action in listener.get("DefaultActions") or [])
            if protocol == "HTTP" and not redirects:
                out.append(_f("aws-lb-plain-http", "medium", "Internet-facing load balancer serves plain HTTP", "elbv2/%s/%s/%s" % (region, name, port),
                              "listener %s/%s without a redirect" % (protocol, port), "Redirect HTTP to HTTPS."))
            if listener.get("SslPolicy") in WEAK_TLS:
                out.append(_f("aws-lb-weak-tls", "low", "Load balancer listener allows outdated TLS versions", "elbv2/%s/%s/%s/tls" % (region, name, port),
                              str(listener.get("SslPolicy")), "Use a TLS 1.2+ security policy."))

    vpcs = [str(v.get("VpcId")) for v in (aws.call(["ec2", "describe-vpcs"], region) or {}).get("Vpcs") or []]
    inventory["vpcs"] = inventory.get("vpcs", 0) + len(vpcs)
    logged = set(str(f.get("ResourceId")) for f in (aws.call(["ec2", "describe-flow-logs"], region) or {}).get("FlowLogs") or [])
    for vpc in vpcs:
        if vpc not in logged:
            out.append(_f("aws-vpc-no-flow-logs", "low", "VPC has no flow logs", "ec2/%s/%s/flow-logs" % (region, vpc), vpc,
                          "Enable VPC flow logs (at least rejected traffic) with a retention period (CIS)."))
    return out


def check_logging(aws: Aws, region: str) -> List[Finding]:
    out: List[Finding] = []
    trails = aws.call(["cloudtrail", "describe-trails"], region)
    if trails is not None and not (trails.get("trailList") or []):
        out.append(_f("aws-no-cloudtrail", "high", "No CloudTrail trail is configured", "cloudtrail/%s" % region, "describe-trails returned none",
                      "Create a multi-region trail with log file validation and a protected bucket."))
    detectors = aws.call(["guardduty", "list-detectors"], region)
    if detectors is not None and not (detectors.get("DetectorIds") or []):
        out.append(_f("aws-guardduty-off", "low", "GuardDuty is not enabled in this region", "guardduty/%s" % region, "no detector",
                      "Enable GuardDuty in every active region."))
    return out


# -------------------------------------------------------------------- run ---

def run_audit(profile: str = "", regions: Optional[List[str]] = None, runner: Optional[Runner] = None,
              max_buckets: int = 60) -> Dict[str, Any]:
    """Audit one account. Returns identity, findings, inventory and skipped checks."""
    aws = Aws(profile, runner)
    started = util.now_iso()
    result: Dict[str, Any] = {"started_at": started, "profile": profile, "regions": list(regions or []), "identity": {},
                              "findings": [], "inventory": {}, "skipped": []}
    if runner is None and not util.which("aws"):
        result["skipped"] = ["aws CLI is not installed"]
        return result
    identity = aws.call(["sts", "get-caller-identity"])
    if identity is None:
        result["skipped"] = ["no usable AWS credentials (%s)" % aws.last_error]
        return result
    aws.skipped = []
    account = str(identity.get("Account") or "")
    result["identity"] = {"account": account, "arn": identity.get("Arn")}
    inventory: Dict[str, int] = {}
    findings: List[Finding] = []

    findings.extend(cloudcheck.check_account(aws))
    account_block_on = not any(f["rule"] == "aws-s3-account-public-access" for f in findings)
    findings.extend(check_identity(aws, account, inventory))
    findings.extend(check_buckets(aws, account_block_on, inventory, max_buckets))
    if not regions:
        rc, out, _ = (runner or (lambda cmd: util.run(cmd, timeout=15)))(["aws", "configure", "get", "region"] + (["--profile", profile] if profile else []))
        regions = [out.strip()] if rc == 0 and out.strip() else []
        result["regions"] = regions
    if not regions:
        aws.skipped.append("network and logging checks: no region given (use --region or configure the environment's region)")
    for region in regions:
        findings.extend(cloudcheck.check_region(aws, region))
        findings.extend(check_network(aws, region, inventory))
        findings.extend(check_logging(aws, region))

    seen, unique = set(), []
    for finding in findings:
        key = (finding["rule"], finding["anchor"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(dict(finding, area=area_of(finding["rule"])))
    result.update(findings=unique, inventory=inventory, skipped=sorted(set(aws.skipped)), finished_at=util.now_iso())
    return result


def build_report(cfg: Config, label: str, result: Dict[str, Any]) -> Dict[str, Any]:
    """Normalise, apply the baseline and order the findings."""
    accepted_map = scan.load_baseline(cfg)
    active, accepted = [], []
    for raw in result.get("findings") or []:
        finding = scan._finding("cloud", raw, "", "aws")
        finding["area"] = raw.get("area", "other")
        finding["resource"] = raw.get("anchor", "")
        entry = accepted_map.get(finding["fingerprint"])
        if entry and not scan._expired(entry):
            accepted.append(dict(finding, accepted=entry))
        else:
            active.append(finding)
    order = dict((sev, index) for index, sev in enumerate(reversed(secrets.SEVERITIES)))
    active.sort(key=lambda f: (order.get(f["severity"], 9), f["area"], f["resource"]))
    counts = dict((sev, sum(1 for f in active if f["severity"] == sev)) for sev in secrets.SEVERITIES)
    return {
        "id": "audit-%s-%s" % (label, time.strftime("%Y%m%d-%H%M%S")), "label": label, "kind": "environment-audit",
        "started_at": result.get("started_at"), "finished_at": result.get("finished_at") or util.now_iso(),
        "identity": result.get("identity"), "profile": result.get("profile"), "regions": result.get("regions"),
        "inventory": result.get("inventory"), "skipped": result.get("skipped"), "counts": counts,
        "findings": active, "accepted": accepted,
    }


def render_markdown(report: Dict[str, Any]) -> str:
    counts = report.get("counts") or {}
    identity = report.get("identity") or {}
    inventory = report.get("inventory") or {}
    lines = [
        "# Environment security audit: %s" % report.get("label"),
        "",
        "- Account `%s`, audited as `%s`" % (identity.get("account", "?"), identity.get("arn", "?")),
        "- Regions: %s" % (", ".join(report.get("regions") or []) or "none - network and logging checks did not run"),
        "- Finished %s" % report.get("finished_at"),
        "- Findings: " + (", ".join("**%d %s**" % (counts[s], s) for s in reversed(secrets.SEVERITIES) if counts.get(s)) or "none"),
        "- Examined: " + (", ".join("%s %s" % (value, key.replace("_", " ")) for key, value in sorted(inventory.items())) or "nothing"),
        "",
        "Read-only: configuration and metadata only. No data, secret values or log events were read, and nothing was changed.",
    ]
    for area in AREAS + ("other",):
        found = [f for f in report.get("findings") or [] if f.get("area") == area]
        if not found:
            continue
        lines += ["", "## %s" % area.capitalize(), "", "| Severity | Finding | Resource | Evidence | Fingerprint |", "|---|---|---|---|---|"]
        for finding in found:
            lines.append("| %s | %s | `%s` | %s | `%s` |" % (
                finding["severity"], finding["title"], finding["resource"], str(finding.get("evidence", "")).replace("|", "\\|"), finding["fingerprint"]))
        fixes = []
        for finding in found:
            line = "- **%s**: %s" % (finding["title"], finding.get("remediation", ""))
            if finding.get("remediation") and line not in fixes:
                fixes.append(line)
        lines += ["", "How to fix:", ""] + fixes
    if report.get("accepted"):
        lines += ["", "## Accepted (baseline)", ""] + ["- %s - `%s`: %s (until %s)" % (
            f["title"], f["resource"], f["accepted"].get("reason"), f["accepted"].get("expires")) for f in report["accepted"]]
    if report.get("skipped"):
        lines += ["", "## Not checked", "", "These checks could not run, so they are neither passing nor failing:", ""] + ["- %s" % item for item in report["skipped"]]
    lines += ["", "Fix findings in infrastructure code and ship them through a pull request - never by hand in the console. "
              "Accepting a finding is a human decision: `crew baseline add <fingerprint> --reason … --expires YYYY-MM-DD`.", ""]
    return "\n".join(lines)


def write_report(cfg: Config, report: Dict[str, Any]) -> str:
    reports = cfg.abspath("reportsDir")
    util.ensure_private_dir(reports)
    base = os.path.join(reports, "audit-%s" % report["label"])
    util.write_json(base + ".json", report)
    with open(base + ".md", "w", encoding="utf-8") as handle:
        handle.write(render_markdown(report))
    return base + ".md"


def resolve_target(cfg: Config, env: str = "", profile: str = "", regions: Optional[List[str]] = None) -> Dict[str, Any]:
    """Work out label, profile and regions from an environment name or explicit options."""
    target = {"label": env or profile or "default", "profile": profile, "regions": list(regions or []), "kube_context": ""}
    if env:
        match = next((e for e in cfg.get("environments", default=[]) if isinstance(e, dict) and str(e.get("name")) == env), None)
        if match is None:
            known = ", ".join(str(e.get("name")) for e in cfg.get("environments", default=[]) if isinstance(e, dict)) or "none configured"
            raise ValueError("unknown environment %r (configured: %s)" % (env, known))
        target["profile"] = profile or str(match.get("awsProfile") or "")
        target["regions"] = target["regions"] or ([str(match["region"])] if match.get("region") else [])
        target["kube_context"] = str(match.get("kubeContext") or "")
    target["profile"] = target["profile"] or str(cfg.get("safeguards", "liveCloudProfile", default="") or "")
    target["regions"] = target["regions"] or list(cfg.get("safeguards", "liveCloudRegions", default=[]))
    return target


def check_profile_allowed(cfg: Config, profile: str, force: bool = False) -> Optional[str]:
    """An audit must run with a read-only identity when the project has named some."""
    allowed = cfg.get("cloud", "readOnlyProfiles", default=[])
    if not allowed or force:
        return None
    if not profile:
        return "this project lists read-only profiles (%s); pass --profile or --env so the audit does not run with whatever credentials are active" % ", ".join(allowed)
    if profile not in allowed:
        return "profile %s is not on this project's read-only list (%s)" % (profile, ", ".join(allowed))
    return None
