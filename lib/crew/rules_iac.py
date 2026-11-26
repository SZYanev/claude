"""Built-in static exposure rules for Terraform, Kubernetes manifests and Dockerfiles.

Dependency-free and deliberately narrow: each rule targets a misconfiguration
that exposes an environment, leaks a role or weakens data protection. Deeper
coverage comes from trivy/checkov when they are installed; these rules
guarantee a floor when they are not.

Every rule yields dicts: rule, severity, title, line, anchor, evidence, remediation.
`anchor` (usually the resource address) keeps fingerprints stable across edits.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

Finding = Dict[str, Any]

SENSITIVE_PORTS = frozenset((
    21, 22, 23, 25, 135, 139, 445, 1433, 1521, 2375, 2376, 2379, 2380, 3306, 3389, 4444, 5432, 5601, 5900,
    5984, 6379, 6443, 7001, 8020, 9042, 9092, 9200, 9300, 10250, 11211, 15672, 27017, 27018, 50070,
))
WEB_PORTS = frozenset((80, 443))
_WORLD = re.compile(r'"(0\.0\.0\.0/0|::/0)"')


def _f(rule: str, severity: str, title: str, line: int, anchor: str, evidence: str, remediation: str) -> Finding:
    return {"rule": rule, "severity": severity, "title": title, "line": line, "anchor": anchor,
            "evidence": evidence, "remediation": remediation}


# ------------------------------------------------------------ HCL parsing ---

def _skip_string(text: str, i: int) -> int:
    i += 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i + 1
        if ch in "$%" and text[i + 1:i + 2] == "{":
            i = _skip_interpolation(text, i + 2)
            continue
        if ch == "\n":
            return i  # unterminated on this line: recover
        i += 1
    return n


def _skip_interpolation(text: str, i: int) -> int:
    depth, n = 1, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i = _skip_string(text, i)
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


_HEREDOC = re.compile(r"<<[-~]?\"?(\w+)\"?[^\n]*\n")


def match_brace(text: str, i: int) -> int:
    """Index of the `}` closing the `{` at i (strings, comments, heredocs skipped), or -1."""
    depth, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i = _skip_string(text, i)
            continue
        if ch == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if ch == "<" and text.startswith("<<", i):
            match = _HEREDOC.match(text, i)
            if match:
                end = re.compile(r"^[ \t]*%s[ \t]*$" % re.escape(match.group(1)), re.M).search(text, match.end())
                i = n if end is None else end.end()
                continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


_BLOCK = re.compile(r'^[ \t]*(resource|data|provider|module)[ \t]+"([^"]+)"(?:[ \t]+"([^"]+)")?[ \t]*\{', re.M)


def tf_blocks(text: str) -> Iterator[Tuple[str, str, str, str, int]]:
    """Yield (kind, type, name, body, line) for top-level Terraform blocks."""
    position = 0
    while True:
        match = _BLOCK.search(text, position)
        if match is None:
            return
        opening = match.end() - 1
        closing = match_brace(text, opening)
        if closing == -1:
            position = match.end()
            continue
        yield (match.group(1), match.group(2), match.group(3) or "", text[opening + 1:closing],
               text.count("\n", 0, match.start()) + 1)
        position = closing + 1


def sub_blocks(body: str, name: str) -> List[str]:
    out = []
    pattern = re.compile(r'(?m)^[ \t]*(?:dynamic[ \t]+"%s"|%s)[ \t]*\{' % (re.escape(name), re.escape(name)))
    position = 0
    while True:
        match = pattern.search(body, position)
        if match is None:
            return out
        opening = match.end() - 1
        closing = match_brace(body, opening)
        if closing == -1:
            position = match.end()
            continue
        out.append(body[opening + 1:closing])
        position = closing + 1


def attr(body: str, key: str) -> Optional[str]:
    """Raw value of `key = value` at any depth of the block (first match), or None.

    A quoted value is read whole before a trailing comment is looked for: URLs
    contain `//` and `#`.
    """
    match = re.search(r'(?m)^[ \t]*%s[ \t]*=[ \t]*("(?:[^"\\\n]|\\.)*"|.+?)[ \t]*(?:#.*|//.*)?$' % re.escape(key), body)
    return match.group(1).strip() if match else None


def _is(body: str, key: str, value: str) -> bool:
    found = attr(body, key)
    return found is not None and found.strip('"').lower() == value


def _int(value: Optional[str]) -> Optional[int]:
    if value is None:
        return None
    value = value.strip().strip('"')
    return int(value) if re.match(r"^-?\d+$", value) else None


def _strip_comments(body: str) -> str:
    return re.sub(r"(?m)^[ \t]*(#|//).*$", "", body)


# -------------------------------------------------------- Terraform rules ---

def _ingress_severity(block: str) -> Optional[Tuple[str, str]]:
    """(severity, description) for a world-open ingress block, or None."""
    low, high = _int(attr(block, "from_port")), _int(attr(block, "to_port"))
    protocol = (attr(block, "protocol") or attr(block, "ip_protocol") or "").strip('"').lower()
    if protocol in ("-1", "all") or (low == 0 and high in (0, 65535)):
        return "high", "all ports"
    if low is None or high is None:
        return "medium", "ports set by a variable"
    if low > high:
        low, high = high, low
    exposed = sorted(p for p in SENSITIVE_PORTS if low <= p <= high)
    if exposed:
        return "high", "port %s" % ", ".join(str(p) for p in exposed[:4])
    if low == high and low in WEB_PORTS:
        return None  # 80/443 to the world is what a public endpoint does
    return "medium", "port %s" % (low if low == high else "%d-%d" % (low, high))


def _policy_findings(address: str, body: str, line: int) -> List[Finding]:
    out: List[Finding] = []
    text = _strip_comments(body)
    # HCL policy documents
    for statement in sub_blocks(text, "statement"):
        if _is(statement, "effect", "deny"):
            continue
        actions = attr(statement, "actions") or ""
        resources = attr(statement, "resources") or ""
        wide_resource = bool(re.search(r'"\*"', resources))
        if re.search(r'"\*"|"\*:\*"', actions) and wide_resource:
            out.append(_f("iam-wildcard-policy", "high", "IAM policy allows every action on every resource", line, address,
                          'actions = ["*"], resources = ["*"]', "Grant only the actions and resource ARNs the workload needs."))
        elif re.search(r'"iam:\*"', actions) and wide_resource:
            out.append(_f("iam-wildcard-policy", "high", "IAM policy allows iam:* on every resource (privilege escalation)", line, address,
                          'actions = ["iam:*"], resources = ["*"]', "Scope IAM permissions to specific actions and principals."))
        elif re.search(r'"iam:PassRole"', actions) and wide_resource:
            out.append(_f("iam-passrole-wildcard", "medium", "iam:PassRole is allowed for every role", line, address,
                          'iam:PassRole on "*"', "Restrict iam:PassRole to the specific role ARNs and add an iam:PassedToService condition."))
        for principals in sub_blocks(statement, "principals"):
            if re.search(r'identifiers[ \t]*=[ \t]*\[[^\]]*"\*"', principals):
                conditional = bool(sub_blocks(statement, "condition"))
                out.append(_f("iam-wildcard-principal", "medium" if conditional else "high",
                              "Policy trusts any principal" + (" (limited only by conditions)" if conditional else ""), line, address,
                              'principals identifiers = ["*"]', "Name the accounts, roles or services that need access."))
    # JSON policy documents (jsonencode, heredoc or inline string)
    for match in re.finditer(r'"?Statement"?\s*[:=]', text):
        chunk = text[match.end():match.end() + 6000]
        for statement in re.split(r'(?="?Effect"?\s*[:=])', chunk)[1:]:
            if re.match(r'"?Effect"?\s*[:=]\s*"Deny"', statement):
                continue
            wide_action = re.search(r'"?Action"?\s*[:=]\s*(\[\s*)?"(\*|\*:\*|iam:\*)"', statement)
            wide_resource = re.search(r'"?Resource"?\s*[:=]\s*(\[\s*)?"\*"', statement)
            if wide_action and wide_resource:
                out.append(_f("iam-wildcard-policy", "high", "IAM policy allows %s on every resource" % wide_action.group(2), line, address,
                              'Action "%s", Resource "*"' % wide_action.group(2), "Grant only the actions and resource ARNs the workload needs."))
            if re.search(r'"?Principal"?\s*[:=]\s*("\*"|\{\s*"?AWS"?\s*[:=]\s*(\[\s*)?"\*")', statement):
                conditional = bool(re.search(r'"?Condition"?\s*[:=]', statement))
                out.append(_f("iam-wildcard-principal", "medium" if conditional else "high",
                              "Policy trusts any principal" + (" (limited only by conditions)" if conditional else ""), line, address,
                              'Principal "*"', "Name the accounts, roles or services that need access."))
    # GitHub Actions OIDC trust
    if "token.actions.githubusercontent.com" in text and re.search(r"AssumeRoleWithWebIdentity|Federated|federated", text):
        subject = re.search(r'token\.actions\.githubusercontent\.com:sub"?\s*[:=]?\s*[\]\s"]*(?:values\s*=\s*)?\[?\s*"([^"]+)"', text)
        has_subject = "token.actions.githubusercontent.com:sub" in text
        if not has_subject:
            out.append(_f("oidc-trust-without-subject", "high", "GitHub OIDC role can be assumed from any repository", line, address,
                          "trust policy has no token.actions.githubusercontent.com:sub condition",
                          "Add a StringEquals/StringLike condition on :sub that pins the repository and ref or environment."))
        elif subject and re.match(r"^repo:[^/]+/\*", subject.group(1)):
            out.append(_f("oidc-trust-wildcard-subject", "medium", "GitHub OIDC role trusts every repository in the organisation", line, address,
                          ':sub = "%s"' % subject.group(1), "Pin the :sub condition to the specific repository and branch or environment."))
        if has_subject and "token.actions.githubusercontent.com:aud" not in text:
            out.append(_f("oidc-trust-without-audience", "low", "GitHub OIDC trust does not check the audience", line, address,
                          "no token.actions.githubusercontent.com:aud condition", 'Require :aud = "sts.amazonaws.com".'))
    return out


def terraform_findings(text: str) -> List[Finding]:
    out: List[Finding] = []
    for kind, rtype, name, body, line in tf_blocks(text):
        address = "%s.%s" % (rtype, name) if name else rtype
        clean = _strip_comments(body)

        if kind == "provider":
            if re.search(r'(?m)^[ \t]*(secret_key|client_secret|password|token)[ \t]*=[ \t]*"[^"$]{8,}"', clean):
                out.append(_f("provider-static-credentials", "critical", "Provider block contains static credentials", line, "provider." + rtype,
                              "literal credential in provider configuration", "Use environment credentials, SSO or OIDC role assumption; rotate the exposed secret."))
            continue
        if kind == "module":
            continue
        if kind == "data":
            if rtype == "aws_iam_policy_document":
                out.extend(_policy_findings("data." + address, body, line))
            continue

        # --- network exposure
        if rtype in ("aws_security_group", "aws_default_security_group"):
            for block in sub_blocks(clean, "ingress"):
                if _WORLD.search(block):
                    verdict = _ingress_severity(block)
                    if verdict:
                        out.append(_f("sg-open-to-world", verdict[0], "Security group allows %s from the internet" % verdict[1], line, address,
                                      "ingress from 0.0.0.0/0 or ::/0 (%s)" % verdict[1], "Restrict the source to known CIDRs or another security group; use a VPN, SSM or a bastion for admin access."))
            if rtype == "aws_default_security_group" and (sub_blocks(clean, "ingress") or sub_blocks(clean, "egress")):
                out.append(_f("default-sg-has-rules", "medium", "Default security group carries rules", line, address,
                              "ingress/egress on the VPC default security group", "Keep the default security group empty (CIS) and attach purpose-built groups."))
        elif rtype == "aws_security_group_rule" and _is(clean, "type", "ingress") and _WORLD.search(clean):
            verdict = _ingress_severity(clean)
            if verdict:
                out.append(_f("sg-open-to-world", verdict[0], "Security group rule allows %s from the internet" % verdict[1], line, address,
                              "ingress from 0.0.0.0/0 or ::/0 (%s)" % verdict[1], "Restrict the source CIDR."))
        elif rtype == "aws_vpc_security_group_ingress_rule" and re.search(r'cidr_ipv[46][ \t]*=[ \t]*"(0\.0\.0\.0/0|::/0)"', clean):
            verdict = _ingress_severity(clean)
            if verdict:
                out.append(_f("sg-open-to-world", verdict[0], "Security group rule allows %s from the internet" % verdict[1], line, address,
                              "ingress from 0.0.0.0/0 or ::/0 (%s)" % verdict[1], "Restrict the source CIDR."))
        elif rtype == "google_compute_firewall" and re.search(r'source_ranges[ \t]*=[ \t]*\[[^\]]*"0\.0\.0\.0/0"', clean) and not _is(clean, "direction", "egress"):
            ports = re.findall(r'"(\d+)(?:-(\d+))?"', " ".join(sub_blocks(clean, "allow")))
            sensitive = any(int(a) <= p <= int(b or a) for a, b in ports for p in SENSITIVE_PORTS)
            if sensitive or not ports:
                out.append(_f("firewall-open-to-world", "high", "Firewall rule exposes administrative or data ports to the internet", line, address,
                              "source_ranges 0.0.0.0/0", "Restrict source_ranges; use IAP for administrative access."))
        elif rtype == "azurerm_network_security_rule" and _is(clean, "access", "allow") and _is(clean, "direction", "inbound"):
            source = (attr(clean, "source_address_prefix") or "").strip('"').lower()
            port = (attr(clean, "destination_port_range") or "").strip('"')
            if source in ("*", "0.0.0.0/0", "internet", "any") and (port == "*" or (_int(port) in SENSITIVE_PORTS)):
                out.append(_f("nsg-open-to-world", "high", "Network security rule exposes port %s to the internet" % port, line, address,
                              "source %s, port %s" % (source, port), "Restrict the source prefix; use Bastion or a VPN for administrative access."))

        # --- publicly reachable data stores and endpoints
        if rtype in ("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster", "aws_dms_replication_instance", "aws_mq_broker") \
                and _is(clean, "publicly_accessible", "true"):
            out.append(_f("datastore-publicly-accessible", "high", "Data store is reachable from the internet", line, address,
                          "publicly_accessible = true", "Set publicly_accessible = false and reach it through private networking."))
        if rtype in ("aws_db_instance", "aws_rds_cluster"):
            inherits = any(attr(clean, key) for key in ("replicate_source_db", "snapshot_identifier", "global_cluster_identifier", "restore_to_point_in_time"))
            encrypted = attr(clean, "storage_encrypted")
            if (encrypted is None and not inherits) or (encrypted or "").lower() == "false":
                out.append(_f("datastore-unencrypted", "medium", "Database storage is not encrypted at rest", line, address,
                              "storage_encrypted is %s" % ("false" if encrypted else "not set"), "Set storage_encrypted = true with a KMS key."))
            if _is(clean, "backup_retention_period", "0"):
                out.append(_f("datastore-no-backups", "medium", "Automated backups are disabled", line, address,
                              "backup_retention_period = 0", "Keep automated backups (7+ days for production)."))
            if _is(clean, "deletion_protection", "false"):
                out.append(_f("datastore-deletion-protection-off", "low", "Deletion protection is disabled", line, address,
                              "deletion_protection = false", "Enable deletion protection for anything holding real data."))
        if rtype == "aws_s3_bucket_public_access_block":
            off = [key for key in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets") if _is(clean, key, "false")]
            if off:
                out.append(_f("s3-public-access-block-disabled", "high", "S3 public access block is partly disabled", line, address,
                              ", ".join("%s = false" % key for key in off), "Keep all four settings true; serve public content through CloudFront with origin access control."))
        if rtype in ("aws_s3_bucket", "aws_s3_bucket_acl"):
            acl = (attr(clean, "acl") or "").strip('"')
            if acl in ("public-read", "public-read-write", "authenticated-read"):
                out.append(_f("s3-public-acl", "high", "S3 bucket ACL grants public access", line, address,
                              'acl = "%s"' % acl, "Use a private ACL and an explicit, scoped bucket policy or CloudFront."))
        if rtype == "aws_eks_cluster":
            public = attr(clean, "endpoint_public_access")
            cidrs = attr(clean, "public_access_cidrs")
            if (public is None or public.lower() == "true") and (cidrs is None or "0.0.0.0/0" in cidrs):
                out.append(_f("eks-public-endpoint", "medium", "EKS API endpoint is reachable from the whole internet", line, address,
                              "endpoint_public_access with no CIDR restriction", "Disable the public endpoint or restrict public_access_cidrs."))
        if rtype == "aws_lambda_function_url" and _is(clean, "authorization_type", "none"):
            out.append(_f("lambda-url-unauthenticated", "medium", "Lambda function URL accepts unauthenticated requests", line, address,
                          'authorization_type = "NONE"', "Use AWS_IAM authorization or front the function with an authenticated API."))
        if rtype == "aws_lambda_permission" and (attr(clean, "principal") or "").strip('"') == "*":
            out.append(_f("iam-wildcard-principal", "high", "Lambda permission lets any principal invoke the function", line, address,
                          'principal = "*"', "Name the invoking service or account and add source_arn/source_account."))
        if rtype in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding", "google_storage_bucket_access_control") \
                and re.search(r"allUsers|allAuthenticatedUsers", clean):
            out.append(_f("gcs-public-bucket", "high", "Cloud Storage bucket is public", line, address,
                          "allUsers / allAuthenticatedUsers", "Remove public members; serve public content through a CDN with signed access."))

        # --- identity
        if rtype.startswith("aws_iam_") or rtype in (
                "aws_s3_bucket_policy", "aws_sqs_queue_policy", "aws_sns_topic_policy", "aws_kms_key", "aws_ecr_repository_policy",
                "aws_secretsmanager_secret_policy", "aws_sns_topic", "aws_sqs_queue", "aws_opensearch_domain_policy", "aws_glacier_vault"):
            out.extend(_policy_findings(address, body, line))
        if rtype == "aws_iam_access_key":
            out.append(_f("iam-long-lived-access-key", "medium", "Long-lived IAM access key managed in Terraform", line, address,
                          "aws_iam_access_key stores its secret in the state file", "Prefer roles (OIDC, instance/task roles, IAM Roles Anywhere) over user access keys."))
        if re.search(r'policy_arn[ \t]*=[ \t]*"arn:aws[a-z-]*:iam::aws:policy/AdministratorAccess"', clean):
            out.append(_f("iam-administrator-access", "medium", "AdministratorAccess is attached", line, address,
                          "policy_arn = …/AdministratorAccess", "Attach a least-privilege policy; reserve administrator access for break-glass roles."))

        # --- compute hardening and encryption
        if rtype in ("aws_instance", "aws_launch_template"):
            metadata = sub_blocks(clean, "metadata_options")
            if metadata and _is(metadata[0], "http_tokens", "optional"):
                out.append(_f("imdsv1-allowed", "medium", "Instance metadata service v1 is allowed", line, address,
                              'http_tokens = "optional"', 'Require IMDSv2: http_tokens = "required".'))
            elif not metadata:
                out.append(_f("imdsv2-not-enforced", "low", "IMDSv2 is not enforced explicitly", line, address,
                              "no metadata_options block", 'Add metadata_options { http_tokens = "required" }.'))
        if rtype == "aws_ebs_volume" and _is(clean, "encrypted", "false"):
            out.append(_f("volume-unencrypted", "medium", "EBS volume is not encrypted", line, address, "encrypted = false", "Set encrypted = true."))
        if rtype == "aws_efs_file_system" and not _is(clean, "encrypted", "true"):
            out.append(_f("volume-unencrypted", "medium", "EFS file system is not encrypted", line, address, "encrypted is not true", "Set encrypted = true."))
        if rtype == "aws_elasticache_replication_group":
            for key in ("transit_encryption_enabled", "at_rest_encryption_enabled"):
                if _is(clean, key, "false"):
                    out.append(_f("cache-unencrypted", "medium", "ElastiCache encryption is disabled", line, address, "%s = false" % key, "Enable encryption in transit and at rest."))
        if rtype in ("aws_opensearch_domain", "aws_elasticsearch_domain"):
            for block in sub_blocks(clean, "encrypt_at_rest"):
                if _is(block, "enabled", "false"):
                    out.append(_f("search-unencrypted", "medium", "Search domain is not encrypted at rest", line, address, "encrypt_at_rest.enabled = false", "Enable encryption at rest."))
        if rtype == "aws_cloudtrail" and _is(clean, "enable_log_file_validation", "false"):
            out.append(_f("cloudtrail-no-validation", "medium", "CloudTrail log file validation is disabled", line, address,
                          "enable_log_file_validation = false", "Enable log file validation (CIS)."))
        if rtype == "aws_kms_key" and _is(clean, "enable_key_rotation", "false"):
            out.append(_f("kms-rotation-off", "low", "KMS key rotation is disabled", line, address, "enable_key_rotation = false", "Enable annual key rotation."))
    return out


# ------------------------------------------------------- Kubernetes rules ---

_INTERNAL_LB = re.compile(r"load-balancer-internal|load-balancer-scheme[\"']?\s*:\s*[\"']?internal|load-balancer-type[\"']?\s*:\s*[\"']?internal", re.I)
_K8S_LINE_RULES: List[Tuple[str, str, str, "re.Pattern[str]", str]] = [
    ("k8s-privileged", "high", "Container runs privileged", re.compile(r"^\s*privileged:\s*true\b"), "Drop privileged mode; grant specific capabilities only if unavoidable."),
    ("k8s-host-namespace", "medium", "Pod shares a host namespace", re.compile(r"^\s*host(Network|PID|IPC):\s*true\b"), "Avoid host namespaces; they break pod isolation."),
    ("k8s-privilege-escalation", "medium", "Privilege escalation is allowed", re.compile(r"^\s*allowPrivilegeEscalation:\s*true\b"), "Set allowPrivilegeEscalation: false."),
    ("k8s-host-path", "medium", "Pod mounts a host path", re.compile(r"^\s*-?\s*hostPath:\s*$|^\s*-?\s*hostPath:\s*\{"), "Use a PersistentVolumeClaim, ConfigMap or emptyDir instead of hostPath."),
    ("k8s-docker-socket", "high", "Pod mounts the container runtime socket", re.compile(r"/var/run/docker\.sock|/run/containerd/containerd\.sock"), "Never mount the runtime socket; it is root on the node."),
    ("k8s-dangerous-capability", "medium", "Container adds a dangerous capability", re.compile(r"^\s*-\s*[\"']?(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|ALL)[\"']?\s*$"), "Drop ALL capabilities and add back only what is required."),
    ("k8s-run-as-root", "low", "Container runs as root", re.compile(r"^\s*runAsUser:\s*0\s*$|^\s*runAsNonRoot:\s*false\b"), "Run as a non-root user (runAsNonRoot: true)."),
    ("k8s-anonymous-binding", "high", "RBAC binding grants access to anonymous or unauthenticated users", re.compile(r"system:(anonymous|unauthenticated)"), "Bind only named users, groups or service accounts."),
]


def kubernetes_findings(text: str, path: str = "") -> List[Finding]:
    out: List[Finding] = []
    compose = bool(re.search(r"(^|/)(docker-)?compose[^/]*\.ya?ml$", path.replace("\\", "/")))
    if not compose and not (re.search(r"(?m)^\s*kind:\s*\S", text) and re.search(r"(?m)^\s*apiVersion:\s*\S", text)):
        return out
    offset = 0
    for index, document in enumerate(re.split(r"(?m)^---[ \t]*$", text)):
        base_line = text.count("\n", 0, offset) + 1
        offset += len(document) + 4
        kind_match = re.search(r"(?m)^kind:\s*[\"']?(\w+)", document)
        kind = kind_match.group(1) if kind_match else ("compose" if compose else "")
        name_match = re.search(r"(?m)^metadata:\s*\n(?:[ \t]+.*\n)*?[ \t]+name:\s*[\"']?([^\s\"'#]+)", document)
        anchor = "%s/%s" % (kind, name_match.group(1) if name_match else index)
        lines = document.split("\n")
        seen = set()
        for number, raw in enumerate(lines):
            if raw.lstrip().startswith("#"):
                continue
            for rule, severity, title, pattern, fix in _K8S_LINE_RULES:
                if rule in seen or not pattern.search(raw):
                    continue
                seen.add(rule)
                out.append(_f(rule, severity, title, base_line + number, anchor, raw.strip()[:120], fix))
            if compose and re.match(r"^\s*network_mode:\s*[\"']?host", raw) and "compose-host-network" not in seen:
                seen.add("compose-host-network")
                out.append(_f("compose-host-network", "medium", "Service uses the host network", base_line + number, anchor, raw.strip(), "Use a bridge network and publish only the ports you need."))
        if kind == "Secret" and "sops:" not in document and re.search(r"(?m)^(data|stringData):\s*\n[ \t]+\S+:\s*(?!\{\{)\S", document):
            line = base_line + next((i for i, raw in enumerate(lines) if re.match(r"^(data|stringData):", raw)), 0)
            out.append(_f("k8s-secret-in-repo", "high", "Kubernetes Secret manifest with inline values is committed", line, anchor,
                          "kind: Secret with data/stringData", "Use External Secrets, Sealed Secrets or SOPS; base64 is not encryption. Rotate what was committed."))
        if kind == "Service" and re.search(r"(?m)^\s*type:\s*[\"']?LoadBalancer", document) \
                and "loadBalancerSourceRanges" not in document and not _INTERNAL_LB.search(document):
            line = base_line + next((i for i, raw in enumerate(lines) if "LoadBalancer" in raw), 0)
            out.append(_f("k8s-public-loadbalancer", "medium", "LoadBalancer Service is open to the internet", line, anchor,
                          "type: LoadBalancer without loadBalancerSourceRanges or an internal annotation", "Make it internal, restrict loadBalancerSourceRanges, or expose it through an authenticated ingress."))
        if kind in ("ClusterRoleBinding", "RoleBinding") and re.search(r"(?m)^\s*name:\s*[\"']?cluster-admin\b", document):
            line = base_line + next((i for i, raw in enumerate(lines) if "cluster-admin" in raw), 0)
            out.append(_f("k8s-cluster-admin-binding", "medium", "Binding grants cluster-admin", line, anchor,
                          "roleRef cluster-admin", "Bind a narrowly scoped Role instead of cluster-admin."))
        if kind in ("ClusterRole", "Role") and re.search(r"verbs:\s*\[\s*[\"']\*[\"']\s*\]", document) and re.search(r"resources:\s*\[\s*[\"']\*[\"']\s*\]", document):
            out.append(_f("k8s-wildcard-rbac", "medium", "RBAC role allows every verb on every resource", base_line, anchor,
                          'verbs ["*"], resources ["*"]', "List the verbs and resources the workload needs."))
    return out


# ------------------------------------------------------- Dockerfile rules ---

_DOCKER_SECRET = re.compile(r"(?i)^\s*(ENV|ARG)\s+(\w*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)\w*)(?:\s+|=)[\"']?([^\s\"'$][^\s\"']{5,})")


def dockerfile_findings(text: str) -> List[Finding]:
    out: List[Finding] = []
    last_user, user_line, stages = None, 0, set()
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("FROM "):
            parts = line.split()
            image = next((p for p in parts[1:] if not p.startswith("--")), "")
            if len(parts) >= 4 and parts[-2].upper() == "AS":
                stages.add(parts[-1].lower())
            last_user = None
            if image and image.lower() not in stages and image != "scratch" and "$" not in image and "@sha256:" not in image:
                tag = image.rsplit("/", 1)[-1].split(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
                if tag in ("", "latest"):
                    out.append(_f("docker-unpinned-base", "low", "Base image is not pinned to a version", number, "FROM " + image, line[:120],
                                  "Pin a specific tag, ideally with a digest, so builds are reproducible."))
        elif upper.startswith("USER "):
            last_user, user_line = line.split(None, 1)[1].strip(), number
        elif upper.startswith("ADD ") and re.search(r"\bhttps?://", line):
            out.append(_f("docker-add-remote", "medium", "ADD fetches a remote URL without verification", number, "ADD", line[:120],
                          "Download with curl in a RUN step and verify a checksum, or COPY a vendored file."))
        elif upper.startswith("RUN ") and re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba)?sh\b", line):
            out.append(_f("docker-pipe-to-shell", "medium", "RUN pipes a download into a shell", number, "RUN", line[:120],
                          "Download, verify the checksum, then execute."))
        match = _DOCKER_SECRET.match(raw)
        if match:
            out.append(_f("docker-secret-in-image", "high", "Secret baked into an image layer", number, match.group(2), "%s %s=…" % (match.group(1).upper(), match.group(2)),
                          "Use BuildKit secrets (--mount=type=secret) or inject at runtime; build args and ENV persist in image history."))
    if last_user is not None and last_user.split(":")[0] in ("root", "0"):
        out.append(_f("docker-runs-as-root", "medium", "Container runs as root", user_line, "USER", "USER %s" % last_user, "Create and switch to an unprivileged user."))
    elif last_user is None and text.strip():
        out.append(_f("docker-no-user", "low", "Image does not set a non-root USER", 1, "USER", "no USER instruction in the final stage", "Add a USER instruction unless the base image already drops privileges."))
    return out
