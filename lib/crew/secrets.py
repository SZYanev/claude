"""Secret detection: provider-specific patterns, generic assignments, sensitive paths.

Used by the real-time hooks (content about to be written, prompts, tool output)
and by the interval scanner. Findings never carry the secret itself - only a
redacted preview and a fingerprint that is stable enough to baseline.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Any, Callable, Dict, Iterable, List, Optional

SEVERITIES = ("info", "low", "medium", "high", "critical")
BLOCKING = ("high", "critical")
MAX_SCAN_CHARS = 2_000_000

# A line carrying one of these markers is an explicit, reviewable suppression.
ALLOW_MARKERS = ("crew:allow", "gitleaks:allow", "pragma: allowlist secret")


def severity_at_least(severity: str, threshold: str) -> bool:
    return SEVERITIES.index(severity) >= SEVERITIES.index(threshold)


def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = float(len(value))
    return -sum((n / total) * math.log(n / total, 2) for n in counts.values())


def redact(secret: str) -> str:
    secret = secret.strip()
    if secret.startswith("-----BEGIN"):
        return "-----BEGIN … PRIVATE KEY-----"
    if len(secret) <= 8:
        return "*" * len(secret)
    return "%s…(%d chars)" % (secret[:4], len(secret))


def fingerprint(rule_id: str, path: str, secret: str) -> str:
    digest = hashlib.sha256()
    digest.update(("%s\0%s\0%s" % (rule_id, path.replace(os.sep, "/"), secret)).encode("utf-8", "replace"))
    return digest.hexdigest()[:20]


# --------------------------------------------------------------------------
# Placeholder / reference detection for the generic rules
# --------------------------------------------------------------------------

_PLACEHOLDER_EXACT = frozenset((
    "password", "passwd", "secret", "token", "apikey", "api_key", "changeme", "change_me",
    "changeit", "placeholder", "example", "test", "testing", "dummy", "none", "null", "nil",
    "true", "false", "undefined", "todo", "tbd", "string", "value", "redacted", "hidden",
    "masked", "default", "required", "optional", "sensitive", "unknown", "empty", "replace_me",
    "replaceme", "insert_here", "notasecret", "not-a-secret",
))
_PLACEHOLDER_CONTAINS = (
    "${", "{{", "$(", "#{", "%s", "%(", "<", ">", "****", "xxxx", "....", "example",
    "placeholder", "changeme", "change-me", "change_me", "your_", "your-", "dummy", "redacted",
    "fake", "sample", "notreal", "not-real", "not_real", "replace", "insert", "todo",
)
_REFERENCE_PREFIXES = (
    "$", "var.", "local.", "data.", "module.", "each.", "self.", "env.", "os.environ", "os.getenv",
    "process.env", "secrets.", "vars.", "vault:", "arn:aws:", "ref+", "sops:", "enc[", "!ref",
    "!sub", "!getatt", "@microsoft.keyvault", "ssm:", "secretsmanager:", "op://", "file:", "/",
    "./", "../", "~/", "http://", "https://", "s3://", "aws_", "azurerm_", "google_", "kubernetes_",
)
_DOTTED_REFERENCE = re.compile(r"^[A-Za-z_][\w\-]*(?:\.[A-Za-z_][\w\-\[\]\"']*){1,}$")


def looks_like_placeholder(value: str) -> bool:
    """True for template variables, references and obvious dummy values."""
    stripped = value.strip()
    low = stripped.lower()
    if not low or low in _PLACEHOLDER_EXACT:
        return True
    if len(set(low)) <= 2:
        return True
    if low.startswith(_REFERENCE_PREFIXES):
        # A URL that embeds credentials is handled by its own rule.
        return True
    if any(marker in low for marker in _PLACEHOLDER_CONTAINS):
        return True
    if _DOTTED_REFERENCE.match(stripped):
        return True
    if _UUID.match(stripped) or low.startswith(_PUBLIC_PREFIXES):
        return True  # identifiers, not credentials
    return False


_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|specs?|fixtures?|testdata|test-data|testing|testutils?|test-utils|test-helpers|mocks?|"
    r"__mocks__|examples?|samples?|e2e|stubs?|cypress|playwright)(/|$)"
    r"|(^|/)test_[^/]+\.py$|[._-](test|spec|mock|fixture|example|sample)s?\.[A-Za-z0-9]+$"
    r"|[._-]tests?[._-][^/]*$|_test\.(go|py|rb)$|\.(example|sample|template|tmpl|tpl|dist)$"
)
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Publishable / client-side identifiers that are public by design.
_PUBLIC_PREFIXES = ("pk_test_", "pk_live_", "pk-", "phc_", "g-", "gtm-", "ua-", "public-", "pub_")


def is_test_path(path: str) -> bool:
    return bool(path) and bool(_TEST_PATH.search(path.replace(os.sep, "/").lower()))


def is_low_signal_path(path: str) -> bool:
    """Tests, fixtures and prose: places where secret-shaped examples are normal."""
    low = path.replace(os.sep, "/").lower()
    return is_test_path(path) or low.endswith((".md", ".mdx", ".rst", ".adoc"))


# Shapes that are real credentials in production code but routine in fixtures.
_CONTEXTUAL = {"private-key": "medium", "authorization-header": "low", "url-credentials": "low", "jwt": "low"}


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

class Rule(object):
    __slots__ = ("id", "description", "pattern", "severity", "keywords", "min_entropy", "generic", "check")

    def __init__(self, rule_id: str, description: str, pattern: str, severity: str = "high",
                 keywords: Iterable[str] = (), min_entropy: float = 0.0, generic: bool = False,
                 check: Optional[Callable[["re.Match[str]", str], Optional[str]]] = None):
        self.id = rule_id
        self.description = description
        self.pattern = re.compile(pattern)
        self.severity = severity
        self.keywords = tuple(k.lower() for k in keywords)
        self.min_entropy = min_entropy
        self.generic = generic
        self.check = check


_LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal")
_WEAK_PASSWORDS = frozenset((
    "postgres", "password", "pass", "root", "admin", "guest", "secret", "test", "example", "user",
    "mysql", "redis", "mongo", "rabbitmq", "minio", "minioadmin", "localstack", "dev", "local",
))


def _check_not_example(match: "re.Match[str]", secret: str) -> Optional[str]:
    return None if "EXAMPLE" in secret.upper() else "high"


def _check_url_credentials(match: "re.Match[str]", secret: str) -> Optional[str]:
    if looks_like_placeholder(secret):
        return None
    user = (match.group("user") or "").lower()
    host = (match.group("host") or "").lower()
    weak = secret.lower() in _WEAK_PASSWORDS or secret.lower() == user
    local = host in _LOCAL_HOSTS or "." not in host
    # Throwaway credentials for a local dependency are worth a note, not a block.
    return "low" if (weak or local) else "high"


def _check_generic(match: "re.Match[str]", secret: str) -> Optional[str]:
    if looks_like_placeholder(secret):
        return None
    if entropy(secret) < 3.0:
        return None
    return "medium"


def _check_authorization(match: "re.Match[str]", secret: str) -> Optional[str]:
    return None if looks_like_placeholder(secret) else "high"


_B = r"(?<![A-Za-z0-9_\-])"  # left boundary for prefixed tokens

RULES: List[Rule] = [
    Rule("private-key", "Private key material",
         r"(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)(?:\\n|\\r|\s)*((?:[A-Za-z0-9+/=]|\\n|\\r|\s){40,})",
         "critical", ("private key",)),
    Rule("aws-access-key-id", "AWS access key ID",
         r"(?<![A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})(?![A-Z0-9])",
         "high", ("akia", "asia", "abia", "acca"), check=_check_not_example),
    Rule("aws-secret-access-key", "AWS secret access key",
         r"(?i)(?:aws_?)?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
         "high", ("secret",), min_entropy=4.0, check=_check_not_example),
    Rule("github-token", "GitHub token",
         _B + r"((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})(?![A-Za-z0-9_])",
         "high", ("ghp_", "gho_", "ghu_", "ghs_", "ghr_")),
    Rule("github-fine-grained-token", "GitHub fine-grained personal access token",
         _B + r"(github_pat_[A-Za-z0-9_]{50,255})", "high", ("github_pat_",)),
    Rule("gitlab-token", "GitLab token",
         _B + r"(gl(?:pat|dt|rt|cbt|ptt|soat|ft|imt)-[A-Za-z0-9_\-]{20,})",
         "high", ("glpat-", "gldt-", "glrt-", "glcbt-", "glptt-", "glsoat-", "glft-", "glimt-")),
    Rule("slack-token", "Slack token",
         _B + r"(xox[abposre]-[A-Za-z0-9\-]{20,})", "high", ("xox",)),
    Rule("slack-webhook", "Slack incoming webhook URL",
         r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{24,})",
         "high", ("hooks.slack.com",)),
    Rule("stripe-live-key", "Stripe live secret key",
         _B + r"((?:sk|rk)_live_[A-Za-z0-9]{16,})", "high", ("_live_",)),
    Rule("google-api-key", "Google API key",
         _B + r"(AIza[0-9A-Za-z_\-]{35})(?![A-Za-z0-9_\-])", "high", ("aiza",)),
    Rule("anthropic-api-key", "Anthropic API key",
         _B + r"(sk-ant-[A-Za-z0-9_\-]{24,})", "high", ("sk-ant-",)),
    Rule("openai-api-key", "OpenAI API key",
         _B + r"(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{24,}|sk-[A-Za-z0-9]{48})(?![A-Za-z0-9])",
         "high", ("sk-",)),
    Rule("npm-token", "npm access token",
         _B + r"(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])", "high", ("npm_",)),
    Rule("pypi-token", "PyPI upload token",
         r"(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})", "high", ("pypi-",)),
    Rule("sendgrid-key", "SendGrid API key",
         _B + r"(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})", "high", ("sg.",)),
    Rule("vault-token", "HashiCorp Vault token",
         _B + r"(hv[sb]\.[A-Za-z0-9_\-]{24,})", "high", ("hvs.", "hvb.")),
    Rule("terraform-cloud-token", "Terraform Cloud / HCP token",
         r"([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,})", "high", (".atlasv1.",)),
    Rule("digitalocean-token", "DigitalOcean token",
         _B + r"(do[opr]_v1_[a-f0-9]{64})", "high", ("_v1_",)),
    Rule("shopify-token", "Shopify access token",
         _B + r"(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})", "high", ("shpat_", "shpca_", "shppa_", "shpss_")),
    Rule("age-secret-key", "age encryption secret key",
         r"(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})", "critical", ("age-secret-key-",)),
    Rule("azure-storage-key", "Azure storage account key",
         r"(?i)AccountKey=([A-Za-z0-9+/=]{60,})", "high", ("accountkey=",)),
    Rule("url-credentials", "Credentials embedded in a URL",
         r"\b[a-z][a-z0-9+.\-]{1,20}://(?P<user>[^\s:/@'\"`<>]{1,80}):([^\s@/'\"`<>]{3,120})@(?P<host>[^\s:/'\"`<>?#]+)",
         "high", ("://",), check=_check_url_credentials),
    Rule("authorization-header", "Hardcoded Authorization header",
         r"(?i)\bauthorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=\-]{20,})",
         "high", ("authorization",), check=_check_authorization),
    Rule("jwt", "JSON Web Token",
         _B + r"(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})", "medium", ("eyj",)),
    Rule("generic-secret-assignment", "Hardcoded secret in an assignment",
         r"(?i)(?<![A-Za-z0-9])[a-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|"
         r"secret[_\-]?key|private[_\-]?key|client[_\-]?secret)[\"']?\s*(?::|=|=>|:=)\s*[\"']([^\"'\s]{8,200})[\"']",
         "medium", ("password", "passwd", "pwd", "secret", "token", "key"), generic=True, check=_check_generic),
    Rule("env-secret-assignment", "Secret assigned in an env-style file",
         r"(?m)^[ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)"
         r"[ \t]*=[ \t]*([^\s'\"#$`<>{}]{8,200})[ \t]*$",
         "medium", ("password", "passwd", "secret", "token", "key"), generic=True, check=_check_generic),
]

_RULES_BY_ID = dict((rule.id, rule) for rule in RULES)

_CLI_SECRET_FLAG = re.compile(
    r"(?i)(--?(?:password|passwd|pass|token|secret|api-?key|access-?key|client-?secret)(?:=|\s+))(\S+)")


def _line_at(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    return text[start:] if end == -1 else text[start:end]


def scan_text(text: str, path: str = "", generic: bool = True, limit: int = 100,
              honor_allow: bool = True) -> List[Dict[str, Any]]:
    """Return findings for secret-like values in `text`.

    `generic=False` keeps only provider-specific, high-confidence rules: the
    right setting for free text such as prompts and command output.
    `honor_allow=False` ignores inline allow markers - agents can write those
    markers, so CI and scheduled scans must not trust them.
    """
    if not text:
        return []
    if len(text) > MAX_SCAN_CHARS:
        text = text[:MAX_SCAN_CHARS]
    lowered = text.lower()
    in_tests = is_low_signal_path(path)
    findings: List[Dict[str, Any]] = []
    for rule in RULES:
        if rule.generic and not generic:
            continue
        if rule.keywords and not any(keyword in lowered for keyword in rule.keywords):
            continue
        for match in rule.pattern.finditer(text):
            group = 2 if rule.id in ("private-key", "url-credentials") else 1
            secret = match.group(group)
            severity = rule.severity
            if rule.check is not None:
                verdict = rule.check(match, secret)
                if verdict is None:
                    continue
                severity = verdict
            if rule.min_entropy and entropy(secret) < rule.min_entropy:
                continue
            line_text = _line_at(text, match.start(group))
            if honor_allow and any(marker in line_text for marker in ALLOW_MARKERS):
                continue
            line_no = text.count("\n", 0, match.start(group)) + 1
            if any(f["line"] == line_no and (secret in f["_secret"] or f["_secret"] in secret) for f in findings):
                continue
            if in_tests:
                if rule.generic:
                    severity = "low"
                elif rule.id in _CONTEXTUAL and severity_at_least(severity, _CONTEXTUAL[rule.id]):
                    severity = _CONTEXTUAL[rule.id]
            shown = match.group(1) if rule.id == "private-key" else secret
            findings.append({
                "rule": rule.id,
                "description": rule.description,
                "severity": severity,
                "line": line_no,
                "preview": redact(shown),
                "fingerprint": fingerprint(rule.id, path, secret.strip()),
                "_secret": secret,
            })
            if len(findings) >= limit:
                return _strip(findings)
    return _strip(findings)


def _strip(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    for finding in findings:
        finding.pop("_secret", None)
    return findings


def blocking(findings: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [f for f in findings if f["severity"] in BLOCKING]


_SECRET_NAME = (r"[A-Za-z0-9_.\-]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|SECRET_?KEY|"
                r"ACCESS_?KEY|CLIENT_?SECRET)")
# "DB_PASSWORD": "…"  and  {"name": "DB_PASSWORD", "value": "…"}  (Lambda / ECS / CodeBuild shapes)
_JSON_SECRET_PAIR = re.compile(r'(?i)("%s"\s*:\s*")([^"\\\n]{4,})(")' % _SECRET_NAME)
_NAME_VALUE_PAIR = re.compile(r'(?i)("name"\s*:\s*"%s"\s*,\s*"value"\s*:\s*")([^"\\\n]{4,})(")' % _SECRET_NAME)


def redact_output(text: str) -> str:
    """Redact command output before the model sees it.

    High-confidence credential patterns, plus JSON values whose key names say
    they are secrets - the shape in which cloud APIs hand back environment
    variables.
    """
    if not text:
        return text
    head, tail = text[:MAX_SCAN_CHARS], text[MAX_SCAN_CHARS:]

    def mask(match: "re.Match[str]") -> str:
        value = match.group(2)
        if "[REDACTED" in value or looks_like_placeholder(value) or entropy(value) < 2.5:
            return match.group(0)
        return match.group(1) + "[REDACTED:env-value]" + match.group(3)

    head = redact_text(head, generic=False)
    head = _NAME_VALUE_PAIR.sub(mask, head)
    head = _JSON_SECRET_PAIR.sub(mask, head)
    return head + tail


def redact_text(text: str, generic: bool = True) -> str:
    """Replace secret-like values so the text is safe to log or echo back."""
    if not text:
        return text
    spans = []
    lowered = text.lower()
    for rule in RULES:
        if rule.generic and not generic:
            continue
        if rule.keywords and not any(keyword in lowered for keyword in rule.keywords):
            continue
        for match in rule.pattern.finditer(text):
            group = 2 if rule.id in ("private-key", "url-credentials") else 1
            secret = match.group(group)
            if rule.check is not None and rule.check(match, secret) is None:
                continue
            spans.append((match.start(group), match.end(group), rule.id))
    for match in _CLI_SECRET_FLAG.finditer(text):
        spans.append((match.start(2), match.end(2), "cli-flag"))
    out, last = [], len(text)
    for start, end, rule_id in sorted(spans, reverse=True):
        if end > last:
            continue
        out.append(text[end:last])
        out.append("[REDACTED:%s]" % rule_id)
        last = start
    out.append(text[:last])
    return "".join(reversed(out))


def summarize(findings: List[Dict[str, Any]], path: str = "", limit: int = 5) -> str:
    """Human-readable, redacted one-line-per-finding summary."""
    lines = []
    for finding in findings[:limit]:
        where = "%s:%d" % (path, finding["line"]) if path else "line %d" % finding["line"]
        lines.append("- %s [%s] %s → %s" % (where, finding["severity"], finding["description"], finding["preview"]))
    if len(findings) > limit:
        lines.append("- … and %d more" % (len(findings) - limit))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Sensitive paths
# --------------------------------------------------------------------------

_ENV_SAFE_PARTS = frozenset(("example", "sample", "template", "tmpl", "tpl", "dist", "defaults", "default", "schema"))

_ALWAYS_NAMES = frozenset((
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", "_netrc", ".git-credentials", ".pgpass",
    ".my.cnf", ".htpasswd", ".vault-token", "kubeconfig", "terraform.tfstate", ".dockercfg",
    "secrets.tfvars", "secret.tfvars", ".credentials.json", "application_default_credentials.json",
    "credentials.tfrc.json", ".envrc",
))
_ALWAYS_SUFFIXES = (
    ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".tfstate", ".tfstate.backup", ".kubeconfig",
    ".secret.tfvars", ".secrets.tfvars", ".agekey",
)
_ALWAYS_REGEX = re.compile(r"\.tfstate\.[^/]*backup$|^kubeconfig[._\-]|\.tfstate\.\d+$")
_ALWAYS_PATH_PARTS = (
    "/.aws/credentials", "/.aws/sso/cache/", "/.aws/cli/cache/", "/.kube/config", "/.gnupg/",
    "/.config/gh/hosts.yml", "/.config/gcloud/", "/.azure/", "/.terraform.d/credentials",
    "/.password-store/", "/.local/share/keyrings/", "/library/keychains/", "/.config/op/",
    "/etc/shadow", "/.terraform/terraform.tfstate",
)
_SSH_SAFE = re.compile(r"(\.pub|/known_hosts[^/]*|/config|/authorized_keys)$")

# Sensitive only when the content actually holds a secret (certificates,
# registry config and templated manifests share these names).
_INSPECT_NAMES = frozenset((".npmrc", ".pypirc", "credentials.json", "config.json", ".yarnrc.yml"))
_INSPECT_REGEX = re.compile(
    r"\.pem$|\.crt\.key$|^service[-_]?account.*\.json$|^client_secret.*\.json$"
    r"|^secrets?\.(ya?ml|json|toml|ini|properties)$|\.secrets?\.(ya?ml|json)$|^credentials(\.[a-z]+)?$"
)


def _is_env_file(base: str) -> bool:
    if base == ".env":
        return True
    if base.startswith(".env.") or base.endswith(".env"):
        return not any(part in _ENV_SAFE_PARTS for part in base.split("."))
    return False


def _file_has_secret(path: str) -> Optional[bool]:
    """True/False from the content, or None when the file cannot be inspected."""
    try:
        if os.path.getsize(path) > 512 * 1024:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.read()
    except OSError:
        return None
    return bool([f for f in scan_text(content, path) if f["severity"] != "low"])


def sensitive_path_reason(path: str, extra_patterns: Iterable[str] = (),
                          allow_patterns: Iterable[str] = (), inspect: bool = True) -> Optional[str]:
    """Why reading this path would likely expose secret material, else None."""
    from .util import glob_match  # local import: util has no dependency on this module

    if not path:
        return None
    expanded = os.path.expanduser(path).replace(os.sep, "/")
    low = expanded.lower()
    base = low.rsplit("/", 1)[-1]
    if not base:
        return None
    if glob_match(expanded, allow_patterns) or glob_match(low, allow_patterns):
        return None
    if glob_match(expanded, extra_patterns) or glob_match(low, extra_patterns):
        return "matches a project-defined sensitive file pattern"
    if _is_env_file(base):
        return "environment file that normally holds credentials"
    if base in _ALWAYS_NAMES or base.endswith(_ALWAYS_SUFFIXES) or _ALWAYS_REGEX.search(base):
        return "key, state or credential store"
    padded = low if low.startswith("/") else "/" + low
    if "/.ssh/" in padded and not _SSH_SAFE.search(padded):
        return "SSH private material"
    if "/proc/" in padded and padded.endswith("/environ"):
        return "process environment dump"
    if any(part in padded for part in _ALWAYS_PATH_PARTS):
        return "credential store"
    ambiguous = base in _INSPECT_NAMES or bool(_INSPECT_REGEX.search(base))
    if ambiguous and "/templates/" not in padded:
        if base == "config.json" and "/.docker/" not in padded:
            return None
        if not inspect:
            return "may hold credentials"
        if not os.path.exists(expanded):
            return None
        verdict = _file_has_secret(expanded)
        if verdict is None:
            return "may hold credentials and could not be inspected"
        if verdict:
            return "contains credential material"
    return None
