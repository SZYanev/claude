"""Classify what a command does, without deciding whether it is allowed.

Cloud and infrastructure tools map to one category:

    read     metadata/config reads                     (aws ec2 describe-*, kubectl get)
    local    only touches the local workspace          (terraform fmt, helm template)
    plan     computes a change without applying it     (terraform plan, --dry-run)
    data     reads data-plane content                  (s3 get-object, dynamodb scan)
    secret   prints credentials or decrypted secrets   (get-secret-value, kubectl get secret -o yaml)
    access   opens a shell/tunnel into a workload      (kubectl exec, ssm start-session, ssh)
    auth     changes local identity or CLI config      (aws sso login, kubectl config use-context)
    mutate   changes remote state                      (terraform apply, kubectl apply)
    destroy  removes remote state                      (terraform destroy, kubectl delete)
    publish  pushes an artifact to a registry          (docker push)
    unknown  a cloud tool used in a way we cannot place

`guard.py` turns (category, persona, config) into allow/ask/deny.
"""

from __future__ import annotations

import re
from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional, Tuple

from .shellparse import Cmd

Classified = NamedTuple("Classified", [("tool", str), ("category", str), ("detail", str)])


def _positionals(args: List[str], with_arg: FrozenSet[str]) -> List[str]:
    out, skip = [], False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg.startswith("-") and arg != "-":
            if "=" not in arg and arg in with_arg:
                skip = True
            continue
        out.append(arg)
    return out


def _has_flag(args: List[str], *names: str) -> bool:
    return any(arg == name or arg.startswith(name + "=") for arg in args for name in names)


# ------------------------------------------------------------------ AWS ---

_AWS_GLOBAL_ARG = frozenset((
    "--profile", "--region", "--output", "--endpoint-url", "--query", "--color", "--ca-bundle",
    "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format",
))
_AWS_S3_ARG = frozenset((
    "--exclude", "--include", "--acl", "--storage-class", "--sse", "--sse-kms-key-id", "--sse-c",
    "--sse-c-key", "--grants", "--content-type", "--cache-control", "--content-disposition",
    "--content-encoding", "--content-language", "--metadata", "--metadata-directive", "--expires",
    "--source-region", "--page-size", "--request-payer", "--expected-size", "--checksum-algorithm",
)) | _AWS_GLOBAL_ARG
_AWS_READ = re.compile(
    r"^(describe|get|list|search|lookup|head|view|batch-get|batch-describe|check|validate|verify|"
    r"estimate|simulate|preview|wait|filter|tail|help|ls|show)(-|$)")
_AWS_DESTROY = re.compile(r"^(delete|terminate|destroy|remove|deregister|purge|revoke|rb$|rm$|disable|detach|release|cancel|stop)")
_AWS_SECRET_OPS = (
    "get-secret-value", "get-authorization-token", "get-login-password", "get-session-token",
    "get-federation-token", "assume-role", "get-cluster-credentials", "generate-db-auth-token",
    "get-password-data", "get-role-credentials", "get-credentials-for-identity", "export-credentials",
    "get-open-id-token", "get-instance-access-details", "download-default-key-pair", "get-token",
)
_AWS_OVERRIDES: Dict[Tuple[str, str], str] = {
    ("sts", "get-caller-identity"): "read", ("sts", "get-access-key-info"): "read",
    ("sts", "decode-authorization-message"): "read",
    ("s3", "ls"): "read", ("s3", "rm"): "destroy", ("s3", "rb"): "destroy", ("s3", "mb"): "mutate",
    ("s3", "website"): "mutate", ("s3", "presign"): "secret",
    ("s3api", "get-object"): "data", ("s3api", "get-object-torrent"): "data",
    ("s3api", "select-object-content"): "data",
    ("kms", "decrypt"): "secret", ("kms", "generate-data-key"): "secret",
    ("kms", "generate-data-key-pair"): "secret",
    ("eks", "update-kubeconfig"): "local",
    ("ecs", "execute-command"): "access",
    ("ssm", "start-session"): "access", ("ssm", "resume-session"): "access", ("ssm", "send-command"): "access",
    ("ec2-instance-connect", "ssh"): "access", ("ec2-instance-connect", "send-ssh-public-key"): "access",
    ("ec2-instance-connect", "open-tunnel"): "access",
    ("dynamodb", "scan"): "data", ("dynamodb", "query"): "data", ("dynamodb", "get-item"): "data",
    ("dynamodb", "batch-get-item"): "data", ("dynamodb", "transact-get-items"): "data",
    ("kinesis", "get-records"): "data", ("athena", "get-query-results"): "data",
    ("redshift-data", "get-statement-result"): "data", ("timestream-query", "query"): "data",
    ("sqs", "receive-message"): "mutate",
    # Log, code and execution payloads are data, not configuration.
    ("logs", "get-log-events"): "data", ("logs", "filter-log-events"): "data", ("logs", "tail"): "data",
    ("logs", "start-query"): "data", ("logs", "get-query-results"): "data", ("logs", "start-live-tail"): "data",
    ("logs", "get-log-record"): "data", ("logs", "stop-query"): "read",
    ("rds", "download-db-log-file-portion"): "data", ("rds", "download-complete-db-log-file"): "data",
    ("ecr", "batch-get-image"): "data", ("ecr", "get-download-url-for-layer"): "data",
    ("codecommit", "get-file"): "data", ("codecommit", "get-blob"): "data", ("codecommit", "get-folder"): "data",
    ("lambda", "get-layer-version"): "data", ("lambda", "get-layer-version-by-arn"): "data",
    ("ebs", "get-snapshot-block"): "data", ("ebs", "list-snapshot-blocks"): "data",
    ("stepfunctions", "get-execution-history"): "data", ("stepfunctions", "describe-execution"): "data",
    ("cognito-idp", "list-users"): "data",
    ("ssm", "get-command-invocation"): "data", ("ssm", "list-command-invocations"): "data",
    ("ec2", "get-console-output"): "data", ("ec2", "get-console-screenshot"): "data",
    ("cloudformation", "detect-stack-drift"): "read", ("cloudformation", "detect-stack-resource-drift"): "read",
    ("iam", "generate-credential-report"): "read", ("iam", "generate-service-last-accessed-details"): "read",
    ("iam", "generate-organizations-access-report"): "read",
    ("config", "select-resource-config"): "read", ("config", "select-aggregate-resource-config"): "read",
    ("configservice", "select-resource-config"): "read",
    ("resource-explorer-2", "search"): "read",
    ("appsync", "list-api-keys"): "secret", ("secretsmanager", "get-random-password"): "read",
    ("sso", "login"): "auth", ("sso", "logout"): "auth",
}
# Configuration reads whose responses routinely embed secrets (environment
# variables, user data, presigned code URLs). AWS's own read-only managed
# policies allow all of them, so the guard insists on a field-selecting --query.
_AWS_CARRIERS = frozenset((
    ("lambda", "list-functions"), ("lambda", "get-function-configuration"), ("lambda", "get-function"),
    ("ecs", "describe-task-definition"), ("codebuild", "batch-get-projects"), ("codebuild", "batch-get-builds"),
    ("elasticbeanstalk", "describe-configuration-settings"), ("ec2", "describe-launch-template-versions"),
    ("ec2", "get-launch-template-data"), ("amplify", "get-app"), ("amplify", "list-apps"),
    ("apprunner", "describe-service"), ("batch", "describe-job-definitions"),
))
# `secrets` in a task definition holds references (ARNs), not values, so it is not on this list.
_CARRIER_LEAK = re.compile(r"(?i)environment|variables|userdata|code\.location|password|token")


def _query_value(args: List[str]) -> Optional[str]:
    for index, arg in enumerate(args):
        if arg == "--query" and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith("--query="):
            return arg.split("=", 1)[1]
    return None


def _aws(args: List[str]) -> Classified:
    pos = _positionals(args, _AWS_GLOBAL_ARG)
    if not pos or pos[0] == "help" or _has_flag(args, "--version"):
        return Classified("aws", "read", "help")
    service = pos[0].lower()
    operation = pos[1].lower() if len(pos) > 1 else ""
    label = ("%s %s" % (service, operation)).strip()
    if service == "configure":
        if operation in ("list", "list-profiles"):
            return Classified("aws", "read", label)
        if operation == "export-credentials":
            return Classified("aws", "secret", label)
        if operation == "get":
            leaky = any(k in a.lower() for a in pos[2:] for k in ("secret", "token", "access_key"))
            return Classified("aws", "secret" if leaky else "read", label)
        return Classified("aws", "auth", label)
    if not operation or operation == "help":
        return Classified("aws", "read", label)
    if any(marker in operation for marker in _AWS_SECRET_OPS) and (service, operation) not in _AWS_OVERRIDES:
        return Classified("aws", "secret", label)
    if service == "ssm" and operation.startswith("get-parameter") and _has_flag(args, "--with-decryption"):
        return Classified("aws", "secret", label + " --with-decryption")
    if service == "ec2" and operation == "describe-instance-attribute" and any(a.lower() == "userdata" for a in args):
        return Classified("aws", "secret", label + " userData")
    if service == "apigateway" and _has_flag(args, "--include-value", "--include-values"):
        return Classified("aws", "secret", label + " --include-value")
    if service == "glue" and operation.startswith("get-connection") and not _has_flag(args, "--hide-password"):
        return Classified("aws", "secret", label + " (add --hide-password)")
    if service == "s3" and operation in ("cp", "mv", "sync"):
        paths = _positionals(args, _AWS_S3_ARG)[2:]
        if operation != "mv" and paths and not paths[-1].startswith("s3://"):
            return Classified("aws", "data", label + " (download)")
        return Classified("aws", "mutate", label)
    if (service, operation) in _AWS_CARRIERS:
        query = _query_value(args)
        counting = query is not None and query.strip().startswith("length(")
        if query is None or _CARRIER_LEAK.search(query) or ("." not in query and not counting):
            return Classified("aws", "secret", label + " (response embeds env vars/user data: add a --query that selects only the fields you need)")
        return Classified("aws", "read", label)
    override = _AWS_OVERRIDES.get((service, operation))
    if override:
        return Classified("aws", override, label)
    if _AWS_READ.match(operation):
        return Classified("aws", "read", label)
    if _AWS_DESTROY.match(operation):
        return Classified("aws", "destroy", label)
    return Classified("aws", "mutate", label)


# ----------------------------------------------------------- Kubernetes ---

_KUBECTL_GLOBAL_ARG = frozenset((
    "--context", "-n", "--namespace", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--as",
    "--as-group", "--as-uid", "--token", "--request-timeout", "--cache-dir", "--certificate-authority",
    "--client-certificate", "--client-key", "--tls-server-name", "-v", "--v", "--username", "--password",
))
_KUBECTL_ARG = _KUBECTL_GLOBAL_ARG | frozenset((
    "-l", "--selector", "-o", "--output", "-f", "--filename", "--field-selector", "--sort-by", "--template",
    "-c", "--container", "--since", "--since-time", "--tail", "--chunk-size", "-L", "--label-columns",
    "--raw", "--subresource", "-k", "--kustomize", "--for", "--timeout", "--type", "-p", "--patch",
    "--replicas", "--image", "--overrides", "--field-manager", "--grace-period", "--limit-bytes",
))
_KUBECTL_READ = frozenset((
    "get", "describe", "logs", "log", "top", "explain", "api-resources", "api-versions", "version",
    "cluster-info", "events", "wait", "completion", "options", "help", "plugin",
))
_KUBECTL_ACCESS = frozenset(("exec", "attach", "port-forward", "proxy", "cp", "debug", "node-shell", "sniff"))
_KUBECTL_DESTROY = frozenset(("delete", "drain"))
_KUBECTL_MUTATE = frozenset((
    "apply", "create", "edit", "patch", "replace", "scale", "autoscale", "expose", "label", "annotate",
    "taint", "cordon", "uncordon", "set", "run", "certificate",
))
_SECRET_KINDS = frozenset(("secret", "secrets"))


def _output_format(args: List[str]) -> Optional[str]:
    for index, arg in enumerate(args):
        if arg in ("-o", "--output", "--template"):
            return args[index + 1] if index + 1 < len(args) else ""
        if arg.startswith("--output=") or arg.startswith("--template="):
            return arg.split("=", 1)[1]
        if arg.startswith("-o") and len(arg) > 2 and not arg.startswith("--"):
            return arg[2:].lstrip("=")
    return None


def _dry_run(args: List[str]) -> bool:
    for arg in args:
        if arg == "--dry-run" or arg in ("--dry-run=client", "--dry-run=server", "--dry-run=true"):
            return True
    return False


def _kubectl(args: List[str], tool: str = "kubectl") -> Classified:
    pos = _positionals(args, _KUBECTL_ARG)
    if not pos:
        return Classified(tool, "read", "help")
    verb = pos[0].lower()
    sub = pos[1].lower() if len(pos) > 1 else ""
    label = ("%s %s" % (verb, sub)).strip()
    if verb in ("get", "view-secret"):
        kinds = set(part.split("/")[0].split(".")[0] for part in sub.split(",") if part)
        fmt = _output_format(args)
        if verb == "view-secret" or (kinds & _SECRET_KINDS and fmt not in (None, "name", "wide")):
            return Classified(tool, "secret", "get secret -o %s" % (fmt or "…"))
        return Classified(tool, "read", label)
    if verb == "config":
        if sub in ("view",):
            leaky = _has_flag(args, "--raw", "--flatten")
            return Classified(tool, "secret" if leaky else "read", label)
        if sub in ("get-contexts", "current-context", "get-clusters", "get-users", ""):
            return Classified(tool, "read", label)
        return Classified(tool, "auth", label)
    if verb == "auth":
        return Classified(tool, "mutate" if sub == "reconcile" else "read", label)
    if verb == "rollout":
        return Classified(tool, "read" if sub in ("status", "history") else "mutate", label)
    if verb in ("diff",):
        return Classified(tool, "plan", label)
    if verb == "kustomize":
        return Classified(tool, "local", label)
    if verb in _KUBECTL_READ:
        return Classified(tool, "read", label)
    if verb in _KUBECTL_ACCESS:
        return Classified(tool, "access", verb)
    if verb in _KUBECTL_DESTROY or verb in _KUBECTL_MUTATE:
        if _dry_run(args):
            return Classified(tool, "plan", label + " --dry-run")
        if verb in _KUBECTL_DESTROY or (verb == "replace" and _has_flag(args, "--force")):
            return Classified(tool, "destroy", label)
        return Classified(tool, "mutate", label)
    return Classified(tool, "unknown", label)


_HELM_GLOBAL_ARG = frozenset((
    "--kube-context", "-n", "--namespace", "--kubeconfig", "--kube-apiserver", "--kube-token",
    "--kube-as-user", "--kube-as-group", "--registry-config", "--repository-config", "--repository-cache",
    "--burst-limit", "--qps", "-f", "--values", "--set", "--set-string", "--set-file", "--version",
    "--timeout", "-o", "--output",
))
_HELM_READ = frozenset(("list", "ls", "status", "history", "hist", "show", "inspect", "search", "version", "env", "help", "completion", "verify", "diff"))
_HELM_LOCAL = frozenset(("template", "lint", "package", "create", "pull", "fetch", "dependency", "dep", "repo", "plugin"))
_HELM_DESTROY = frozenset(("uninstall", "delete", "del", "un"))
_HELM_MUTATE = frozenset(("install", "upgrade", "rollback", "test", "push"))


def _helm(args: List[str]) -> Classified:
    pos = _positionals(args, _HELM_GLOBAL_ARG)
    if not pos:
        return Classified("helm", "read", "help")
    verb = pos[0].lower()
    sub = pos[1].lower() if len(pos) > 1 else ""
    label = ("%s %s" % (verb, sub)).strip()
    if verb == "get":
        return Classified("helm", "secret" if sub in ("values", "manifest", "all") else "read", label)
    if verb == "registry":
        return Classified("helm", "auth", label)
    if verb in _HELM_READ:
        return Classified("helm", "read", label)
    if verb in _HELM_LOCAL:
        return Classified("helm", "local", label)
    if verb in _HELM_DESTROY:
        return Classified("helm", "plan" if _dry_run(args) else "destroy", label)
    if verb in _HELM_MUTATE:
        return Classified("helm", "plan" if _dry_run(args) else "mutate", label)
    return Classified("helm", "unknown", label)


# ------------------------------------------------------------ Terraform ---

_TF_READ = frozenset(("version", "validate", "providers", "graph", "show", "console", "metadata", "modules", "help", "-version", "-help", "--version", "--help"))
_TF_LOCAL = frozenset(("fmt", "get", "init"))
_TF_MUTATE = frozenset(("apply", "import", "refresh", "taint", "untaint", "force-unlock", "login", "logout", "test"))
_TF_VERBS = _TF_READ | _TF_LOCAL | _TF_MUTATE | frozenset(("plan", "destroy", "output", "state", "workspace"))
_TG_LOCAL = frozenset((
    "hclfmt", "hclvalidate", "render-json", "render", "graph-dependencies", "output-module-groups", "validate-inputs",
    "terragrunt-info", "info", "find", "list", "dag", "hcl", "catalog", "scaffold", "help", "--version", "--help",
))


def _terraform(args: List[str], tool: str = "terraform") -> Classified:
    pos = [a for a in args if not a.startswith("-")]
    if tool == "terragrunt":
        pos = [a for a in pos if a not in ("run-all", "run", "stack", "exec")]
        if pos and pos[0] not in _TF_VERBS:
            return Classified(tool, "local" if pos[0] in _TG_LOCAL else "unknown", pos[0])
    if not pos:
        flags = [a for a in args if a in _TF_READ]
        return Classified(tool, "read", flags[0] if flags else "help")
    verb = pos[0].lower()
    sub = pos[1].lower() if len(pos) > 1 else ""
    if verb == "plan":
        return Classified(tool, "plan", "plan")
    if verb == "destroy":
        return Classified(tool, "destroy", "destroy")
    if verb == "apply":
        destroying = _has_flag(args, "-destroy", "--destroy")
        return Classified(tool, "destroy" if destroying else "mutate", "apply -destroy" if destroying else "apply")
    if verb == "output":
        leaky = _has_flag(args, "-json", "--json", "-raw", "--raw")
        return Classified(tool, "secret" if leaky else "read", "output -json/-raw" if leaky else "output")
    if verb == "state":
        if sub in ("list", "show"):
            return Classified(tool, "read", "state " + sub)
        if sub == "pull":
            return Classified(tool, "secret", "state pull")
        return Classified(tool, "mutate", "state " + sub)
    if verb == "workspace":
        if sub in ("list", "show", ""):
            return Classified(tool, "read", "workspace " + sub)
        if sub == "select":
            return Classified(tool, "local", "workspace select")
        return Classified(tool, "destroy" if sub == "delete" else "mutate", "workspace " + sub)
    if verb == "init":
        if _has_flag(args, "-migrate-state", "--migrate-state", "-force-copy", "--force-copy"):
            return Classified(tool, "mutate", "init -migrate-state")
        return Classified(tool, "local", "init")
    if verb == "providers":
        return Classified(tool, "local" if sub in ("lock", "mirror") else "read", "providers " + sub)
    if verb in _TF_READ:
        return Classified(tool, "read", verb)
    if verb in _TF_LOCAL:
        return Classified(tool, "local", verb)
    if verb in _TF_MUTATE:
        return Classified(tool, "mutate", verb)
    return Classified(tool, "unknown", verb)


# ------------------------------------------------------- gcloud / azure ---

_GENERIC_READ = re.compile(
    r"^(list|describe|get|lookup|info|search|read|tail|show|check|validate|diff|explain|help|version|exists|"
    r"query|find|summarize|what-if|print-settings|test-iam-permissions|get-iam-policy|"
    r"list-[a-z\-]+|describe-[a-z\-]+|show-[a-z\-]+|get-[a-z\-]+)$")
_GENERIC_DESTROY = re.compile(r"^(delete|remove|destroy|purge|rm)")
_GCLOUD_SECRET = re.compile(
    r"print-access-token|print-identity-token|print-refresh-token|secrets versions access|"
    r"service-accounts keys create|sign-jwt|sign-blob")
_GCLOUD_ACCESS = re.compile(r"\b(ssh|scp|start-iap-tunnel|connect-to-serial-port|proxy)\b")
_AZ_SECRET = re.compile(
    r"get-access-token|keyvault secret (show|download)|keyvault key download|keys list|list-keys|"
    r"connection-string|list-connection-strings|credential show|list-credentials|list-publishing|"
    r"expose-token|ad sp create-for-rbac|ad app credential|show-connection-string|sas|generate-sas")
_AZ_ACCESS = re.compile(r"^ssh\b|\b(run-command|bastion (ssh|tunnel|rdp)|container exec|command invoke|webapp ssh|serial-console)\b")


def _command_path(args: List[str]) -> List[str]:
    out = []
    for arg in args:
        if arg.startswith("-"):
            break
        out.append(arg.lower())
    return out


def _generic_verb(path: List[str]) -> str:
    """read|destroy|mutate from a `group subgroup verb [name]` command path.

    The verb is not always last (`instances delete my-vm`), so every word after
    the first group counts; a destroying verb anywhere wins.
    """
    words = path[1:] or path
    if any(_GENERIC_DESTROY.match(word) for word in words):
        return "destroy"
    if any(_GENERIC_READ.match(word) for word in words):
        return "read"
    return "mutate"


def _gcloud(args: List[str]) -> Classified:
    path = _command_path(args)
    joined = " ".join(path)
    if not path:
        return Classified("gcloud", "read", "help")
    if _GCLOUD_SECRET.search(joined):
        return Classified("gcloud", "secret", joined)
    if _GCLOUD_ACCESS.search(joined):
        return Classified("gcloud", "access", joined)
    if path[0] == "auth" or path[:2] == ["config", "set"] or path[:2] == ["config", "unset"]:
        return Classified("gcloud", "read" if path[-1] in ("list", "describe") else "auth", joined)
    if "get-credentials" in path:
        return Classified("gcloud", "local", joined)
    if path[:2] == ["storage", "cat"] or path[:2] == ["storage", "cp"]:
        return Classified("gcloud", "data", joined)
    return Classified("gcloud", _generic_verb(path), joined)


def _az(args: List[str]) -> Classified:
    path = _command_path(args)
    joined = " ".join(path)
    flags = " ".join(a for a in args if a.startswith("-")).lower()
    if not path:
        return Classified("az", "read", "help")
    if _AZ_SECRET.search(joined) or "--expose-token" in flags:
        return Classified("az", "secret", joined)
    if _AZ_ACCESS.search(joined):
        return Classified("az", "access", joined)
    if path[0] in ("login", "logout", "configure") or path[:2] == ["account", "set"]:
        return Classified("az", "auth", joined)
    if "get-credentials" in path:
        return Classified("az", "local", joined)
    return Classified("az", _generic_verb(path), joined)


# ------------------------------------------------------- everything else ---

# tool -> (read/local verbs, plan verbs, destroy verbs); anything else mutates.
_SIMPLE_TOOLS: Dict[str, Tuple[FrozenSet[str], FrozenSet[str], FrozenSet[str]]] = {
    "pulumi": (frozenset(("stack", "whoami", "version", "about", "config", "logs", "plugin", "help", "schema", "org")),
               frozenset(("preview",)), frozenset(("destroy",))),
    "cdk": (frozenset(("synth", "synthesize", "ls", "list", "doctor", "context", "metadata", "docs", "notices", "version", "acknowledge", "init")),
            frozenset(("diff",)), frozenset(("destroy",))),
    "cdktf": (frozenset(("synth", "get", "list", "convert", "debug", "provider", "init")), frozenset(("diff", "plan")), frozenset(("destroy",))),
    "sam": (frozenset(("validate", "build", "local", "init", "list", "logs", "traces", "docs")), frozenset(), frozenset(("delete",))),
    "serverless": (frozenset(("print", "info", "package", "logs", "metrics", "plugin", "doctor", "help")), frozenset(), frozenset(("remove",))),
    "sls": (frozenset(("print", "info", "package", "logs", "metrics", "plugin", "doctor", "help")), frozenset(), frozenset(("remove",))),
    "eksctl": (frozenset(("get", "version", "info", "help", "completion")), frozenset(), frozenset(("delete",))),
    "argocd": (frozenset(("version", "help", "context", "completion")), frozenset(), frozenset()),
    "flux": (frozenset(("get", "logs", "stats", "tree", "trace", "version", "check", "events", "export", "completion")),
             frozenset(("diff",)), frozenset(("delete", "uninstall"))),
    "kops": (frozenset(("get", "validate", "version", "completion", "toolbox")), frozenset(), frozenset(("delete",))),
    "copilot": (frozenset(("app", "env", "svc", "job", "pipeline", "version", "docs", "completion")), frozenset(), frozenset()),
}
_ARGOCD_READ = frozenset(("get", "list", "diff", "history", "manifests", "logs", "resources", "get-user-info", "can-i", "wait"))
_SECRET_COMMANDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("op", ("read", "item", "inject", "document")), ("doppler", ("secrets",)), ("sops", ("-d", "--decrypt", "decrypt", "exec-env", "exec-file")),
    ("age", ("-d", "--decrypt")), ("gpg", ("-d", "--decrypt", "--export-secret-keys")), ("pass", ("show", "")),
    ("chamber", ("read", "export", "env", "list")), ("security", ("find-generic-password", "find-internet-password", "dump-keychain")),
    ("secret-tool", ("lookup", "search")), ("vault", ("read", "kv", "print")), ("bw", ("get", "list", "export")),
    ("lpass", ("show", "export")), ("keyring", ("get",)), ("kubeseal", ("--recovery-unseal",)),
    ("aws-vault", ("export",)), ("gopass", ("show", "cat")), ("infisical", ("secrets", "export")),
)
_ACCESS_TOOLS = frozenset(("ssh", "scp", "sftp", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "mosh", "autossh", "sshpass", "k9s", "teleport", "tsh", "sshuttle"))
_DB_CLIENTS = frozenset(("psql", "mysql", "mariadb", "mongosh", "mongo", "redis-cli", "valkey-cli", "sqlcmd", "cqlsh", "clickhouse-client", "pgcli", "mycli", "pg_dump", "pg_dumpall", "mysqldump", "mongodump", "pg_restore", "mongorestore"))
_LOCAL_HOST = re.compile(r"^(localhost|127\.0\.0\.1|::1|0\.0\.0\.0|host\.docker\.internal|[a-z0-9_\-]+)$", re.I)


def _simple(tool: str, args: List[str]) -> Classified:
    read, plan, destroy = _SIMPLE_TOOLS[tool]
    path = _command_path(args)
    verb = path[0] if path else "help"
    sub = path[1] if len(path) > 1 else ""
    label = ("%s %s" % (verb, sub)).strip()
    if tool == "argocd":
        if verb in ("login", "logout", "relogin"):
            return Classified(tool, "auth", label)
        if verb in read or sub in _ARGOCD_READ:
            return Classified(tool, "read", label)
        return Classified(tool, "destroy" if sub in ("delete", "terminate-op") else "mutate", label)
    if tool == "pulumi":
        if _has_flag(args, "--show-secrets") or (verb == "stack" and sub == "export"):
            return Classified(tool, "secret", label)
        if verb == "stack" and sub in ("rm", "init", "import", "rename", "change-secrets-provider"):
            return Classified(tool, "destroy" if sub == "rm" else "mutate", label)
        if verb == "config" and sub in ("set", "set-all", "rm", "rm-all", "cp", "refresh"):
            return Classified(tool, "local", label)
    if tool == "eksctl" and verb == "utils":
        return Classified(tool, "local" if sub in ("write-kubeconfig", "describe-stacks", "schema") else "mutate", label)
    if tool == "copilot":
        if sub in ("ls", "show", "status", "logs", "package") or verb in ("version", "docs", "completion"):
            return Classified(tool, "read", label)
        if sub == "exec":
            return Classified(tool, "access", label)
        return Classified(tool, "destroy" if sub == "delete" else "mutate", label)
    if verb in plan:
        return Classified(tool, "plan", label)
    if verb in destroy:
        return Classified(tool, "destroy", label)
    if verb in read or verb in ("help", "--help", "--version", "-h"):
        return Classified(tool, "read", label)
    return Classified(tool, "mutate", label)


def _db_client(tool: str, cmd: Cmd) -> Optional[Classified]:
    host = None
    args = cmd.argv[1:]
    for index, arg in enumerate(args):
        if arg in ("-h", "--host", "--hostname") and index + 1 < len(args):
            host = args[index + 1]
        elif arg.startswith("--host="):
            host = arg.split("=", 1)[1]
        elif "://" in arg:
            match = re.search(r"://(?:[^@/]*@)?([^:/?]+)", arg)
            host = match.group(1) if match else host
    for key in ("PGHOST", "MYSQL_HOST", "REDIS_HOST"):
        host = host or cmd.env.get(key)
    if host is None or _LOCAL_HOST.match(host):
        return None  # local development database
    return Classified(tool, "data", "remote host %s" % host)


def classify_cloud(cmd: Cmd) -> Optional[Classified]:
    """Category for a cloud/infrastructure command, or None for anything else."""
    name, args = cmd.name, cmd.argv[1:]
    if not name:
        return None
    if name in ("aws", "awslocal"):
        return _aws(args) if name == "aws" else None
    if name in ("kubectl", "oc"):
        return _kubectl(args, name)
    if name == "helm":
        return _helm(args)
    if name in ("terraform", "tofu", "terragrunt"):
        return _terraform(args, name)
    if name == "gcloud":
        return _gcloud(args)
    if name == "az":
        return _az(args)
    if name in _SIMPLE_TOOLS:
        return _simple(name, args)
    if name in ("gsutil",):
        verb = (_command_path(args) or ["help"])[0]
        if verb in ("ls", "du", "stat", "version", "help", "hash"):
            return Classified(name, "read", verb)
        return Classified(name, "data" if verb in ("cat", "cp") else "mutate", verb)
    if name == "bq":
        verb = (_command_path(args) or ["help"])[0]
        return Classified(name, "read" if verb in ("ls", "show", "help", "version") else ("data" if verb == "head" else "mutate"), verb)
    if name in ("ansible-playbook", "ansible"):
        if _has_flag(args, "--list-hosts", "--list-tasks", "--syntax-check", "--list-tags"):
            return Classified(name, "read", "list")
        return Classified(name, "plan" if _has_flag(args, "--check", "-C") else "mutate", "run")
    if name in ("docker", "podman", "nerdctl", "crane", "skopeo", "oras"):
        verb = (_command_path(args) or [""])[0]
        if verb in ("push", "copy", "tag") and name in ("docker", "podman", "nerdctl") and verb != "tag":
            return Classified(name, "publish", verb)
        if verb in ("push", "copy") and name in ("crane", "skopeo", "oras"):
            return Classified(name, "publish", verb)
        if verb in ("login", "logout"):
            return Classified(name, "auth", verb)
        return None
    if name == "gh" and args[:2] == ["auth", "token"]:
        return Classified(name, "secret", "auth token")
    for tool, verbs in _SECRET_COMMANDS:
        if name != tool:
            continue
        path = _command_path(args)
        first = path[0] if path else ""
        if first in verbs or any(flag in verbs for flag in args if flag.startswith("-")):
            if tool == "vault" and first == "kv" and (path[1:2] or [""])[0] not in ("get", ""):
                return Classified(tool, "mutate" if path[1] in ("put", "patch", "delete", "destroy", "undelete") else "read", " ".join(path[:2]))
            if tool == "chamber" and first == "list":
                return Classified(tool, "read", "list")
            if tool == "doppler" and "--only-names" in args:
                return Classified(tool, "read", "secrets --only-names")
            return Classified(tool, "secret", (first or "decrypt"))
        return None
    if name in _ACCESS_TOOLS:
        return Classified(name, "access", name)
    if name == "rsync" and any(":" in a and not a.startswith("-") for a in args):
        return Classified(name, "access", "remote sync")
    if name in _DB_CLIENTS:
        return _db_client(name, cmd)
    return None


# -------------------------------------------------------------------- git ---

_GIT_GLOBAL_ARG = frozenset(("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env"))
_GIT_READ = frozenset((
    "status", "log", "diff", "show", "rev-parse", "rev-list", "ls-files", "ls-tree", "ls-remote", "blame",
    "annotate", "describe", "shortlog", "cat-file", "merge-base", "name-rev", "for-each-ref", "fetch", "grep",
    "check-ignore", "check-attr", "count-objects", "whatchanged", "var", "version", "help", "diff-tree",
    "diff-index", "diff-files", "show-ref", "show-branch", "range-diff", "cherry", "verify-commit", "verify-tag",
    "archive", "symbolic-ref", "check-ref-format", "merge-tree", "--version", "--help",
))
_GIT_DESTRUCTIVE = frozenset(("filter-branch", "filter-repo", "prune", "replace"))
_BRANCH_LIST_FLAGS = frozenset((
    "-a", "-r", "-v", "-vv", "--list", "-l", "--show-current", "--contains", "--no-contains", "--merged",
    "--no-merged", "--format", "--sort", "--all", "--remotes", "--verbose", "--points-at", "--column", "--color",
))
_PUSH_ARG = frozenset(("-o", "--push-option", "--repo", "--receive-pack", "--exec"))


def _short_flag(flags: List[str], letter: str) -> bool:
    return any(f.startswith("-") and not f.startswith("--") and letter in f[1:] for f in flags)


def classify_git(cmd: Cmd) -> Tuple[str, Dict[str, Any]]:
    """Return (category, detail) for a git command."""
    detail: Dict[str, Any] = {"cwd": None, "sub": ""}
    args = cmd.argv[1:]
    rest: List[str] = []
    index = 0
    bypass = False
    while index < len(args):
        arg = args[index]
        if arg in _GIT_GLOBAL_ARG and index + 1 < len(args):
            value = args[index + 1]
            if arg == "-C":
                detail["cwd"] = value
            if arg == "-c" and re.match(r"(?i)core\.hookspath=|commit\.gpgsign=false|core\.fsmonitor=", value):
                bypass = True
            index += 2
            continue
        if arg.startswith("-") and not rest:
            index += 1
            if arg in ("--version", "--help"):
                rest.append(arg)
            continue
        rest = args[index:]
        break
    if not rest:
        return "read", detail
    sub, tail = rest[0], rest[1:]
    detail["sub"] = sub
    flags = [a for a in tail if a.startswith("-") and a != "--"]
    pos = [a for a in tail if not a.startswith("-")]
    if bypass:
        return "bypass", dict(detail, why="-c override that disables hooks or signing")

    if sub == "push":
        pos = _positionals(tail, _PUSH_ARG)
        lease = any(f.startswith("--force-with-lease") or f.startswith("--force-if-includes") for f in flags)
        force = "--force" in flags or _short_flag(flags, "f")
        delete = "--delete" in flags or _short_flag(flags, "d")
        dests: List[str] = []
        for spec in pos[1:]:
            if spec.startswith("+"):
                force, spec = True, spec[1:]
            if ":" in spec:
                source, spec = spec.split(":", 1)
                if not source:
                    delete = True
            if spec.startswith("refs/tags/"):
                continue
            dests.append(spec[len("refs/heads/"):] if spec.startswith("refs/heads/") else spec)
        detail.update(force=force, lease=lease, delete=delete, dests=dests or ["HEAD"],
                      everything=any(f in ("--all", "--mirror", "--branches") for f in flags))
        if "--no-verify" in flags:
            return "bypass", dict(detail, why="push --no-verify")
        return "push", detail
    if sub == "commit":
        if "--no-verify" in flags or _short_flag(flags, "n"):
            return "bypass", dict(detail, why="commit --no-verify")
        return "commit", detail
    if sub in ("merge", "pull", "cherry-pick", "revert", "am", "rebase") and "--no-verify" in flags:
        return "bypass", dict(detail, why="%s --no-verify" % sub)
    if sub == "add":
        detail["paths"] = pos
        detail["forced"] = "--force" in flags or _short_flag(flags, "f")
        return "add", detail
    if sub == "reset":
        return ("destructive" if "--hard" in flags else "write"), dict(detail, why="reset --hard discards work")
    if sub == "clean":
        if "--dry-run" in flags or _short_flag(flags, "n"):
            return "read", detail
        return "destructive", dict(detail, why="clean deletes untracked files")
    if sub == "checkout":
        discards = "--" in tail or "." in pos or "--force" in flags or _short_flag(flags, "f")
        return ("destructive" if discards else "write"), dict(detail, why="checkout discards local changes")
    if sub == "restore":
        staged_only = "--staged" in flags and "--worktree" not in flags and not _short_flag(flags, "W")
        return ("write" if staged_only else "destructive"), dict(detail, why="restore discards local changes")
    if sub == "switch":
        discards = "--discard-changes" in flags or "--force" in flags or _short_flag(flags, "f")
        return ("destructive" if discards else "write"), dict(detail, why="switch --discard-changes")
    if sub == "branch":
        if _short_flag(flags, "D") or ("--delete" in flags and "--force" in flags):
            return "destructive", dict(detail, why="force-deletes a branch")
        if not pos or any(f.split("=")[0] in _BRANCH_LIST_FLAGS for f in flags):
            return "read", detail
        return "write", detail
    if sub == "tag":
        listing = not pos or any(f in ("-l", "--list", "--contains", "--points-at", "--sort", "-n") for f in flags)
        return ("read" if listing and not _short_flag(flags, "d") else "write"), detail
    if sub == "stash":
        action = pos[0] if pos else "push"
        if action in ("list", "show"):
            return "read", detail
        return ("destructive" if action in ("drop", "clear") else "write"), dict(detail, why="stash %s" % action)
    if sub == "reflog":
        action = pos[0] if pos else "show"
        return ("destructive" if action in ("expire", "delete") else "read"), dict(detail, why="reflog %s" % action)
    if sub == "remote":
        return ("read" if not pos or pos[0] in ("show", "get-url") else "write"), detail
    if sub == "config":
        setting = len(pos) >= 2 or any(f in ("--unset", "--unset-all", "--add", "--replace-all", "--edit", "-e") for f in flags)
        if any("hookspath" in a.lower() for a in tail) and setting:
            return "bypass", dict(detail, why="changes core.hooksPath")
        if not setting:
            return "read", detail
        if "--global" in flags or "--system" in flags:
            return "config-global", detail
        return "write", detail
    if sub == "worktree":
        return ("read" if (pos[:1] or ["list"])[0] == "list" else "worktree"), detail
    if sub == "submodule":
        return ("read" if (pos[:1] or ["status"])[0] in ("status", "summary") else "write"), detail
    if sub == "gc":
        return ("destructive" if any(f.startswith("--prune") for f in flags) else "write"), dict(detail, why="gc --prune")
    if sub == "update-ref":
        return ("destructive" if _short_flag(flags, "d") else "write"), dict(detail, why="update-ref -d")
    if sub == "apply":
        return ("read" if any(f in ("--check", "--stat", "--numstat", "--summary") for f in flags) else "write"), detail
    if sub in _GIT_DESTRUCTIVE:
        return "destructive", dict(detail, why="%s rewrites history" % sub)
    if sub in _GIT_READ:
        return "read", detail
    return "write", detail


# --------------------------------------------------------------------- gh ---

_GH_ARG = frozenset(("-R", "--repo", "--hostname"))
_GH_READ: Dict[str, FrozenSet[str]] = {
    "pr": frozenset(("view", "list", "diff", "checks", "status")),
    "issue": frozenset(("view", "list", "status")),
    "repo": frozenset(("view", "list")),
    "run": frozenset(("view", "list", "watch", "download")),
    "workflow": frozenset(("view", "list")),
    "release": frozenset(("view", "list", "download")),
    "label": frozenset(("list",)), "ruleset": frozenset(("view", "list", "check")),
    "cache": frozenset(("list",)), "variable": frozenset(("list", "get")), "secret": frozenset(("list",)),
    "gist": frozenset(("view", "list")), "org": frozenset(("list",)),
    "project": frozenset(("view", "list", "field-list", "item-list")),
    "codespace": frozenset(("list", "view")), "extension": frozenset(("list", "search")),
    "alias": frozenset(("list",)), "config": frozenset(("get", "list")), "attestation": frozenset(("verify",)),
    "auth": frozenset(("status",)), "search": frozenset(("code", "commits", "issues", "prs", "repos")),
}
_GH_ROUTINE_WRITE: Dict[str, FrozenSet[str]] = {
    "pr": frozenset(("edit", "ready", "close", "reopen", "checkout", "update-branch", "lock", "unlock")),
    "issue": frozenset(("create", "edit", "close", "reopen", "develop", "pin", "unpin", "lock", "unlock")),
    "run": frozenset(("rerun", "cancel")), "label": frozenset(("create", "edit", "clone")),
    "repo": frozenset(("clone", "sync", "set-default")), "gist": frozenset(("create", "edit", "clone")),
    "cache": frozenset(("delete",)),
}


def classify_gh(cmd: Cmd) -> Tuple[str, str]:
    """Return (category, label): read|secret|comment|pr-create|pr-merge|write|admin."""
    args = cmd.argv[1:]
    pos = _positionals(args, _GH_ARG)
    if not pos or pos[0] in ("help", "status", "browse", "version", "completion") or _has_flag(args, "--version", "--help"):
        return "read", " ".join(pos[:2])
    group = pos[0].lower()
    verb = pos[1].lower() if len(pos) > 1 else ""
    label = ("%s %s" % (group, verb)).strip()
    if group == "auth":
        if verb == "token" or (verb == "status" and (_has_flag(args, "--show-token") or "-t" in args)):
            return "secret", label
        return ("read" if verb == "status" else "admin"), label
    if group == "api":
        method = "GET"
        for index, arg in enumerate(args):
            if arg in ("-X", "--method") and index + 1 < len(args):
                method = args[index + 1].upper()
            elif arg.startswith("--method="):
                method = arg.split("=", 1)[1].upper()
            elif arg.startswith("-X") and len(arg) > 2:
                method = arg[2:].upper()
        if any(re.search(r"/pulls/[^/]+/(merge|reviews)\b|/merges\b", arg) for arg in pos[1:]) and method != "GET":
            return "pr-merge", "api %s (merge or review endpoint)" % method
        body = _has_flag(args, "-f", "-F", "--field", "--raw-field", "--input")
        if method == "GET" and (not body or _has_flag(args, "-X", "--method")):
            return "read", "api GET"
        if "graphql" in pos[1:2] and not re.search(r"\bmutation\b", " ".join(args)):
            return "read", "api graphql query"
        return "admin", "api %s" % ("POST" if method == "GET" else method)
    if group == "pr":
        if verb == "create":
            return "pr-create", label
        if verb == "merge":
            return "pr-merge", label
        if verb == "review":
            if _has_flag(args, "--approve", "-a"):
                return "pr-merge", "pr review --approve"
            return "comment", label
        if verb == "comment":
            return "comment", label
    if group == "issue" and verb == "comment":
        return "comment", label
    if verb in _GH_READ.get(group, frozenset()):
        return "read", label
    if verb in _GH_ROUTINE_WRITE.get(group, frozenset()):
        return "write", label
    return "admin", label


# -------------------------------------------------------------------- MCP ---

_MCP_READ_VERBS = frozenset((
    "get", "list", "search", "read", "fetch", "find", "query", "describe", "view", "show", "lookup", "check",
    "count", "whoami", "guide", "authenticate", "complete", "download", "export", "open", "watch", "status",
    "validate", "preview", "explain", "diff", "resolve",
))
_MCP_WRITE_VERBS = frozenset((
    "create", "update", "delete", "remove", "merge", "push", "write", "edit", "add", "set", "transition",
    "assign", "close", "reopen", "approve", "send", "post", "upload", "fork", "rename", "move", "archive",
    "trash", "label", "unlabel", "execute", "run", "deploy", "apply", "invoke", "publish", "share", "reply",
    "forward", "comment", "submit", "dismiss", "lock", "unlock", "transfer", "import", "link", "unlink",
    "put", "patch", "insert", "drop", "revoke", "grant", "enable", "disable", "trigger", "cancel", "rerun",
    "mark", "untrash", "unmark", "copy", "draft", "mutation", "mutate", "bash", "exec", "start", "stop",
    "restart", "terminate", "destroy", "replace", "commit", "boost", "activate", "duplicate", "finalize",
))
_MCP_WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")
_MCP_MERGE = re.compile(r"merge[_\-]?pull|merge[_\-]?pr|approve[_\-]?pull|approve[_\-]?pr|mergepullrequest", re.I)


def classify_mcp(tool_name: str) -> Tuple[str, str]:
    """Return (category, tool) for an MCP tool name: read|write|merge.

    MCP tools are named verb-first almost without exception, so the leading
    verb decides; only when it is unfamiliar does any write verb in the name count.
    """
    tool = tool_name.split("__", 2)[-1] if tool_name.startswith("mcp__") else tool_name
    if _MCP_MERGE.search(tool):
        return "merge", tool
    words = [word.lower() for word in _MCP_WORDS.findall(tool)]
    if not words:
        return "read", tool
    if words[0] in _MCP_READ_VERBS:
        return "read", tool
    if words[0] in _MCP_WRITE_VERBS or any(word in _MCP_WRITE_VERBS for word in words[1:]):
        return "write", tool
    return "read", tool
