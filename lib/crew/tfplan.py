"""Summarise a Terraform plan without ever printing attribute values.

Reads `terraform show -json` output and reports what would be created,
changed, replaced and destroyed - by address only, so sensitive values in the
plan never reach the conversation. Destroying or replacing a stateful resource
is a blocker: the engineer stops and the human decides.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

from . import util

STATEFUL_TYPES = frozenset((
    "aws_db_instance", "aws_rds_cluster", "aws_rds_cluster_instance", "aws_rds_global_cluster", "aws_dynamodb_table",
    "aws_s3_bucket", "aws_efs_file_system", "aws_ebs_volume", "aws_elasticache_cluster", "aws_elasticache_replication_group",
    "aws_opensearch_domain", "aws_elasticsearch_domain", "aws_redshift_cluster", "aws_kms_key", "aws_kinesis_stream",
    "aws_msk_cluster", "aws_mq_broker", "aws_docdb_cluster", "aws_neptune_cluster", "aws_secretsmanager_secret",
    "aws_eks_cluster", "aws_cognito_user_pool", "aws_route53_zone", "aws_backup_vault", "aws_ecr_repository",
    "aws_cloudwatch_log_group", "aws_qldb_ledger", "aws_memorydb_cluster", "aws_sqs_queue", "aws_lb", "aws_alb",
    "google_sql_database_instance", "google_storage_bucket", "google_container_cluster", "google_kms_crypto_key",
    "google_bigquery_dataset", "google_spanner_instance", "google_redis_instance",
    "azurerm_storage_account", "azurerm_kubernetes_cluster", "azurerm_key_vault", "azurerm_mssql_database",
    "azurerm_mssql_server", "azurerm_postgresql_flexible_server", "azurerm_cosmosdb_account", "azurerm_redis_cache",
    "kubernetes_persistent_volume", "kubernetes_persistent_volume_claim", "kubernetes_namespace", "helm_release",
))
_STATEFUL_PREFIXES = ("aws_fsx_", "aws_timestreamwrite_", "azurerm_mysql_", "azurerm_postgresql_", "aws_rds_")
_SENSITIVE_MARKERS = ("_iam_", "security_group", "_policy", "public_access", "_kms_", "network_acl", "_acl", "firewall",
                      "role_binding", "_trust", "_listener", "route53_record", "cloudfront_distribution", "_waf", "vpc_peering")


def _is_stateful(resource_type: str) -> bool:
    return resource_type in STATEFUL_TYPES or resource_type.startswith(_STATEFUL_PREFIXES)


def _action(actions: List[str]) -> str:
    actions = list(actions or [])
    if "delete" in actions and "create" in actions:
        return "replace"
    for name, label in (("create", "create"), ("update", "update"), ("delete", "destroy"), ("read", "read"), ("forget", "forget")):
        if name in actions:
            return label
    return "no-op"


def summarise(plan: Dict[str, Any]) -> Dict[str, Any]:
    counts = {"create": 0, "update": 0, "replace": 0, "destroy": 0, "forget": 0}
    changes: List[Dict[str, Any]] = []
    blockers: List[str] = []
    attention: List[str] = []
    for change in plan.get("resource_changes") or []:
        if change.get("mode") == "data":
            continue
        action = _action((change.get("change") or {}).get("actions") or [])
        if action in ("no-op", "read"):
            continue
        address = str(change.get("address") or "")
        rtype = str(change.get("type") or "")
        counts[action] = counts.get(action, 0) + 1
        entry = {"address": address, "type": rtype, "action": action}
        reasons = (change.get("action_reason") or "")
        if reasons:
            entry["reason"] = reasons
        changes.append(entry)
        if action in ("destroy", "replace", "forget") and _is_stateful(rtype):
            blockers.append("%s %s (stateful: data loss or downtime risk)" % (action, address))
        elif any(marker in rtype for marker in _SENSITIVE_MARKERS):
            attention.append("%s %s (identity/network exposure - review the diff)" % (action, address))
    drift = [str(item.get("address")) for item in plan.get("resource_drift") or []
             if _action((item.get("change") or {}).get("actions") or []) not in ("no-op", "read")]
    return {
        "counts": counts, "changes": changes, "blockers": blockers, "attention": attention, "drift": drift,
        "terraform_version": plan.get("terraform_version"), "errored": bool(plan.get("errored")),
        "summary_line": "Plan summary: add=%d change=%d replace=%d destroy=%d" % (
            counts["create"], counts["update"], counts["replace"], counts["destroy"]),
    }


def load(source: str, directory: Optional[str] = None, stdin_text: Optional[str] = None) -> Dict[str, Any]:
    """Load a plan from `-` (stdin JSON), a JSON file, or a binary plan file."""
    if source == "-":
        return json.loads(stdin_text or "{}")
    path = source if os.path.isabs(source) else os.path.join(directory or os.getcwd(), source)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (ValueError, UnicodeDecodeError):
        pass
    binary = "terraform" if util.which("terraform") else "tofu"
    rc, out, err = util.run([binary, "show", "-json", path], cwd=directory or os.path.dirname(path) or None, timeout=300)
    if rc != 0:
        raise ValueError("`%s show -json` failed: %s" % (binary, util.truncate(err, 300)))
    return json.loads(out)


def render(summary: Dict[str, Any], limit: int = 60) -> str:
    lines = [summary["summary_line"], ""]
    if summary["errored"]:
        lines += ["**The plan errored - it is incomplete.**", ""]
    if summary["blockers"]:
        lines += ["### BLOCKERS - stop and ask a human", ""] + ["- %s" % item for item in summary["blockers"]] + [""]
    if summary["attention"]:
        lines += ["### Needs a careful look", ""] + ["- %s" % item for item in summary["attention"][:limit]] + [""]
    if summary["drift"]:
        lines += ["### Drift detected outside Terraform", ""] + ["- %s" % item for item in summary["drift"][:limit]] + [""]
    if summary["changes"]:
        lines += ["### Changes", "", "| Action | Address |", "|---|---|"]
        order = {"destroy": 0, "replace": 1, "forget": 2, "update": 3, "create": 4}
        for change in sorted(summary["changes"], key=lambda c: (order.get(c["action"], 9), c["address"]))[:limit]:
            lines.append("| %s | `%s` |" % (change["action"], change["address"]))
        if len(summary["changes"]) > limit:
            lines.append("| … | %d more |" % (len(summary["changes"]) - limit))
    else:
        lines.append("No resource changes.")
    return "\n".join(lines) + "\n"


def run_plan(directory: str, var_file: str = "", extra_args: Optional[List[str]] = None, scratch: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], str]:
    """Run `terraform plan` (never apply) and return (summary, error)."""
    binary = "terraform" if util.which("terraform") else ("tofu" if util.which("tofu") else "")
    if not binary:
        return None, "terraform is not installed"
    import tempfile
    out_dir = scratch or tempfile.mkdtemp(prefix="crew-plan-")
    plan_file = os.path.join(out_dir, "plan.tfplan")
    env = dict(os.environ, TF_IN_AUTOMATION="1", TF_INPUT="0")
    cmd = [binary, "plan", "-input=false", "-lock=false", "-no-color", "-out=" + plan_file]
    if var_file:
        cmd.append("-var-file=" + var_file)
    cmd += list(extra_args or [])
    rc, _, err = util.run(cmd, cwd=directory, timeout=1500, env=env)
    if rc != 0:
        return None, "terraform plan failed in %s: %s" % (directory, util.truncate(err, 400))
    try:
        return summarise(load(plan_file, directory)), ""
    except ValueError as exc:
        return None, str(exc)
    finally:
        try:
            os.unlink(plan_file)  # plan files embed sensitive values
        except OSError:
            pass
