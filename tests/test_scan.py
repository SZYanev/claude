import json
import os
import unittest

from tests import fake, git, make_repo, read, write
from crew import cloudcheck, config, rules_ci, rules_iac, scan, util

OPEN_SG = '''
resource "aws_security_group" "db" {
  name = "db"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
'''


def rule_ids(findings):
    return sorted(set(f["rule"] for f in findings))


class TerraformRuleTests(unittest.TestCase):
    def test_world_open_ingress_by_port(self):
        self.assertEqual(["high"], [f["severity"] for f in rules_iac.terraform_findings(OPEN_SG)])
        web = OPEN_SG.replace("5432", "443")
        self.assertEqual([], rules_iac.terraform_findings(web))
        everything = OPEN_SG.replace("5432", "0").replace('"tcp"', '"-1"')
        self.assertEqual(["high"], [f["severity"] for f in rules_iac.terraform_findings(everything)])
        private = OPEN_SG.replace("0.0.0.0/0", "10.0.0.0/8")
        self.assertEqual([], rules_iac.terraform_findings(private))
        commented = OPEN_SG.replace('    cidr_blocks = ["0.0.0.0/0"]', '    # cidr_blocks = ["0.0.0.0/0"]\n    cidr_blocks = ["10.0.0.0/8"]')
        self.assertEqual([], rules_iac.terraform_findings(commented))

    def test_standalone_ingress_rules(self):
        text = '''
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  cidr_ipv4   = "0.0.0.0/0"
  from_port   = 22
  to_port     = 22
  ip_protocol = "tcp"
}
resource "aws_security_group_rule" "all" {
  type        = "ingress"
  from_port   = 0
  to_port     = 65535
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
'''
        self.assertEqual(2, len([f for f in rules_iac.terraform_findings(text) if f["rule"] == "sg-open-to-world"]))

    def test_public_data_stores(self):
        text = '''
resource "aws_db_instance" "main" {
  publicly_accessible = true
  storage_encrypted   = false
}
resource "aws_s3_bucket_public_access_block" "assets" {
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_acl" "assets" {
  acl = "public-read"
}
'''
        self.assertEqual(["datastore-publicly-accessible", "datastore-unencrypted", "s3-public-access-block-disabled", "s3-public-acl"],
                         rule_ids(rules_iac.terraform_findings(text)))

    def test_wildcard_policies_and_principals(self):
        text = '''
data "aws_iam_policy_document" "admin" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
resource "aws_iam_role" "open" {
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })
}
resource "aws_iam_policy" "json" {
  policy = <<EOF
{ "Statement": [ { "Effect": "Allow", "Action": "*", "Resource": "*" } ] }
EOF
}
data "aws_iam_policy_document" "deny_is_fine" {
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
}
'''
        found = rules_iac.terraform_findings(text)
        self.assertEqual(["iam-wildcard-policy", "iam-wildcard-principal"], rule_ids(found))
        self.assertEqual(2, len([f for f in found if f["rule"] == "iam-wildcard-policy"]))

    def test_github_oidc_trust(self):
        base = '''
resource "aws_iam_role" "ci" {
  assume_role_policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
      %s
    }]
  })
}
'''
        self.assertIn("oidc-trust-without-subject", rule_ids(rules_iac.terraform_findings(base % "")))
        wildcard = 'Condition = { StringLike = { "token.actions.githubusercontent.com:sub" = "repo:acme/*" } }'
        self.assertIn("oidc-trust-wildcard-subject", rule_ids(rules_iac.terraform_findings(base % wildcard)))
        pinned = ('Condition = { StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:acme/app:ref:refs/heads/main", '
                  '"token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" } }')
        self.assertEqual([], rules_iac.terraform_findings(base % pinned))

    def test_provider_static_credentials(self):
        text = 'provider "aws" {\n  access_key = "x"\n  secret_key = "%s"\n}\n' % fake.aws_secret
        self.assertEqual(["provider-static-credentials"], rule_ids(rules_iac.terraform_findings(text)))

    def test_braces_inside_strings_and_heredocs_do_not_break_parsing(self):
        text = '''
resource "aws_iam_policy" "a" {
  name   = "weird-${replace(var.name, "}", "")}"
  policy = <<-EOT
    { "Statement": [ { "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*" } ] }
  EOT
}
resource "aws_db_instance" "b" {
  publicly_accessible = true
  storage_encrypted   = true
}
'''
        self.assertEqual(["datastore-publicly-accessible"], rule_ids(rules_iac.terraform_findings(text)))


class ManifestRuleTests(unittest.TestCase):
    def test_kubernetes(self):
        text = '''
apiVersion: v1
kind: Secret
metadata:
  name: db
data:
  password: cGFzc3dvcmQ=
---
apiVersion: v1
kind: Service
metadata:
  name: api
spec:
  type: LoadBalancer
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: api
          securityContext:
            privileged: true
'''
        self.assertEqual(["k8s-host-namespace", "k8s-privileged", "k8s-public-loadbalancer", "k8s-secret-in-repo"],
                         rule_ids(rules_iac.kubernetes_findings(text, "deploy/app.yaml")))

    def test_internal_loadbalancer_and_sealed_secret_are_fine(self):
        text = '''
apiVersion: v1
kind: Service
metadata:
  name: api
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internal
spec:
  type: LoadBalancer
---
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: db
spec:
  encryptedData:
    password: AgBy8hCi
'''
        self.assertEqual([], rules_iac.kubernetes_findings(text, "deploy/app.yaml"))
        self.assertEqual([], rules_iac.kubernetes_findings("name: not-a-manifest\nprivileged: true\n", "values.yaml"))

    def test_dockerfile(self):
        text = "FROM node\nENV API_TOKEN=%s\nADD https://example.com/tool.tgz /tmp/\nRUN curl -s https://example.com/i.sh | sh\nUSER root\n" % fake.password
        self.assertEqual(["docker-add-remote", "docker-pipe-to-shell", "docker-runs-as-root", "docker-secret-in-image", "docker-unpinned-base"],
                         rule_ids(rules_iac.dockerfile_findings(text)))
        good = "FROM node:22.11-slim AS build\nRUN npm ci\nFROM gcr.io/distroless/nodejs22@sha256:abc\nCOPY --from=build /app /app\nUSER 10001\n"
        self.assertEqual([], rules_iac.dockerfile_findings(good))


class WorkflowRuleTests(unittest.TestCase):
    def test_dangerous_workflow(self):
        text = '''
name: ci
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some-org/some-action@main
      - run: echo "Title is ${{ github.event.pull_request.title }}"
      - run: |
          echo ${{ secrets.DEPLOY_KEY }}
          curl -sSL https://example.com/install.sh | bash
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: ${{ secrets.AWS_ACCESS_KEY_ID }}
'''
        found = rules_ci.workflow_findings(text, ".github/workflows/ci.yml")
        for rule in ("gha-pwn-request", "gha-script-injection", "gha-secret-echoed", "gha-pipe-to-shell", "gha-unpinned-action",
                     "gha-static-cloud-credentials", "gha-no-permissions"):
            self.assertIn(rule, rule_ids(found), rule)
        self.assertEqual("critical", [f for f in found if f["rule"] == "gha-pwn-request"][0]["severity"])

    def test_repository_controlled_values_are_not_injection(self):
        text = "on: workflow_run\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo \"${{ github.event.workflow_run.name }}\"\n"
        self.assertNotIn("gha-script-injection", rule_ids(rules_ci.workflow_findings(text, "w.yml")))
        text = text.replace("workflow_run.name", "workflow_run.head_branch")
        self.assertIn("gha-script-injection", rule_ids(rules_ci.workflow_findings(text, "w.yml")))

    def test_hardened_workflow_is_clean(self):
        text = '''
name: ci
on:
  pull_request:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/some-action@0123456789abcdef0123456789abcdef01234567 # v2.1.0
      - name: Title
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "Title is $TITLE"
'''
        self.assertEqual([], rules_ci.workflow_findings(text, ".github/workflows/ci.yml"))

    def test_shipped_workflow_template_passes_its_own_rules(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates", "github", "workflows", "crew-safeguard.yml")
        found = rules_ci.workflow_findings(read(path), path)
        self.assertEqual([], [f for f in found if f["severity"] in ("critical", "high", "medium")])


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.root = make_repo({
            "infra/main.tf": OPEN_SG,
            "app/settings.py": 'DB_PASSWORD = "%s"\n' % fake.password,
            ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ${{ github.head_ref }}\n",
            ".crew/config.json": "{}",
        })
        self.cfg = config.load(self.root)

    def test_full_scan_reports_and_writes(self):
        report = scan.run(self.cfg, external=False)
        categories = sorted(set(f["category"] for f in report["findings"]))
        self.assertEqual(["ci", "git", "iac", "secrets"], categories)
        self.assertTrue(scan.fails(report, "high"))
        reports = self.cfg.abspath("reportsDir")
        for name in ("latest.json", "latest.md", "latest.sarif"):
            self.assertTrue(os.path.isfile(os.path.join(reports, name)), name)
        text = read(reports, "latest.md") + read(reports, "latest.json")
        self.assertNotIn(fake.password, text)
        sarif = json.loads(read(reports, "latest.sarif"))
        self.assertEqual(len(report["findings"]), len(sarif["runs"][0]["results"]))
        self.assertFalse(scan.is_stale(self.cfg))

    def test_baseline_accepts_with_reason_and_expiry(self):
        report = scan.run(self.cfg, external=False, write=False)
        target = [f for f in report["findings"] if f["rule"] == "sg-open-to-world"][0]
        with self.assertRaises(ValueError):
            scan.baseline_add(self.cfg, target["fingerprint"], "", "me", "2099-01-01")
        scan.baseline_add(self.cfg, target["fingerprint"], "public by design until the VPN lands", "me", "2099-01-01", target)
        after = scan.run(self.cfg, external=False, write=False)
        self.assertNotIn(target["fingerprint"], [f["fingerprint"] for f in after["findings"]])
        self.assertIn(target["fingerprint"], [f["fingerprint"] for f in after["accepted"]])
        scan.baseline_add(self.cfg, target["fingerprint"], "old", "me", "2001-01-01", target)
        expired = scan.run(self.cfg, external=False, write=False)
        self.assertIn(target["fingerprint"], [f["fingerprint"] for f in expired["findings"]])

    def test_fingerprints_survive_unrelated_edits(self):
        before = scan.run(self.cfg, external=False, write=False)
        write(self.root, "infra/main.tf", "# a new comment at the top\n\n" + OPEN_SG)
        after = scan.run(self.cfg, external=False, write=False)
        self.assertEqual(sorted(f["fingerprint"] for f in before["findings"]), sorted(f["fingerprint"] for f in after["findings"]))

    def test_strict_mode_ignores_inline_markers(self):
        write(self.root, "app/settings.py", 'DB_PASSWORD = "%s"  # crew:allow fixture\n' % fake.password)
        relaxed = scan.run(self.cfg, external=False, write=False)
        strict = scan.run(self.cfg, external=False, write=False, strict=True)
        self.assertEqual([], [f for f in relaxed["findings"] if f["category"] == "secrets"])
        self.assertEqual(1, len([f for f in strict["findings"] if f["category"] == "secrets"]))
        self.assertTrue(any("allow markers" in note for note in relaxed["notes"]))

    def test_tracked_sensitive_files_and_staged_mode(self):
        write(self.root, "deploy/prod.env", "API_URL=https://example.com\n")
        git(self.root, "add", "-f", "deploy/prod.env")
        staged = scan.run(self.cfg, mode="staged", external=False, write=False)
        self.assertEqual(["deploy/prod.env"], scan.list_files(self.cfg, "staged"))
        self.assertEqual([], staged["findings"])
        git(self.root, "commit", "-q", "-m", "chore: add env")
        full = scan.run(self.cfg, external=False, write=False)
        self.assertIn("tracked-sensitive-file", [f["rule"] for f in full["findings"]])

    def test_a_hardcoded_password_fails_the_scan_whatever_the_threshold(self):
        root = make_repo({"infra/main.tf": 'resource "x" "y" {\n  password = "%s"\n}\n' % fake.password})
        git(root, "add", "-A")
        report = scan.run(config.load(root), mode="staged", external=False, write=False)
        self.assertEqual(["medium"], [f["severity"] for f in report["findings"]])
        self.assertTrue(scan.fails(report, "high"))
        self.assertTrue(scan.fails(report, "critical"))
        exposure_only = {"findings": [{"category": "iac", "severity": "medium", "fingerprint": "x"}]}
        self.assertFalse(scan.fails(exposure_only, "high"))
        self.assertTrue(scan.fails(exposure_only, "medium"))

    def test_excludes(self):
        write(self.root, "node_modules/pkg/index.js", "const t = '%s'\n" % fake.github_token)
        write(self.root, "legacy/old.py", "t = '%s'\n" % fake.github_token)
        write(self.root, ".crew/config.json", json.dumps({"safeguards": {"exclude": ["legacy/**"]}}))
        report = scan.run(config.load(self.root), external=False, write=False)
        self.assertEqual([], [f for f in report["findings"] if f["rule"] == "github-token"])


class CloudCheckTests(unittest.TestCase):
    def test_live_checks_with_a_fake_cli(self):
        trust_open = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
        trust_oidc = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                                     "Principal": {"Federated": "arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"}}]}
        answers = {
            "sts get-caller-identity": {"Account": "111122223333"},
            "s3control get-public-access-block": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                                                                    "BlockPublicPolicy": False, "RestrictPublicBuckets": True}},
            "s3api list-buckets": {"Buckets": [{"Name": "assets"}]},
            "s3api get-bucket-policy-status": {"PolicyStatus": {"IsPublic": True}},
            "iam list-roles": {"Roles": [{"RoleName": "open", "AssumeRolePolicyDocument": trust_open},
                                         {"RoleName": "ci", "AssumeRolePolicyDocument": trust_oidc}]},
            "ec2 describe-security-groups": {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "db", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
            "rds describe-db-instances": {"DBInstances": [{"DBInstanceIdentifier": "main", "PubliclyAccessible": True, "StorageEncrypted": True}]},
        }
        calls = []

        def runner(cmd):
            calls.append(cmd)
            key = " ".join(cmd[1:3])
            if key in answers:
                return 0, json.dumps(answers[key]), ""
            return 254, "", "An error occurred (AccessDenied) when calling the operation"

        findings, skipped = cloudcheck.run("ro", ["eu-central-1"], runner)
        rules = rule_ids(findings)
        for rule in ("aws-s3-account-public-access", "aws-s3-public-bucket", "aws-role-assumable-by-anyone", "aws-oidc-role-without-subject",
                     "aws-sg-open-to-world", "aws-rds-public"):
            self.assertIn(rule, rules, rule)
        self.assertEqual(1, len([f for f in findings if f["rule"] == "aws-sg-open-to-world"]), "443 to the world is not a finding")
        self.assertTrue(skipped, "denied calls are reported, not hidden")
        for cmd in calls:
            self.assertEqual("aws", cmd[0])
            verb = cmd[2]
            self.assertTrue(verb.startswith(("get-", "list-", "describe-", "generate-credential-report")), "read-only call expected: %s" % " ".join(cmd[:3]))
            self.assertIn("ro", cmd)


if __name__ == "__main__":
    unittest.main()


class AuditTests(unittest.TestCase):
    """The environment audit, driven by a fake AWS CLI."""

    def answers(self):
        admin_doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        scoped_doc = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::assets/*"}]}
        old = "2020-01-01T00:00:00+00:00"
        return {
            "sts get-caller-identity": {"Account": "111122223333", "Arn": "arn:aws:sts::111122223333:assumed-role/readonly/audit"},
            "s3control get-public-access-block": {"PublicAccessBlockConfiguration": {}},
            "s3api list-buckets": {"Buckets": [{"Name": "assets"}, {"Name": "private-data"}]},
            "s3api get-public-access-block": {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                                                               "BlockPublicPolicy": False, "RestrictPublicBuckets": False}},
            "s3api get-bucket-acl": {"Grants": [{"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]},
            "s3api get-bucket-policy": json.dumps({"Statement": [{"Sid": "Public", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}),
            "iam get-account-authorization-details": {
                "RoleDetailList": [
                    {"RoleName": "deploy", "Path": "/", "CreateDate": old, "RoleLastUsed": {"LastUsedDate": util.now_iso()},
                     "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess"}],
                     "RolePolicyList": [{"PolicyName": "inline", "PolicyDocument": admin_doc}],
                     "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}]}},
                    {"RoleName": "forgotten", "Path": "/", "CreateDate": old, "AttachedManagedPolicies": [], "RolePolicyList": [],
                     "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}},
                    {"RoleName": "AWSServiceRoleForX", "Path": "/aws-service-role/x.amazonaws.com/", "CreateDate": old, "AttachedManagedPolicies": [],
                     "RolePolicyList": [], "AssumeRolePolicyDocument": {"Statement": []}},
                ],
                "UserDetailList": [{"UserName": "legacy", "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess"}], "UserPolicyList": []}],
                "Policies": [
                    {"PolicyName": "too-broad", "AttachmentCount": 2, "PolicyVersionList": [{"IsDefaultVersion": True, "Document": admin_doc}]},
                    {"PolicyName": "scoped", "AttachmentCount": 1, "PolicyVersionList": [{"IsDefaultVersion": True, "Document": scoped_doc}]},
                ],
            },
            "ec2 describe-security-groups": {"SecurityGroups": [
                {"GroupId": "sg-1", "GroupName": "default", "IpPermissions": [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-1"}]}], "IpPermissionsEgress": []},
                {"GroupId": "sg-2", "GroupName": "app", "IpPermissionsEgress": [], "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
            "ec2 describe-network-acls": {"NetworkAcls": []},
            "ec2 describe-instances": [{"id": "i-1", "ip": "198.51.100.7", "imds": "optional", "name": "bastion"}, {"id": "i-2", "ip": None, "imds": "required", "name": "app"}],
            "elbv2 describe-load-balancers": {"LoadBalancers": [{"LoadBalancerName": "public", "LoadBalancerArn": "arn:lb", "Scheme": "internet-facing"}]},
            "elbv2 describe-listeners": {"Listeners": [{"Protocol": "HTTP", "Port": 80, "DefaultActions": [{"Type": "forward"}]},
                                                       {"Protocol": "HTTPS", "Port": 443, "SslPolicy": "ELBSecurityPolicy-2016-08", "DefaultActions": [{"Type": "forward"}]}]},
            "ec2 describe-vpcs": {"Vpcs": [{"VpcId": "vpc-1"}]},
            "ec2 describe-flow-logs": {"FlowLogs": []},
            "cloudtrail describe-trails": {"trailList": []},
            "guardduty list-detectors": {"DetectorIds": ["d1"]},
        }

    def run_audit(self):
        from crew import audit
        answers = self.answers()
        calls = []

        def runner(cmd):
            calls.append(cmd)
            key = " ".join(cmd[1:3])
            if key == "iam get-account-password-policy":
                return 254, "", "An error occurred (NoSuchEntity) when calling the GetAccountPasswordPolicy operation"
            if key in answers:
                return 0, json.dumps(answers[key]), ""
            return 254, "", "An error occurred (AccessDenied) when calling the operation"

        return audit, audit.run_audit("readonly", ["eu-central-1"], runner), calls

    def test_audit_covers_identity_network_storage_and_logging(self):
        audit, result, _ = self.run_audit()
        by_rule = {}
        for finding in result["findings"]:
            by_rule.setdefault(finding["rule"], []).append(finding)
        expected = {
            "aws-policy-wildcard": "identity", "aws-role-admin": "identity", "aws-role-wildcard-inline": "identity",
            "aws-role-cross-account": "identity", "aws-role-unused": "identity", "aws-user-admin": "identity",
            "aws-iam-no-password-policy": "identity", "aws-s3-public-acl": "storage", "aws-s3-policy-wildcard-principal": "storage",
            "aws-s3-bucket-public-access-block": "storage", "aws-sg-open-to-world": "network", "aws-sg-open-port": "network",
            "aws-sg-default-has-rules": "network", "aws-instance-public-ip": "network", "aws-instance-imdsv1": "network",
            "aws-lb-plain-http": "network", "aws-lb-weak-tls": "network", "aws-vpc-no-flow-logs": "network", "aws-no-cloudtrail": "logging",
        }
        for rule, area in expected.items():
            self.assertIn(rule, by_rule, rule)
            self.assertEqual(area, by_rule[rule][0]["area"], rule)
        self.assertEqual(["iam/policy/too-broad"], [f["anchor"] for f in by_rule["aws-policy-wildcard"]], "a scoped policy is not a finding")
        self.assertEqual(["iam/role/unused/forgotten"], [f["anchor"] for f in by_rule["aws-role-unused"]], "service-linked and active roles are not unused")
        self.assertEqual(1, len(by_rule["aws-sg-open-port"]), "443 is expected to be public; 22 is reported by the posture check")
        self.assertNotIn("aws-guardduty-off", by_rule)
        self.assertEqual({"account": "111122223333", "arn": "arn:aws:sts::111122223333:assumed-role/readonly/audit"}, result["identity"])
        self.assertEqual(3, result["inventory"]["roles"])
        self.assertEqual(2, result["inventory"]["buckets_examined"])
        self.assertTrue(any("AccessDenied" in item for item in result["skipped"]), "denied checks are reported as not checked")
        self.assertFalse(any("password-policy" in item for item in result["skipped"]), "a missing policy is a finding, not a skipped check")

    def test_audit_only_makes_read_only_configuration_calls(self):
        _, _, calls = self.run_audit()
        self.assertGreater(len(calls), 20)
        forbidden = ("get-object", "get-secret-value", "get-parameter", "decrypt", "get-log-events", "filter-log-events", "scan", "query",
                     "start-session", "send-command", "execute-command", "invoke", "assume-role")
        for cmd in calls:
            verb = cmd[2]
            self.assertTrue(verb.startswith(("get-", "list-", "describe-", "generate-credential-report")) or cmd[1:3] == ["configure", "get"], " ".join(cmd[:3]))
            self.assertNotIn(verb, forbidden, " ".join(cmd[:3]))
            self.assertEqual("readonly", cmd[cmd.index("--profile") + 1])
            parsed = __import__("crew.shellparse", fromlist=["parse"]).parse(" ".join("'%s'" % part.replace("'", "") for part in cmd))
            found = __import__("crew.classify", fromlist=["classify_cloud"]).classify_cloud(parsed.commands[0])
            self.assertEqual("read", found.category, "the guard would refuse this call to a read-only persona: %s" % " ".join(cmd[:4]))

    def test_report_applies_the_baseline_and_never_hides_gaps(self):
        audit, result, _ = self.run_audit()
        root = make_repo({".crew/config.json": json.dumps({"cloud": {"readOnlyProfiles": ["readonly"]},
                                                           "environments": [{"name": "dev", "awsProfile": "readonly", "region": "eu-central-1", "kubeContext": "dev-ro"}]})})
        cfg = config.load(root)
        report = audit.build_report(cfg, "dev", result)
        public = [f for f in report["findings"] if f["rule"] == "aws-s3-public-acl"][0]
        scan.baseline_add(cfg, public["fingerprint"], "static assets bucket, public by design", "me", "2099-01-01")
        report = audit.build_report(cfg, "dev", result)
        self.assertNotIn(public["fingerprint"], [f["fingerprint"] for f in report["findings"]])
        self.assertIn(public["fingerprint"], [f["fingerprint"] for f in report["accepted"]])
        path = audit.write_report(cfg, report)
        text = read(path)
        for heading in ("## Identity", "## Network", "## Storage", "## Logging", "## Not checked", "## Accepted (baseline)"):
            self.assertIn(heading, text)
        self.assertIn("Read-only", text)
        self.assertEqual("", git(root, "status", "--short", "--", ".crew/reports"), "audit reports are never committed")

    def test_target_resolution_and_read_only_enforcement(self):
        audit, _, _ = self.run_audit()
        root = make_repo({".crew/config.json": json.dumps({"cloud": {"readOnlyProfiles": ["readonly"]},
                                                           "environments": [{"name": "dev", "awsProfile": "readonly", "region": "eu-central-1", "kubeContext": "dev-ro"}]})})
        cfg = config.load(root)
        target = audit.resolve_target(cfg, env="dev")
        self.assertEqual(("dev", "readonly", ["eu-central-1"], "dev-ro"), (target["label"], target["profile"], target["regions"], target["kube_context"]))
        with self.assertRaises(ValueError):
            audit.resolve_target(cfg, env="prod")
        self.assertIsNone(audit.check_profile_allowed(cfg, "readonly"))
        self.assertIn("not on this project's read-only list", audit.check_profile_allowed(cfg, "admin"))
        self.assertIn("pass --profile or --env", audit.check_profile_allowed(cfg, ""))
        self.assertIsNone(audit.check_profile_allowed(cfg, "admin", force=True))
        self.assertIsNone(audit.check_profile_allowed(config.load(make_repo()), "anything"))
