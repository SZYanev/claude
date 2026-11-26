import os
import tempfile
import unittest

from tests import fake, write
from crew import secrets


def rules(text, path="app/config.py", **kwargs):
    return sorted(set(f["rule"] for f in secrets.scan_text(text, path, **kwargs)))


class DetectionTests(unittest.TestCase):
    def test_provider_patterns_are_found(self):
        cases = {
            "aws-access-key-id": "aws_access_key_id = %s" % fake.aws_key_id,
            "aws-secret-access-key": 'aws_secret_access_key = "%s"' % fake.aws_secret,
            "github-token": "export GH=%s" % fake.github_token,
            "slack-webhook": "curl -X POST %s" % fake.slack_webhook,
            "private-key": fake.private_key,
            "url-credentials": "DATABASE_URL=%s" % fake.db_url,
        }
        for rule, text in cases.items():
            self.assertIn(rule, rules(text), rule)

    def test_generic_assignment_in_terraform_and_env(self):
        self.assertIn("generic-secret-assignment", rules('password = "%s"' % fake.password, "main.tf"))
        self.assertIn("env-secret-assignment", rules("DB_PASSWORD=%s\n" % fake.password, "deploy/prod.env"))

    def test_references_and_placeholders_are_not_secrets(self):
        clean = [
            'password = var.db_password',
            'password = "${var.db_password}"',
            'token: "{{ .Values.token }}"',
            'api_key = "<your-api-key>"',
            'secret = "changeme"',
            'password = os.environ["DB_PASSWORD"]',
            'secret_arn = "arn:aws:secretsmanager:eu-central-1:111122223333:secret:app/db"',
            'private_key = "/etc/ssl/private/server.key"',
            'aws_access_key_id = AKIAIOSFODNN7EXAMPLE',
            'DATABASE_URL=postgres://app:${DB_PASSWORD}@db:5432/app',
            'token_url = "https://login.example.com/oauth/token"',
        ]
        for text in clean:
            self.assertEqual([], secrets.blocking(secrets.scan_text(text, "main.tf")), text)
            self.assertNotIn("generic-secret-assignment", rules(text, "main.tf"), text)

    def test_local_database_credentials_do_not_block(self):
        found = secrets.scan_text("postgres://postgres:postgres@localhost:5432/dev", "docker-compose.yml")
        self.assertEqual([], secrets.blocking(found))

    def test_findings_never_contain_the_secret(self):
        for finding in secrets.scan_text("token=%s\n%s" % (fake.github_token, fake.private_key), "a.txt"):
            self.assertNotIn(fake.github_token, str(finding))
            self.assertNotIn("MIIEpAIBAAKCAQEA7x9bq", str(finding))

    def test_allow_marker_is_honoured_unless_strict(self):
        text = 'password = "%s"  # crew:allow test fixture' % fake.password
        self.assertEqual([], secrets.scan_text(text, "main.tf"))
        self.assertTrue(secrets.scan_text(text, "main.tf", honor_allow=False))

    def test_generic_rules_are_downgraded_in_tests_but_provider_rules_are_not(self):
        generic = secrets.scan_text('password = "%s"' % fake.password, "tests/fixtures/config.py")
        self.assertEqual(["low"], [f["severity"] for f in generic])
        provider = secrets.scan_text("key=%s" % fake.github_token, "tests/fixtures/config.py")
        self.assertEqual(["high"], [f["severity"] for f in provider])

    def test_identifiers_and_fixtures_are_not_treated_as_live_credentials(self):
        self.assertEqual([], secrets.scan_text('api_key = "550e8400-e29b-41d4-a716-446655440000"', "dev.tfvars"))
        self.assertEqual([], secrets.scan_text('publishable_key = "pk_test_%s"' % ("a1B2c3D4" * 3), "src/pay.ts"))
        for path in ("src/client.spec.ts", "src/oauth-test-utils.ts", "src/testing/doubles.ts", "docs/setup.md"):
            self.assertTrue(secrets.is_low_signal_path(path), path)
        key_in_spec = secrets.scan_text(fake.private_key, "src/client.spec.ts")
        self.assertEqual(["medium"], [f["severity"] for f in key_in_spec])
        self.assertEqual(["critical"], [f["severity"] for f in secrets.scan_text(fake.private_key, "src/client.ts")])
        self.assertEqual([], secrets.blocking(secrets.scan_text("u = '%s'" % fake.db_url, "src/validator.test.ts")))

    def test_free_text_mode_skips_generic_rules(self):
        self.assertEqual([], secrets.scan_text('the password = "%s" example' % fake.password, generic=False))

    def test_fingerprint_is_stable_across_line_moves(self):
        first = secrets.scan_text("x=1\nk=%s\n" % fake.github_token, "a.py")[0]
        second = secrets.scan_text("\n\n\nk=%s\n" % fake.github_token, "a.py")[0]
        self.assertEqual(first["fingerprint"], second["fingerprint"])
        self.assertNotEqual(first["line"], second["line"])


class RedactionTests(unittest.TestCase):
    def test_redact_text_removes_secrets_and_keeps_context(self):
        out = secrets.redact_text("curl -H 'x' --token %s https://api.example.com" % fake.github_token)
        self.assertNotIn(fake.github_token, out)
        self.assertIn("https://api.example.com", out)

    def test_output_redaction_masks_environment_values(self):
        payload = '{"Environment": {"Variables": {"LOG_LEVEL": "info", "DB_PASSWORD": "%s"}}}' % fake.password
        out = secrets.redact_output(payload)
        self.assertNotIn(fake.password, out)
        self.assertIn('"LOG_LEVEL": "info"', out)
        ecs = '{"name": "API_TOKEN", "value": "%s"}' % fake.password
        self.assertNotIn(fake.password, secrets.redact_output(ecs))

    def test_output_without_secrets_is_untouched(self):
        text = '{"SecretArn": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:x", "Name": "db"}'
        self.assertEqual(text, secrets.redact_output(text))


class SensitivePathTests(unittest.TestCase):
    def test_always_sensitive(self):
        for path in (".env", "config/.env.production", "prod.env", "deploy/id_rsa", "infra/terraform.tfstate",
                     "infra/terraform.tfstate.backup", "clusters/prod.kubeconfig", "~/.aws/credentials",
                     "~/.ssh/id_ed25519", "certs/server.key", ".envrc"):
            self.assertIsNotNone(secrets.sensitive_path_reason(path), path)

    def test_not_sensitive(self):
        for path in (".env.example", ".env.template", "README.md", "main.tf", "dev.tfvars", "~/.ssh/id_rsa.pub",
                     "~/.ssh/known_hosts", "charts/app/templates/secret.yaml", "src/environment.ts"):
            self.assertIsNone(secrets.sensitive_path_reason(path), path)

    def test_ambiguous_files_are_judged_by_content(self):
        root = tempfile.mkdtemp()
        cert = write(root, "tls/server.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
        key = write(root, "tls/client.pem", fake.private_key)
        npmrc = write(root, ".npmrc", "registry=https://registry.npmjs.org/\n")
        self.assertIsNone(secrets.sensitive_path_reason(cert))
        self.assertIsNotNone(secrets.sensitive_path_reason(key))
        self.assertIsNone(secrets.sensitive_path_reason(npmrc))

    def test_project_patterns_extend_and_allow(self):
        self.assertIsNotNone(secrets.sensitive_path_reason("ops/vault-dump.json", extra_patterns=["ops/vault-*.json"]))
        self.assertIsNone(secrets.sensitive_path_reason("fixtures/.env", allow_patterns=["fixtures/.env"]))


if __name__ == "__main__":
    unittest.main()
