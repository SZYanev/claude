import json
import os
import unittest

from tests import git, make_repo, write
from crew import classify, config, deps, gates, guard, hooks, profilecheck, project, shellparse


def fake_aws(allowed=(), identity="arn:aws:sts::111122223333:assumed-role/crew-readonly/session", simulate=True, calls=None):
    """A stand-in for the AWS CLI that answers the three calls verification makes."""
    def runner(cmd):
        if calls is not None:
            calls.append(cmd)
        key = " ".join(cmd[1:3])
        if key == "sts get-caller-identity":
            if identity is None:
                return 255, "", "Error loading SSO Token: Token for readonly does not exist"
            return 0, json.dumps({"Account": "111122223333", "Arn": identity}), ""
        if key == "iam get-role":
            return 0, json.dumps("arn:aws:iam::111122223333:role/platform/crew-readonly"), ""
        if key == "iam simulate-principal-policy":
            if not simulate:
                return 254, "", "An error occurred (AccessDenied) when calling the SimulatePrincipalPolicy operation"
            names = cmd[cmd.index("--action-names") + 1:cmd.index("--query")]
            return 0, json.dumps([[name, "allowed" if name in allowed else "implicitDeny"] for name in names]), ""
        return 254, "", "unexpected call"
    return runner


class ProfileVerificationTests(unittest.TestCase):
    def test_a_role_that_can_do_nothing_is_confirmed_read_only(self):
        calls = []
        result = profilecheck.verify("readonly", fake_aws(calls=calls))
        self.assertEqual("ok", result["status"])
        self.assertEqual("arn:aws:iam::111122223333:role/platform/crew-readonly", result["role"], "the role path is resolved, not guessed")
        self.assertIn("read-only confirmed", profilecheck.describe(result))
        simulated = [c for c in calls if c[1:3] == ["iam", "simulate-principal-policy"]][0]
        for action in ("ec2:TerminateInstances", "iam:PassRole", "secretsmanager:GetSecretValue", "ssm:StartSession", "s3:GetObject"):
            self.assertIn(action, simulated)

    def test_a_role_that_can_change_things_or_read_secrets_fails(self):
        for allowed in (("s3:PutObject",), ("secretsmanager:GetSecretValue",), ("ssm:StartSession",), ("iam:PassRole", "ec2:RunInstances")):
            result = profilecheck.verify("readonly", fake_aws(allowed=allowed))
            self.assertEqual("fail", result["status"], allowed)
            self.assertIn("NOT read-only", profilecheck.describe(result))
            self.assertIn(allowed[0], profilecheck.describe(result))

    def test_data_reads_alone_are_a_warning(self):
        result = profilecheck.verify("readonly", fake_aws(allowed=("s3:GetObject", "logs:GetLogEvents")))
        self.assertEqual("warn", result["status"])
        self.assertIn("s3:GetObject", profilecheck.describe(result))

    def test_users_and_root_are_never_acceptable(self):
        for identity in ("arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:root"):
            self.assertEqual("fail", profilecheck.verify("p", fake_aws(identity=identity))["status"], identity)

    def test_what_cannot_be_checked_is_unknown_never_ok(self):
        no_session = profilecheck.verify("readonly", fake_aws(identity=None))
        self.assertEqual("unknown", no_session["status"])
        self.assertIn("log in", no_session["note"])
        no_simulation = profilecheck.verify("readonly", fake_aws(simulate=False))
        self.assertEqual("unknown", no_simulation["status"])
        self.assertIn("SimulatePrincipalPolicy", no_simulation["note"])
        self.assertIn("not verified", profilecheck.describe(no_simulation))

    def test_verification_itself_is_read_only(self):
        calls = []
        profilecheck.verify("readonly", fake_aws(calls=calls))
        self.assertEqual(3, len(calls))
        for cmd in calls:
            parsed = shellparse.parse(" ".join("'%s'" % part for part in cmd))
            self.assertEqual("read", classify.classify_cloud(parsed.commands[0]).category, " ".join(cmd[:3]))
            self.assertEqual("readonly", cmd[cmd.index("--profile") + 1])

    def test_which_profiles_are_checked(self):
        root = make_repo({".crew/config.json": json.dumps({
            "cloud": {"readOnlyProfiles": ["nonprod-ro", "prod-ro"]}, "safeguards": {"liveCloudProfile": "audit-ro"},
            "environments": [{"name": "dev", "awsProfile": "nonprod-ro"}, {"name": "dr", "awsProfile": "dr-ro"}]})})
        self.assertEqual(["nonprod-ro", "prod-ro", "audit-ro", "dr-ro"], profilecheck.profiles_to_check(config.load(root)))

    def test_guard_refuses_a_profile_that_failed_verification(self):
        root = make_repo({".crew/config.json": json.dumps({"cloud": {"readOnlyProfiles": ["nonprod-ro"]}})})
        cfg = config.load(root)

        def decide(command, persona="architect"):
            decision = guard.evaluate({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": root, "agent_type": "crew:" + persona}, cfg)
            return (decision.action, decision.rule) if decision else None

        command = "AWS_PROFILE=nonprod-ro aws ec2 describe-vpcs"
        self.assertIsNone(decide(command), "an unverified profile is still usable - doctor reports it")
        profilecheck.save(cfg, [profilecheck.verify("nonprod-ro", fake_aws(allowed=("s3:PutObject",)))])
        self.assertEqual(("deny", "cloud-profile-unverified"), decide(command))
        profilecheck.save(cfg, [profilecheck.verify("nonprod-ro", fake_aws())])
        self.assertIsNone(decide(command))
        self.assertEqual("", git(root, "status", "--short", "--", ".crew/reports"), "the verification cache is never committed")

    def test_doctor_reports_verification_state(self):
        root = make_repo({".crew/config.json": json.dumps({"cloud": {"readOnlyProfiles": ["nonprod-ro"]}})})
        cfg = config.load(root)

        def check():
            return [c for c in project.profile_checks(cfg) if c["check"] == "verified read-only: nonprod-ro"][0]

        self.assertEqual("warn", check()["status"])
        self.assertIn("never verified", check()["detail"])
        profilecheck.save(cfg, [profilecheck.verify("nonprod-ro", fake_aws())])
        self.assertEqual("ok", check()["status"])
        stale = profilecheck.verify("nonprod-ro", fake_aws())
        stale["checked_at"] = "2020-01-01T00:00:00Z"
        profilecheck.save(cfg, [stale])
        self.assertEqual("warn", check()["status"])
        profilecheck.save(cfg, [profilecheck.verify("nonprod-ro", fake_aws(allowed=("iam:CreateUser",)))])
        self.assertEqual("fail", check()["status"])


class AmbientCredentialTests(unittest.TestCase):
    def setUp(self):
        self.root = make_repo({".crew/config.json": json.dumps({"cloud": {"readOnlyProfiles": ["nonprod-ro"]}})})
        self.cfg = config.load(self.root)
        self.bare = config.load(make_repo())

    def test_exported_keys_and_privileged_profiles_are_reported_without_values(self):
        key, secret = "AKIA" + "EXPORTEDKEY12345", "s" * 40
        warnings = profilecheck.ambient_credentials(self.cfg, {"AWS_ACCESS_KEY_ID": key, "AWS_SECRET_ACCESS_KEY": secret})
        self.assertEqual(1, len(warnings))
        self.assertIn("Long-lived", warnings[0])
        self.assertNotIn(key, warnings[0])
        self.assertNotIn(secret, warnings[0])
        temporary = profilecheck.ambient_credentials(self.cfg, {"AWS_ACCESS_KEY_ID": key, "AWS_SECRET_ACCESS_KEY": secret,
                                                                "AWS_SESSION_TOKEN": "t", "AWS_PROFILE": "admin"})
        self.assertIn("Temporary", temporary[0])
        self.assertIn("admin", temporary[0])
        self.assertIn("not on this project's read-only list", profilecheck.ambient_credentials(self.cfg, {"AWS_PROFILE": "admin"})[0])
        self.assertIn("looks privileged", profilecheck.ambient_credentials(self.bare, {"AWS_PROFILE": "prod-admin"})[0])

    def test_safe_environments_stay_quiet(self):
        self.assertEqual([], profilecheck.ambient_credentials(self.cfg, {}))
        self.assertEqual([], profilecheck.ambient_credentials(self.cfg, {"AWS_PROFILE": "nonprod-ro"}))
        self.assertEqual([], profilecheck.ambient_credentials(self.cfg, {"AWS_PROFILE": "nonprod-ro", "AWS_ACCESS_KEY_ID": "a",
                                                                         "AWS_SECRET_ACCESS_KEY": "b", "AWS_SESSION_TOKEN": "c"}))
        self.assertEqual([], profilecheck.ambient_credentials(self.bare, {"AWS_PROFILE": "sandbox"}))

    def test_session_start_surfaces_the_warning_to_the_user(self):
        saved = dict((name, os.environ.pop(name, None)) for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"))
        try:
            os.environ["AWS_PROFILE"] = "admin"
            out = hooks.session_start({"cwd": self.root})
            self.assertIn("admin", out["systemMessage"])
            self.assertIn("crew warning", out["hookSpecificOutput"]["additionalContext"])
            os.environ["AWS_PROFILE"] = "nonprod-ro"
            self.assertNotIn("systemMessage", hooks.session_start({"cwd": self.root}) or {})
        finally:
            os.environ.pop("AWS_PROFILE", None)
            for name, value in saved.items():
                if value is not None:
                    os.environ[name] = value


class DependencyGateTests(unittest.TestCase):
    def repo(self, base_files, branch="feat/PROJ-5-deps"):
        root = make_repo()
        for name, content in base_files.items():
            write(root, name, content)
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "chore: baseline")
        git(root, "checkout", "-q", "-b", branch)
        return root

    def found(self, root):
        cfg = config.load(root)
        result, notes = deps.new_dependencies(cfg, gates.changed_files(cfg), check_vulnerabilities=False)
        return dict((d["name"], d) for d in result), notes

    def test_npm_new_changed_and_lockfile(self):
        package = {"name": "app", "version": "1.0.0", "scripts": {"test": "jest"}, "dependencies": {"express": "^4.19.0"}}
        root = self.repo({"package.json": json.dumps(package), "package-lock.json": "{}"})
        package["dependencies"].update({"left-pad": "^1.3.0", "express": "^4.21.0", "shared": "workspace:*", "wild": "*"})
        write(root, "package.json", json.dumps(package))
        found, _ = self.found(root)
        self.assertEqual(["express", "left-pad", "wild"], sorted(found), "local workspace packages and non-dependency fields are ignored")
        self.assertEqual("changed", found["express"]["change"])
        self.assertEqual("new", found["left-pad"]["change"])
        self.assertIn("lockfile not updated", found["left-pad"]["flags"])
        self.assertIn("unpinned", found["wild"]["flags"])
        write(root, "package-lock.json", '{"updated": true}')
        found, _ = self.found(root)
        self.assertEqual([], deps.blocking(found["left-pad"]))
        self.assertTrue(deps.blocking(found["wild"]))

    def test_python_requirements_must_be_pinned(self):
        root = self.repo({"requirements.txt": "requests==2.32.3\n"})
        write(root, "requirements.txt", "requests==2.32.3\n# comment\nflask>=3.0\nboto3==1.35.0  # pinned\n-r other.txt\n")
        found, _ = self.found(root)
        self.assertEqual(["boto3", "flask"], sorted(found))
        self.assertIn("unpinned", found["flask"]["flags"])
        self.assertEqual([], found["boto3"]["flags"])

    def test_terraform_modules(self):
        root = self.repo({"main.tf": 'module "vpc" {\n  source  = "terraform-aws-modules/vpc/aws"\n  version = "5.13.0"\n}\n'})
        write(root, "main.tf", '''module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.13.0"
}
module "floating" {
  source = "terraform-aws-modules/s3-bucket/aws"
}
module "branch" {
  source = "git::https://example.com/org/mod.git?ref=main"
}
module "tagged" {
  source = "git::https://example.com/org/mod2.git?ref=v1.4.2"
}
module "local" {
  source = "./modules/thing"
}
''')
        found, _ = self.found(root)
        self.assertEqual(3, len(found), "unchanged and local modules are not reported")
        self.assertIn("unpinned", found["terraform-aws-modules/s3-bucket/aws"]["flags"])
        self.assertIn("unpinned", found["git::https://example.com/org/mod.git?ref=main"]["flags"])
        self.assertEqual([], found["git::https://example.com/org/mod2.git?ref=v1.4.2"]["flags"])

    def test_actions_and_base_images(self):
        workflow = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n"
        root = self.repo({".github/workflows/ci.yml": workflow, "Dockerfile": "FROM python:3.12-slim\n"})
        write(root, ".github/workflows/ci.yml", workflow + "      - uses: some-org/deploy@v2\n      - uses: other-org/scan@0123456789abcdef0123456789abcdef01234567\n      - uses: actions/setup-node@v4\n")
        write(root, "Dockerfile", "FROM node AS build\nFROM gcr.io/distroless/nodejs22@sha256:abc123\nCOPY --from=build /app /app\n")
        found, _ = self.found(root)
        self.assertIn("unpinned", found["some-org/deploy"]["flags"])
        self.assertEqual([], found["other-org/scan"]["flags"])
        self.assertEqual([], found["actions/setup-node"]["flags"], "first-party actions on a tag are accepted")
        self.assertNotIn("actions/checkout", found, "already present on the base branch")
        self.assertIn("unpinned", found["node"]["flags"])
        self.assertEqual([], found["gcr.io/distroless/nodejs22"]["flags"])

    def test_other_manifests_are_flagged_for_reading_and_lock_checked(self):
        root = self.repo({"pyproject.toml": "[project]\nname = 'x'\n", "poetry.lock": "# lock\n"})
        write(root, "pyproject.toml", "[project]\nname = 'x'\ndependencies = ['httpx>=0.27']\n")
        found, notes = self.found(root)
        self.assertIn("lockfile not updated", found["(manifest changed)"]["flags"])
        self.assertTrue(any("pyproject.toml" in note for note in notes))

    def test_dependencies_the_plan_did_not_call_for_are_flagged(self):
        root = self.repo({"requirements.txt": ""})
        write(root, ".crew/work/PROJ-5/plan.md", "# Plan\n\nT1 - add retries using the `tenacity` library.\n")
        write(root, "requirements.txt", "tenacity==9.0.0\nsneaky==1.0.0\n")
        found, _ = self.found(root)
        self.assertEqual([], found["tenacity"]["flags"])
        self.assertEqual(["not in the approved plan"], found["sneaky"]["flags"])
        self.assertEqual([], deps.blocking(found["sneaky"]), "a judgement for the reviewer, not an automatic failure")

    def test_the_gate_fails_warns_and_passes(self):
        root = self.repo({"requirements.txt": "requests==2.32.3\n"})
        cfg = config.load(root)

        def gate():
            return [g for g in gates.run(cfg, only=["dependencies"])["gates"]][0]

        write(root, "docs/notes.md", "no dependency change\n")
        self.assertEqual("pass", gate()["status"])
        write(root, "requirements.txt", "requests==2.32.3\nhttpx==0.27.2\n")
        result = gate()
        self.assertEqual("warn", result["status"])
        self.assertIn("httpx", result["detail"])
        self.assertIn("needs a reason", result["detail"])
        write(root, "requirements.txt", "requests==2.32.3\nhttpx\n")
        result = gate()
        self.assertEqual("fail", result["status"])
        self.assertIn("unpinned", result["detail"])


if __name__ == "__main__":
    unittest.main()
