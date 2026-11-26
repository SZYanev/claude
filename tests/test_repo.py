"""Checks on the plugin itself: structure, contracts between parts, and its own rules."""

import ast
import json
import os
import re
import unittest

from tests import ROOT, read
from crew import PERSONAS, __version__, scan, secrets
from crew.config import DEFAULTS

STDLIB = frozenset((
    "__future__", "argparse", "ast", "base64", "calendar", "copy", "csv", "datetime", "fnmatch", "getpass", "hashlib", "io", "json",
    "math", "os", "plistlib", "re", "shlex", "shutil", "stat", "subprocess", "sys", "tempfile", "time", "typing", "urllib",
))
WORKFLOW_SKILLS = ("deliver", "design", "implement", "review", "pr", "safeguard", "audit", "init", "status")


def frontmatter(path):
    text = read(path)
    match = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert match, "%s has no frontmatter" % path
    fields, key = {}, None
    for line in match.group(1).split("\n"):
        if re.match(r"^\s+-\s+", line) and key:
            fields.setdefault(key, [])
            if isinstance(fields[key], list):
                fields[key].append(line.split("-", 1)[1].strip())
        elif ":" in line and not line.startswith(" "):
            key, value = line.split(":", 1)
            key = key.strip()
            fields[key] = value.strip() or []
    return fields, text[match.end():]


class StructureTests(unittest.TestCase):
    def test_manifests(self):
        plugin = json.loads(read(ROOT, ".claude-plugin", "plugin.json"))
        market = json.loads(read(ROOT, ".claude-plugin", "marketplace.json"))
        self.assertEqual("crew", plugin["name"])
        self.assertEqual(__version__, plugin["version"])
        self.assertEqual(["crew"], [entry["name"] for entry in market["plugins"]])
        json.loads(read(ROOT, "hooks", "hooks.json"))
        monitors = json.loads(read(ROOT, "monitors", "monitors.json"))
        for monitor in monitors:
            self.assertTrue({"name", "command", "description"} <= set(monitor))

    def test_every_persona_has_a_definition_with_its_contract(self):
        names = sorted(name[:-3] for name in os.listdir(os.path.join(ROOT, "agents")) if name.endswith(".md"))
        self.assertEqual(sorted(PERSONAS), names)
        for name in names:
            fields, body = frontmatter(os.path.join(ROOT, "agents", name + ".md"))
            self.assertEqual(name, fields["name"])
            self.assertGreater(len(fields["description"]), 60)
            self.assertIn("STATUS:", body, "%s must define its status line" % name)
            self.assertIn("Agent", fields.get("disallowedTools", ""), "%s must not spawn agents" % name)
            self.assertIn("guardrails", fields["skills"])
            for skill in fields["skills"]:
                self.assertTrue(os.path.isfile(os.path.join(ROOT, "skills", skill, "SKILL.md")), "%s preloads a missing skill: %s" % (name, skill))
        for name in ("reviewer", "sentinel"):
            fields, _ = frontmatter(os.path.join(ROOT, "agents", name + ".md"))
            self.assertIn("Edit", fields["disallowedTools"], "%s must not have an edit tool" % name)

    def test_skills(self):
        skills_dir = os.path.join(ROOT, "skills")
        for name in sorted(os.listdir(skills_dir)):
            fields, body = frontmatter(os.path.join(skills_dir, name, "SKILL.md"))
            self.assertEqual(name, fields["name"])
            self.assertGreater(len(fields["description"]), 60, name)
            if name in WORKFLOW_SKILLS:
                self.assertEqual("true", fields.get("disable-model-invocation"), "%s is a workflow command: user-invoked only" % name)
                self.assertIn("$ARGUMENTS", body, name)
            else:
                # Knowledge skills are preloaded into personas, which requires them to stay model-invocable.
                self.assertNotIn("disable-model-invocation", fields, name)
                self.assertEqual("false", fields.get("user-invocable"), name)
            for reference in re.findall(r"`(reference/[\w./-]+\.md)`", body):
                self.assertTrue(os.path.isfile(os.path.join(skills_dir, name, reference)), "%s points at a missing file: %s" % (name, reference))
        for name in WORKFLOW_SKILLS:
            self.assertTrue(os.path.isdir(os.path.join(skills_dir, name)), name)

    def test_frontmatter_is_strict_yaml(self):
        """Claude Code is lenient; other tooling is not. Keep every definition parseable by a strict YAML reader."""
        paths = [os.path.join(ROOT, "agents", n) for n in os.listdir(os.path.join(ROOT, "agents"))]
        paths += [os.path.join(ROOT, "skills", n, "SKILL.md") for n in os.listdir(os.path.join(ROOT, "skills"))]
        for path in paths:
            head = re.match(r"^---\n(.*?)\n---\n", read(path), re.S).group(1)
            for line in head.split("\n"):
                match = re.match(r"^([A-Za-z-]+):\s*(.*)$", line)
                if not match or not match.group(2):
                    continue
                value = match.group(2)
                if value[0] in "\"'":
                    self.assertEqual(value[0], value[-1], "%s: unbalanced quotes in %s" % (path, match.group(1)))
                    continue
                self.assertNotRegex(value, r": | #|^[\[\]{}>|*&!%@`]", "%s: quote the value of %s" % (path, match.group(1)))
            try:
                import yaml  # optional: a real parser when the machine has one
            except ImportError:
                continue
            self.assertIsInstance(yaml.safe_load(head), dict, path)

    def test_orchestration_uses_the_personas_status_values(self):
        deliver = read(ROOT, "skills", "deliver", "SKILL.md")
        for status in ("NEEDS_INPUT", "READY_FOR_APPROVAL", "READY_FOR_REVIEW", "NEEDS_ARCHITECT", "CHANGES_REQUESTED", "APPROVE", "PR_CREATED", "BLOCKED"):
            self.assertIn(status, deliver, status)
            self.assertTrue(any(status in read(ROOT, "agents", persona + ".md") for persona in PERSONAS), status)
        for persona in ("architect", "engineer", "reviewer"):
            self.assertIn("crew:" + persona, deliver)

    def test_documented_configuration_keys_exist(self):
        doc = read(ROOT, "docs", "configuration.md")
        for section, keys in DEFAULTS.items():
            self.assertIn("`%s`" % section, doc, section)
            if isinstance(keys, dict):
                for key in keys:
                    self.assertIn("`%s`" % key, doc, "%s.%s is not documented" % (section, key))

    def test_readme_describes_every_persona_command_and_skill(self):
        readme = read(ROOT, "README.md")
        for persona in PERSONAS:
            self.assertIn("### %s" % persona.capitalize(), readme, persona)
        for name in sorted(os.listdir(os.path.join(ROOT, "skills"))):
            needle = "`/crew:%s" % name if name in WORKFLOW_SKILLS else "| `%s` |" % name
            self.assertIn(needle, readme, "README does not mention %s" % name)

    def test_docs_link_to_files_that_exist(self):
        for name in ("README.md", "CONTRIBUTING.md", "docs/architecture.md", "docs/workflow.md", "docs/personas.md", "docs/safeguards.md", "docs/configuration.md"):
            base = os.path.dirname(os.path.join(ROOT, name))
            for target in re.findall(r"\]\((?!https?://|#)([^)#]+)", read(ROOT, name)):
                self.assertTrue(os.path.exists(os.path.normpath(os.path.join(base, target))), "%s links to a missing path: %s" % (name, target))


class OwnRulesTests(unittest.TestCase):
    def test_runtime_imports_only_the_standard_library(self):
        lib = os.path.join(ROOT, "lib", "crew")
        for name in sorted(os.listdir(lib)):
            if not name.endswith(".py"):
                continue
            tree = ast.parse(read(lib, name))
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.Import):
                    modules = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    modules = [(node.module or "").split(".")[0]]
                for module in modules:
                    if module == "yaml":  # optional, guarded by try/except in the post-edit check
                        continue
                    self.assertIn(module, STDLIB, "%s imports %s" % (name, module))

    def test_the_repository_passes_its_own_scan_in_strict_mode(self):
        from crew import config
        report = scan.run(config.load(ROOT), external=False, strict=True, write=False)
        serious = [f for f in report["findings"] if secrets.severity_at_least(f["severity"], "medium")]
        self.assertEqual([], ["%s:%s %s" % (f["file"], f["line"], f["rule"]) for f in serious])

    def test_no_secret_shaped_literals_are_committed(self):
        for directory, _, files in os.walk(ROOT):
            if any(part in directory for part in (os.sep + ".git", "__pycache__", os.sep + ".crew")):
                continue
            for name in files:
                if not name.endswith((".py", ".md", ".json", ".yml", ".yaml", ".sh", ".tf")):
                    continue
                path = os.path.join(directory, name)
                found = secrets.blocking(secrets.scan_text(read(path), "src/" + name, generic=False, honor_allow=False))
                self.assertEqual([], found, path)


if __name__ == "__main__":
    unittest.main()
