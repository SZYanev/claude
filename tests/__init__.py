"""Test helpers.

Secret-looking strings are assembled at run time (`fake.*`) so that no file in
this repository ever contains a literal that a scanner - ours, GitHub's push
protection or anyone else's - would treat as a real credential.
"""

import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.dont_write_bytecode = True


class fake(object):
    aws_key_id = "AKIA" + "QWERTYUIOPASDFGH"
    aws_secret = "wJalrXUtnFEMI" + "K7MDENGbPxRfiCY" + "zQ1w2e3r4t5y"
    github_token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6q7R8"
    slack_webhook = "https://hooks.slack.com/" + "services/T00000000/B00000000/" + "abcdefghijklmnopqrstuvwx"
    private_key = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + ("MIIEpAIBAAKCAQEA7x9bq" * 4) + "\n-----END RSA " + "PRIVATE KEY-----"
    password = "S3cure" + "Pa55w0rd!xyz"
    db_url = "postgres://app:" + "Xk9vQ2mLp8Zr" + "@db.internal.example.com:5432/app"


def git(root, *args):
    return subprocess.run(["git"] + list(args), cwd=root, check=True, capture_output=True, text=True).stdout


def make_repo(files=None, branch=None):
    """A throwaway git repository with one commit on main (and optionally a feature branch)."""
    root = os.path.realpath(tempfile.mkdtemp(prefix="crew-test-"))
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "user.name", "Test")
    git(root, "config", "commit.gpgsign", "false")
    write(root, "README.md", "# test\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "chore: initial commit")
    if branch:
        git(root, "checkout", "-q", "-b", branch)
    for name, content in (files or {}).items():
        write(root, name, content)
    return root


def write(root, name, content):
    path = os.path.join(root, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


def read(*parts):
    with open(os.path.join(*parts), "r", encoding="utf-8") as handle:
        return handle.read()
