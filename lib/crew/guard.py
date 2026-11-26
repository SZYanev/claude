"""Turn a tool call into a decision: no opinion, ask a human, or deny.

The guard never returns "allow" - approving a call is the job of Claude Code's
own permission system. It only adds friction: `ask` forces a human
confirmation, `deny` blocks with an explanation the agent can act on.

Decisions depend on who is calling (the `agent_type` Claude Code puts in the
hook payload):

    architect, reviewer, sentinel   read-only: no source edits, no git writes,
                                    no cloud mutation, no external writes
    engineer                        writes code on a feature branch; no cloud
                                    mutation unless the project opts in
    main session / other agents     the human's own session: confirm the
                                    dangerous things, leave the rest alone

This is a guardrail against mistakes and role drift, not a sandbox. Shell text
can always be obfuscated; the enforceable boundaries are the credentials the
agent holds, branch protection and CI.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
from typing import Any, Dict, List, NamedTuple, Optional

from . import PERSONAS, READ_ONLY_PERSONAS, classify, profilecheck, secrets, shellparse, util, workitem
from .config import Config

Decision = NamedTuple("Decision", [("action", str), ("reason", str), ("rule", str)])
_RANK = {"ask": 1, "deny": 2}

WRITE_ZONES = {
    "architect": frozenset(("design", "work")),
    "reviewer": frozenset(("review",)),
    "sentinel": frozenset(("reports",)),
    "engineer": frozenset(("impl", "work", "source")),
}
_ZONE_LABEL = {
    "guard": "a guardrail file (crew config, baseline, Claude settings or git internals)",
    "approval": "the human approval record",
    "review": "the reviewer's reports",
    "design": "the architect's design artifacts",
    "impl": "the engineer's implementation log",
    "reports": "safeguard reports",
    "work": "the work-item directory",
    "source": "project source",
    "outside": "a path outside the project",
}
_CATEGORY_WHY = {
    "mutate": "it changes live infrastructure. Changes ship through a reviewed pull request and the pipeline, not from an agent's shell",
    "destroy": "it deletes live infrastructure",
    "secret": "it would print credentials or decrypted secret values into the conversation. Refer to secrets by name or ARN and never read their values",
    "data": "it reads data-plane content (objects, records, logs) rather than configuration",
    "access": "it opens a shell, tunnel or remote session into a running system",
    "auth": "it changes local credentials or CLI configuration; ask the user to do that themselves",
    "publish": "it publishes an artifact to a registry",
    "unknown": "the guard cannot tell whether this form of the command changes anything",
}

_PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget|fetch)\b[^|;&\n]*\|\s*(sudo\s+)?(env\s+[^|;&\n]*\s)?((ba|z|k|da|a)?sh|python[0-9.]*|perl|ruby|node)\b"
    r"|\b(ba|z|k|da)?sh\s+<\(\s*(curl|wget)\b"
    r"|\b(ba|z|k|da)?sh\s+-[a-z]*c\s+[\"']?\$\(\s*(curl|wget)\b"
    r"|\b(eval|source)\s+[\"']?(\$\(|<\()\s*(curl|wget)\b")
_CLOUD_WORD = re.compile(r"\b(aws|kubectl|helm|terraform|tofu|terragrunt|gcloud|az|pulumi|cdk|eksctl|argocd)\b")
_AI_ATTRIBUTION = re.compile(r"(?i)co-authored-by:\s*claude|generated with \[?claude code|noreply@anthropic\.com")
_SECRET_VAR = re.compile(r"\$\{?[A-Za-z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_KEY)[A-Za-z0-9_]*(?!:\+)\}?", re.I)
_RM_ROOTS = re.compile(
    r"^(/|/\*|~|~/|~/\*|\$HOME/?\*?|\$\{HOME\}/?\*?|\.|\./|\.\.|\.\./?|\*|\.\*|"
    r"/(etc|usr|var|home|Users|opt|bin|sbin|lib|System|Library|Applications|private)/?\*?)$")
_HOOK_SKIP_ENV = ("SKIP", "HUSKY", "HUSKY_SKIP_HOOKS", "PRE_COMMIT_ALLOW_NO_CONFIG", "LEFTHOOK", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS")
_DEVICES = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "-")

_SENSITIVE_SAFE = frozenset((
    "ls", "stat", "test", "[", "[[", "touch", "chmod", "chown", "chgrp", "mkdir", "rm", "rmdir", "shred",
    "echo", "printf", "source", ".", "file", "du", "find", "basename", "dirname", "realpath", "readlink",
    "gitleaks", "trufflehog", "trivy", "crew", "cd", "pushd", "export", "unset", "which", "type", "true",
    "false", "wc", "md5sum", "sha1sum", "sha256sum", "shasum", "ssh-keygen", "ssh-add", "ssh", "exit",
))
_FLAG_VALUE_READERS = frozenset(("curl", "wget", "http", "https", "dd", "grep", "jq", "yq", "tar", "gpg", "age", "openssl", "sops"))
_OPENSSL_PUBLIC = frozenset(("x509", "verify", "crl", "s_client", "req", "pkcs7", "version", "dgst", "ciphers", "ocsp"))
_GIT_CONTENT = frozenset(("diff", "show", "blame", "annotate", "cat-file", "log", "grep", "archive"))
_INTERPRETERS = frozenset(("python", "python3", "node", "deno", "bun", "perl", "ruby", "php", "osascript", "pwsh", "powershell", "lua", "awk", "gawk"))
_INLINE_FLAGS = frozenset(("-c", "-e", "--eval", "-E", "-p", "--print", "-r"))
# Inline code that shells out, touches the filesystem or drives a cloud tool.
_INLINE_ACTS = re.compile(
    r"subprocess|os\.system|os\.popen|os\.remove|os\.unlink|os\.rename|shutil|pty\.spawn|child_process|execSync|spawnSync|"
    r"\bexec\(|\bsystem\(|\bspawn\(|`[^`]+`|writeFile|appendFile|unlinkSync|rmSync|File\.write|IO\.write|file_put_contents|"
    r"open\([^)]*,\s*[\"'][wax+]|\.write\(|urlopen|requests\.(post|put|delete|patch)|fetch\(|http\.request|boto3|"
    r"\b(aws|kubectl|helm|terraform|tofu|terragrunt|gcloud|az|pulumi)\b")
_RUNNERS = frozenset(("make", "gmake", "just", "task", "npm", "pnpm", "yarn", "bun", "rake", "invoke", "tox", "nox", "gradle", "gradlew", "mvn", "ant"))
_MUTATING_NAME = re.compile(r"(?i)(^|[^a-z])(deploy|apply|destroy|teardown|release|publish|provision|rollout|promote|migrate|rollback|"
                            r"bootstrap|ship|sync-prod|terminate|decommission)([^a-z]|$)")
_WRITE_COMMANDS = frozenset(("tee", "rm", "touch", "mkdir", "truncate", "rmdir", "shred", "unlink", "mv"))
# Modes in which Claude Code may not put a confirmation in front of a human.
_NO_PROMPT_MODES = ("bypassPermissions", "dontAsk")


def persona_of(event: Dict[str, Any]) -> str:
    """architect|engineer|reviewer|sentinel for crew personas, else main|other."""
    agent_type = str(event.get("agent_type") or "").strip().lower()
    if not agent_type:
        return "main"
    short = agent_type.rsplit(":", 1)[-1]
    return short if short in PERSONAS else "other"


def _is_persona(persona: str) -> bool:
    return persona in PERSONAS


def _d(action: Optional[str], reason: str, rule: str) -> Optional[Decision]:
    return Decision(action, reason, rule) if action in _RANK else None


# ----------------------------------------------------------------- zones ---

def zone_of(rel: str, cfg: Config) -> str:
    """Which ownership zone a project-relative path belongs to."""
    if rel == ".." or rel.startswith("../"):
        return "outside"
    work, adr, reports = cfg.path("workDir"), cfg.path("adrDir"), cfg.path("reportsDir")
    if (rel in (".crew/config.json", ".crew/baseline.json") or rel == ".git" or rel.startswith(".git/")
            or re.match(r"^\.claude/settings(\.local)?\.json$", rel) or rel.startswith(".claude/hooks/")):
        return "guard"
    if rel == reports or rel.startswith(reports + "/"):
        return "reports"
    if rel.startswith(work + "/"):
        parts = rel[len(work) + 1:].split("/")
        if len(parts) >= 2:
            leaf = parts[1]
            if leaf == "approval.json":
                return "approval"
            if leaf == "review":
                return "review"
            if leaf in ("ticket.md", "discovery.md", "design.md", "plan.md", "adr", "diagrams"):
                return "design"
            if leaf in ("implementation.md", "pr.md", "pr.json", "gates"):
                return "impl"
        return "work"
    if rel == adr or rel.startswith(adr + "/"):
        return "design"
    return "source"


def _zone_decision(path: str, persona: str, cfg: Config, cwd: str, temp_roots: List[str]) -> Optional[Decision]:
    if not path or path in _DEVICES or path.startswith("&") or path.startswith("/dev/fd/"):
        return None
    rel = util.rel_to_root(path, cfg.root, cwd)
    zone = zone_of(rel, cfg)
    if zone == "outside":
        absolute = path if os.path.isabs(os.path.expanduser(path)) else os.path.join(cwd, path)
        if util.is_temp_path(absolute, temp_roots):
            return None  # scratch space is free for everyone
    label = _ZONE_LABEL.get(zone, zone)
    if not _is_persona(persona):
        if zone in ("guard", "approval"):
            return Decision("ask", "%s is %s; changing it needs an explicit human confirmation." % (rel, label), "zone-" + zone)
        return None
    if zone == "outside":
        if persona in READ_ONLY_PERSONAS:
            return Decision("deny", "The %s persona may not write outside the project (%s)." % (persona, path), "zone-outside")
        return None
    if zone in WRITE_ZONES[persona]:
        return None
    if zone == "approval":
        hint = "Only a human can approve a design: ask the user to run `crew approve <KEY>`."
    elif zone == "guard":
        hint = "Agents may not change their own guardrails; describe the change you need to the user instead."
    elif persona == "architect":
        hint = "The architect designs and never edits source: put the change into plan.md for the engineer (writable: %s/<KEY>/ and %s/)." % (cfg.path("workDir"), cfg.path("adrDir"))
    elif persona == "reviewer":
        hint = "The reviewer reports and never fixes: record a finding in %s/<KEY>/review/round-N.md." % cfg.path("workDir")
    elif persona == "sentinel":
        hint = "The sentinel reports and never fixes: write to %s/." % cfg.path("reportsDir")
    elif zone == "design":
        hint = "The plan belongs to the architect: record a deviation in implementation.md and return NEEDS_ARCHITECT if it is material."
    elif zone == "review":
        hint = "Review reports belong to the reviewer: answer findings in implementation.md."
    else:
        hint = "This location belongs to another role."
    return Decision("deny", "%s is %s, which the %s persona may not modify. %s" % (rel, label, persona, hint), "zone-" + zone)


def _unapproved_source_edit(path: str, persona: str, cfg: Config, cwd: str) -> Optional[Decision]:
    """The engineer may not touch source while the branch's design is unapproved."""
    if persona != "engineer" or not path:
        return None
    if zone_of(util.rel_to_root(path, cfg.root, cwd), cfg) != "source":
        return None
    key = workitem.key_from_branch(util.current_branch(cfg.root))
    if not key or not os.path.isdir(workitem.item_dir(cfg, key)):
        return None
    approved, why = workitem.design_approved(cfg, key)
    if approved:
        return None
    return Decision("deny", "Implementation of %s cannot start: %s. Return to the orchestrator with STATUS: BLOCKED." % (key, why), "gate-design-approval")


# --------------------------------------------------------------- secrets ---

def _secret_content_decision(content: str, label: str, persona: str, cfg: Config) -> Optional[Decision]:
    mode = cfg.get("safeguards", "secrets", default="deny")
    if mode == "off" or not content:
        return None
    # Files are where hardcoded credentials live, so generic assignments
    # (`password = "…"`) block here too; only test-fixture noise is let through.
    findings = [f for f in secrets.scan_text(content, label) if secrets.severity_at_least(f["severity"], "medium")]
    if not findings:
        return None
    action = "deny" if (mode == "deny" or _is_persona(persona)) else "ask"
    reason = (
        "This would write credential material into %s:\n%s\n"
        "Never hardcode secrets. Reference them from the secret manager or an environment variable. "
        "If the value is a deliberate non-secret (test fixture, public identifier), build it at runtime or "
        "mark the line with a `crew:allow <reason>` comment - reviewers check every such marker."
        % (label or "a file", secrets.summarize(findings, label)))
    return Decision(action, reason, "secret-in-content")


def _sensitive_read_decision(path: str, persona: str, cfg: Config, cwd: str) -> Optional[Decision]:
    mode = "deny" if _is_persona(persona) else cfg.get("safeguards", "sensitiveFiles", default="ask")
    if mode == "off" or not path:
        return None
    absolute = os.path.expanduser(path)
    if not os.path.isabs(absolute):
        absolute = os.path.join(cwd, absolute)
    why = secrets.sensitive_path_reason(
        absolute, cfg.get("safeguards", "sensitiveFilePatterns", default=[]),
        cfg.get("safeguards", "sensitiveFileAllow", default=[]))
    if not why:
        return None
    return Decision(mode, "%s looks like a %s. Reading it would pull secrets into the conversation; "
                          "work from the variable names or an example file instead." % (path, why), "sensitive-file")


# ------------------------------------------------------------------ bash ---

def _cloud_action(category: str, persona: str, cfg: Config) -> Optional[str]:
    if category in ("read", "local", "plan"):
        return None
    if persona in READ_ONLY_PERSONAS:
        return "deny"
    if persona == "engineer":
        if category == "mutate":
            return cfg.get("cloud", "engineerMutations", default="deny")
        return "deny" if category in ("secret", "destroy") else "ask"
    main = cfg.get("cloud", "mainSession", default="ask")
    if category == "destroy":
        return "deny" if main == "deny" else "ask"
    if category == "mutate":
        return None if main == "allow" else main
    return "ask" if category == "secret" else None


def _needs_identity(found: classify.Classified) -> bool:
    if found.category == "local":
        return False
    if found.tool in ("terraform", "tofu", "terragrunt"):
        return found.category in ("plan", "mutate", "destroy") or found.detail.split(" ")[0] in ("state", "output", "show")
    return found.tool in ("aws", "kubectl", "oc", "helm", "eksctl", "cdk", "sam", "pulumi", "copilot")


def _write_targets(cmd: shellparse.Cmd) -> List[str]:
    targets = [target for op, target in cmd.redirects if op in (">", ">>", "&>", "&>>", ">|", "<>")]
    name, args = cmd.name, cmd.argv[1:]
    pos = [a for a in args if not a.startswith("-")]
    if name in _WRITE_COMMANDS:
        targets += pos
    elif name in ("cp", "ln", "install"):
        targets += pos[-1:]
    elif name in ("chmod", "chown", "chgrp"):
        targets += pos[1:]
    elif name in ("sed", "gsed") and any(a == "--in-place" or a.startswith("--in-place=") or re.match(r"^-[a-zA-Z]*i", a) for a in args):
        targets += pos[1:] or pos
    elif name == "perl" and any(re.match(r"^-[a-zA-Z0-9]*i", a) for a in args):
        targets += pos[-1:]
    elif name == "dd":
        targets += [a[3:] for a in args if a.startswith("of=")]
    elif name == "patch":
        targets.append(".")
    return [t for t in targets if t and t not in _DEVICES and not t.startswith("&")]


def _sensitive_tokens(cmd: shellparse.Cmd) -> List[str]:
    """Arguments that a command would read and that may be secret-bearing files."""
    name, args = cmd.name, cmd.argv[1:]
    out = [target for op, target in cmd.redirects if op in ("<", "<>")]
    if name in _SENSITIVE_SAFE:
        return out
    if name == "git":
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub not in _GIT_CONTENT:
            return out
        return out + [a.split(":", 1)[-1] for a in args if not a.startswith("-") and a != sub]
    if name == "openssl" and args[:1] and args[0] in _OPENSSL_PUBLIC:
        return out
    pos = []
    previous_flag = False
    for arg in args:
        if arg.startswith("-") and arg != "-":
            if "=" in arg and name in _FLAG_VALUE_READERS:
                pos.append(arg.split("=", 1)[1])
            previous_flag = "=" not in arg
            continue
        if previous_flag and name not in _FLAG_VALUE_READERS:
            previous_flag = False
            continue  # a value handed to a flag is consumed by the tool, not printed
        previous_flag = False
        pos.append(arg)
    if name in ("cp", "mv", "ln", "install", "rsync", "scp") and len(pos) > 1:
        pos = pos[:-1]
    for arg in pos:
        if "://" in arg:
            continue
        if name == "dd":
            if not arg.startswith("if="):
                continue
            arg = arg[3:]
        if "=@" in arg:
            arg = arg.split("=@", 1)[1]
        out.append(arg.lstrip("@"))
    return out


def _is_protected(branch: Optional[str], cfg: Config) -> bool:
    if not branch:
        return False
    return any(fnmatch.fnmatchcase(branch, pattern) for pattern in cfg.get("git", "protectedBranches", default=[]))


def _pr_gate(persona: str, cfg: Config) -> Optional[Decision]:
    if persona in READ_ONLY_PERSONAS:
        return Decision("deny", "Only the engineer opens pull requests, and only after the review approves.", "gh-pr-create")
    key = workitem.key_from_branch(util.current_branch(cfg.root))
    if not key or not os.path.isdir(workitem.item_dir(cfg, key)):
        return None
    approved, why = workitem.review_approved(cfg, key)
    if approved:
        return None
    return Decision("deny" if _is_persona(persona) else "ask",
                    "%s is a crew work item and %s. Run /crew:review %s before opening the pull request." % (key, why, key),
                    "gate-review-approval")


def _git_decisions(cmd: shellparse.Cmd, persona: str, cfg: Config, cwd: str, raw: str) -> List[Decision]:
    category, detail = classify.classify_git(cmd)
    read_only = persona in READ_ONLY_PERSONAS
    is_persona = _is_persona(persona)
    sub = detail.get("sub") or ""
    git_cwd = os.path.join(cwd, detail["cwd"]) if detail.get("cwd") else cwd
    out: List[Optional[Decision]] = []
    if any(key in cmd.env for key in _HOOK_SKIP_ENV) and sub in ("commit", "push", "merge", "rebase", "cherry-pick", "am"):
        category, detail = "bypass", dict(detail, why="environment override that skips git hooks")
    if category == "read":
        return []
    if category == "bypass":
        out.append(Decision("deny" if is_persona else "ask",
                            "`git %s` here bypasses the repository's verification hooks (%s). Fix what the hook reports instead." % (sub, detail.get("why")),
                            "git-bypass"))
    elif category == "config-global":
        out.append(Decision("deny" if is_persona else "ask", "Changing global git configuration affects every repository on this machine.", "git-config-global"))
    elif read_only and category != "worktree":
        out.append(Decision("deny", "The %s persona is read-only in git (`git %s` changes the repository). Report what should change instead." % (persona, sub), "git-read-only"))
    elif read_only and persona != "reviewer":
        out.append(Decision("deny", "The %s persona may not manage worktrees." % persona, "git-read-only"))
    elif category == "destructive":
        out.append(_d("ask", "`git %s` can discard work that is not committed anywhere (%s). Confirm that nothing of value is lost." % (sub, detail.get("why", "")), "git-destructive"))
    elif category == "commit":
        if is_persona and _is_protected(util.current_branch(git_cwd), cfg):
            out.append(Decision("deny", "Do not commit on a protected branch. Create a branch named after the ticket (%s) first." % cfg.get("git", "branchFormat"), "git-commit-protected"))
        if not cfg.get("git", "aiAttribution", default=False) and _AI_ATTRIBUTION.search(raw):
            out.append(Decision("deny", "This project does not put AI attribution in commits (git.aiAttribution is false). Remove the Co-Authored-By / generated-with trailer and commit again.", "git-ai-attribution"))
    elif category == "add":
        if detail.get("forced"):
            out.append(Decision("deny" if is_persona else "ask", "`git add --force` stages files the project deliberately ignores, which is how secrets and state files get committed.", "git-add-force"))
        for path in detail.get("paths") or []:
            absolute = path if os.path.isabs(path) else os.path.join(git_cwd, path)
            why = secrets.sensitive_path_reason(absolute, cfg.get("safeguards", "sensitiveFilePatterns", default=[]),
                                                cfg.get("safeguards", "sensitiveFileAllow", default=[]))
            if why:
                out.append(Decision("deny" if is_persona else "ask", "%s looks like a %s and must not be committed. Add it to .gitignore." % (path, why), "git-add-sensitive"))
    elif category == "push":
        current = util.current_branch(git_cwd)
        dests = [current if dest == "HEAD" else dest for dest in detail.get("dests") or []]
        protected = [dest for dest in dests if _is_protected(dest, cfg)]
        if detail.get("everything") or protected:
            out.append(Decision("deny" if is_persona else "ask",
                                "This pushes straight to a protected branch (%s). Push the feature branch and open a pull request." % (", ".join(protected) or "--all/--mirror"),
                                "git-push-protected"))
        if detail.get("delete"):
            out.append(Decision("deny" if is_persona else "ask", "This deletes a remote branch.", "git-push-delete"))
        if detail.get("force") and not detail.get("lease"):
            out.append(Decision("deny" if is_persona else "ask", "A plain force push can destroy other people's commits. Use --force-with-lease on your own feature branch if history really has to change.", "git-push-force"))
    return [d for d in out if d is not None]


def _gh_decisions(cmd: shellparse.Cmd, persona: str, cfg: Config) -> List[Decision]:
    category, label = classify.classify_gh(cmd)
    read_only = persona in READ_ONLY_PERSONAS
    is_persona = _is_persona(persona)
    if category == "read":
        return []
    if category == "secret":
        return [Decision("deny" if is_persona else "ask", "`gh %s` prints an access token." % label, "gh-secret")]
    if category == "pr-merge":
        return [Decision("deny" if is_persona else "ask", "`gh %s`: merging and approving pull requests is a human decision. Agents open the PR and stop." % label, "gh-pr-merge")]
    if read_only:
        return [Decision("deny", "The %s persona does not write to GitHub (`gh %s`). Return the content to the orchestrator instead." % (persona, label), "gh-read-only")]
    if category == "pr-create":
        gate = _pr_gate(persona, cfg)
        return [gate] if gate else []
    if category == "admin" and persona == "engineer":
        return [Decision("ask", "`gh %s` changes repository settings, secrets, releases or triggers workflows, which is outside implementing a ticket." % label, "gh-admin")]
    return []


def _crew_cli_decisions(cmd: shellparse.Cmd, persona: str) -> List[Decision]:
    sub = next((a for a in cmd.argv[1:] if not a.startswith("-")), "")
    is_persona = _is_persona(persona)
    if sub == "approve":
        if is_persona:
            return [Decision("deny", "Design approval is a human decision. Return STATUS: READY_FOR_APPROVAL and let the user approve.", "crew-approve")]
        return [Decision("ask", "Approving a design releases it for implementation. Confirm you have read design.md and plan.md.", "crew-approve")]
    if sub == "verdict":
        if persona == "reviewer":
            return []
        if is_persona:
            return [Decision("deny", "Only the reviewer records a review verdict.", "crew-verdict")]
        return [Decision("ask", "Recording a review verdict by hand overrides the reviewer persona.", "crew-verdict")]
    if sub == "baseline":
        action = next((a for a in cmd.argv[2:] if not a.startswith("-")), "list")
        if action in ("list", "show"):
            return []
        if is_persona:
            return [Decision("deny", "Accepting a security finding into the baseline is a human decision. Report the finding with your assessment.", "crew-baseline")]
        return [Decision("ask", "This accepts a security finding into the baseline, silencing it in future scans.", "crew-baseline")]
    if sub == "audit" and "--force-profile" in cmd.argv:
        if is_persona:
            return [Decision("deny", "An audit runs with a read-only profile. Overriding that is a human decision.", "crew-audit-profile")]
        return [Decision("ask", "This audits with a profile that is not on the project's read-only list.", "crew-audit-profile")]
    if sub == "schedule" and is_persona:
        return [Decision("deny", "Installing scheduled jobs changes the user's machine; ask the user to run it.", "crew-schedule")]
    return []


def _curl_writes(cmd: shellparse.Cmd) -> bool:
    args = cmd.argv[1:]
    for index, arg in enumerate(args):
        low = arg.lower()
        if arg in ("-X", "--request") and index + 1 < len(args) and args[index + 1].upper() not in ("GET", "HEAD", "OPTIONS"):
            return True
        if re.match(r"^-X(POST|PUT|PATCH|DELETE)$", arg, re.I) or re.match(r"^--request=(?!get|head|options)", low):
            return True
        if arg in ("-d", "-F", "-T") or low.startswith(("--data", "--form", "--upload-file", "--json", "--post-data", "--post-file", "--body-data", "--body-file")):
            return True
        if low.startswith("--method=") and low.split("=", 1)[1] not in ("get", "head", "options"):
            return True
        if re.match(r"^-[a-zA-Z]*[dFT]$", arg) and not arg.startswith("--") and cmd.name == "curl":
            return True
    return False


def _opaque_execution(cmd: shellparse.Cmd) -> Optional[str]:
    """Why a command hides what it really does, or None when it does not."""
    name, args = cmd.name, cmd.argv[1:]
    if name in shellparse.SHELLS:
        piped = cmd.sep in ("|", "|&")
        has_script = any(not a.startswith("-") for a in args)
        inline = any(a.startswith("-") and not a.startswith("--") and "c" in a[1:] for a in args)
        if piped and not has_script and not inline:
            return "This pipes generated text into a shell."
        script = next((a for a in args if not a.startswith("-")), "")
        if script and not inline and _MUTATING_NAME.search(os.path.basename(script)):
            return "`%s` looks like a script that changes an environment." % os.path.basename(script)
        return None
    if name in _INTERPRETERS or re.match(r"^python[0-9.]*$", name):
        for index, arg in enumerate(args):
            if arg in _INLINE_FLAGS and index + 1 < len(args) and _INLINE_ACTS.search(args[index + 1]):
                return "This inline %s code runs other programs, writes files or calls a cloud API." % name
        if name in ("awk", "gawk"):
            program = next((a for a in args if not a.startswith("-")), "")
            if re.search(r"\bsystem\(|\|\s*\"|>\s*\"", program):
                return "This awk program runs commands or writes files."
        return None
    if name in _RUNNERS:
        words = [a for a in args if not a.startswith("-") and a not in ("run", "exec", "run-script", "x")]
        hit = next((w for w in words[:3] if _MUTATING_NAME.search(w)), None)
        if hit:
            return "`%s %s` looks like a target that changes an environment." % (name, hit)
        return None
    if ("/" in cmd.argv[0] or cmd.argv[0].endswith((".sh", ".bash", ".py", ".rb", ".js"))) and _MUTATING_NAME.search(os.path.basename(cmd.argv[0])):
        return "`%s` looks like a script that changes an environment." % os.path.basename(cmd.argv[0])
    return None


def _bash_decisions(command: str, persona: str, cfg: Config, cwd: str, temp_roots: List[str]) -> List[Decision]:
    out: List[Optional[Decision]] = []
    read_only = persona in READ_ONLY_PERSONAS
    is_persona = _is_persona(persona)
    soft = "deny" if is_persona else "ask"

    if _PIPE_TO_SHELL.search(command):
        out.append(Decision(soft, "This pipes a download straight into an interpreter. Download the script, read it, verify its checksum, then run it.", "pipe-to-shell"))
    leaked = secrets.blocking(secrets.scan_text(command, generic=False))
    if leaked and cfg.get("safeguards", "secrets", default="deny") != "off":
        out.append(Decision(soft, "The command line itself contains credential material:\n%s\nPass secrets through the environment or a secret manager; a literal ends up in shell history, logs and transcripts." % secrets.summarize(leaked), "secret-in-command"))

    parsed = shellparse.parse(command)
    if parsed.inline_credentials:
        out.append(Decision(soft, "Static AWS credentials are set inline. Use a named profile or SSO session instead.", "inline-credentials"))

    constrained = read_only or (persona == "engineer" and cfg.get("cloud", "engineerMutations", default="deny") == "deny")
    allowed_profiles = cfg.get("cloud", "readOnlyProfiles", default=[]) if constrained else []
    allowed_contexts = cfg.get("cloud", "readOnlyKubeContexts", default=[]) if constrained else []
    needs_profile = needs_context = False
    here = cwd

    for cmd in parsed.commands:
        name = cmd.name
        if not name:
            continue
        if name == "cd" and len(cmd.argv) == 2 and not cmd.nested:
            here = os.path.normpath(os.path.join(here, os.path.expanduser(cmd.argv[1])))
            continue
        if cmd.dynamic and is_persona:
            out.append(Decision("deny" if read_only else "ask", "The program name `%s` is computed at run time, so the guard cannot check it. Write the command literally." % cmd.argv[0], "dynamic-command"))
            continue

        found = classify.classify_cloud(cmd)
        if found is not None:
            action = _cloud_action(found.category, persona, cfg)
            if action:
                who = ("The %s persona" % persona) if is_persona else "This session"
                verb = "may not run" if action == "deny" else "needs confirmation for"
                out.append(Decision(action, "%s %s `%s %s`: %s." % (who, verb, found.tool, found.detail, _CATEGORY_WHY.get(found.category, found.category)), "cloud-" + found.category))
            if _needs_identity(found):
                if found.tool in ("kubectl", "oc", "helm"):
                    needs_context = True
                else:
                    needs_profile = True
        if name == "assume" and allowed_profiles:
            needs_profile = True
        if name == "git":
            out.extend(_git_decisions(cmd, persona, cfg, here, command))
        elif name == "gh" and found is None:
            out.extend(_gh_decisions(cmd, persona, cfg))
        elif name == "crew":
            out.extend(_crew_cli_decisions(cmd, persona))
            if "--with-plan" in cmd.argv or cmd.argv[1:2] == ["tfplan"] and "--run" in cmd.argv:
                needs_profile = True  # it runs terraform plan on the caller's behalf
        elif name == "pre-commit" and cmd.argv[1:2] == ["uninstall"]:
            out.append(Decision(soft, "Uninstalling pre-commit removes a verification layer.", "git-bypass"))
        elif name in ("curl", "wget", "http", "https") and read_only and _curl_writes(cmd):
            out.append(Decision("deny", "The %s persona does not send data to external systems (`%s` with a request body or a writing method)." % (persona, name), "external-write"))
        elif name == "rm" and any(re.match(r"^-[a-zA-Z]*[rR]", a) or a == "--recursive" for a in cmd.argv[1:]):
            if any(_RM_ROOTS.match(a) for a in cmd.argv[1:] if not a.startswith("-")):
                out.append(Decision(soft, "This recursive delete targets a root, home or whole-directory path.", "rm-catastrophic"))
        elif name in ("env", "printenv", "set") and is_persona:
            dump = len(cmd.argv) == 1 and not cmd.redirects
            named = name == "printenv" and any(_SECRET_VAR.search("$" + a) for a in cmd.argv[1:])
            if dump or named:
                out.append(Decision("deny", "Dumping the environment prints every token the session holds. Print only the specific non-secret variable you need.", "env-dump"))
        elif name in ("export", "declare", "typeset") and is_persona and any(a in ("-p", "-x") for a in cmd.argv[1:]) and len(cmd.argv) == 2:
            out.append(Decision("deny", "Dumping the environment prints every token the session holds.", "env-dump"))
        elif name in ("echo", "printf") and is_persona and any(_SECRET_VAR.search(a) for a in cmd.argv[1:]):
            out.append(Decision("deny", "This prints the value of a secret-bearing environment variable. Test for presence with `[ -n \"$VAR\" ]` instead.", "env-secret-print"))

        opaque = _opaque_execution(cmd)
        if opaque and is_persona:
            out.append(Decision("deny" if read_only else "ask", "%s The guard cannot see what it does, so the %s persona may not run it this way%s."
                                % (opaque, persona, "" if read_only else " without confirmation"), "opaque-execution"))

        for target in _write_targets(cmd):
            out.append(_zone_decision(target, persona, cfg, here, temp_roots))
        for token in _sensitive_tokens(cmd):
            out.append(_sensitive_read_decision(token, persona, cfg, here))

    if allowed_profiles and needs_profile:
        hint = "Select one explicitly, e.g. `assume %s && …` or `AWS_PROFILE=%s …` (allowed: %s)." % (allowed_profiles[0], allowed_profiles[0], ", ".join(allowed_profiles))
        if not parsed.profiles:
            out.append(Decision("deny", "The %s persona must use a read-only cloud profile, and this command does not name one. %s" % (persona, hint), "cloud-profile"))
        else:
            wrong = sorted(p for p in parsed.profiles if p not in allowed_profiles)
            if wrong:
                out.append(Decision("deny", "Profile %s is not on this project's read-only list. %s" % (", ".join(wrong), hint), "cloud-profile"))
            for profile in sorted(parsed.profiles):
                failed = profilecheck.cached_failure(cfg, profile)
                if failed:
                    out.append(Decision("deny", "The last verification showed this profile is not read-only. %s. Fix the role, then run "
                                                "`crew verify-profile %s`." % (failed, profile), "cloud-profile-unverified"))
    if allowed_contexts and needs_context:
        wrong = sorted(c for c in parsed.kube_contexts if c not in allowed_contexts)
        if not parsed.kube_contexts or wrong:
            out.append(Decision("deny", "The %s persona must pass --context with a read-only kube context (allowed: %s)." % (persona, ", ".join(allowed_contexts)), "kube-context"))

    if parsed.uncertain and is_persona and _CLOUD_WORD.search(command):
        out.append(Decision("deny" if read_only else "ask", "The guard could not fully parse this command and it involves a cloud tool. Split it into simpler commands.", "unparsed-cloud-command"))
    return [d for d in out if d is not None]


# ------------------------------------------------------------ entrypoint ---

def _new_content(tool_name: str, tool_input: Dict[str, Any]) -> str:
    if tool_name == "Write":
        return str(tool_input.get("content") or "")
    if tool_name == "Edit":
        return str(tool_input.get("new_string") or "")
    if tool_name == "MultiEdit":
        return "\n".join(str(edit.get("new_string") or "") for edit in tool_input.get("edits") or [] if isinstance(edit, dict))
    if tool_name == "NotebookEdit":
        return str(tool_input.get("new_source") or "")
    return ""


def evaluate(event: Dict[str, Any], cfg: Config) -> Optional[Decision]:
    """Strongest decision for a PreToolUse event, or None for no opinion."""
    tool_name = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    persona = persona_of(event)
    cwd = str(event.get("cwd") or cfg.root)
    temp_roots = [str(event.get("scratchpad_dir") or "")]
    found: List[Optional[Decision]] = []

    if tool_name == "Bash":
        found.extend(_bash_decisions(str(tool_input.get("command") or ""), persona, cfg, cwd, temp_roots))
    elif tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
        found.append(_zone_decision(path, persona, cfg, cwd, temp_roots))
        found.append(_unapproved_source_edit(path, persona, cfg, cwd))
        rel = util.rel_to_root(path, cfg.root, cwd) if path else ""
        found.append(_secret_content_decision(_new_content(tool_name, tool_input), rel, persona, cfg))
    elif tool_name == "Read":
        found.append(_sensitive_read_decision(str(tool_input.get("file_path") or ""), persona, cfg, cwd))
    elif tool_name == "Grep":
        path = str(tool_input.get("path") or "")
        if path and os.path.isfile(os.path.join(cwd, os.path.expanduser(path))):
            found.append(_sensitive_read_decision(path, persona, cfg, cwd))
    elif tool_name.startswith("mcp__"):
        category, tool = classify.classify_mcp(tool_name)
        is_persona = _is_persona(persona)
        if category == "merge":
            found.append(Decision("deny" if is_persona else "ask", "Merging or approving a pull request (%s) is a human decision." % tool, "mcp-merge"))
        elif category == "write" and persona in READ_ONLY_PERSONAS:
            found.append(Decision("deny", "The %s persona does not write to external systems (%s). Return the content to the orchestrator, which posts it with the user's consent." % (persona, tool), "mcp-write"))
        elif category == "write" and re.search(r"(?i)create[_\-]?pull[_\-]?request|createpullrequest", tool):
            found.append(_pr_gate(persona, cfg))
        try:
            payload = json.dumps(tool_input, ensure_ascii=False)
        except (TypeError, ValueError):
            payload = ""
        leaked = secrets.blocking(secrets.scan_text(payload, generic=False))
        if leaked and cfg.get("safeguards", "secrets", default="deny") != "off":
            found.append(Decision("deny", "This would send credential material to an external system via %s:\n%s" % (tool, secrets.summarize(leaked)), "secret-to-mcp"))

    decisions = [d for d in found if d is not None]
    if not decisions:
        return None
    top = max(_RANK[d.action] for d in decisions)
    chosen = [d for d in decisions if _RANK[d.action] == top]
    reasons: List[str] = []
    for decision in chosen:
        if decision.reason not in reasons:
            reasons.append(decision.reason)
    prefix = "crew guard (%s): " % persona if _is_persona(persona) else "crew guard: "
    action = chosen[0].action
    text = prefix + "\n".join(reasons[:3])
    if action == "ask" and str(event.get("permission_mode") or "") in _NO_PROMPT_MODES:
        # A confirmation nobody is shown is not a control, so it becomes a block.
        action = "deny"
        text += ("\n(This needs a human confirmation, which the current permission mode does not show. "
                 "Switch to a prompting mode, or relax the rule in .crew/config.json.)")
    return Decision(action, text, ",".join(sorted(set(d.rule for d in chosen))))
