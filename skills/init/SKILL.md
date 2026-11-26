---
name: init
description: Set up the crew plugin in the current project - configuration, ignore rules, commit-time secret scanning, the scheduled CI scan, recommended Claude Code settings, and read-only cloud access.
argument-hint: "[minimal]"
disable-model-invocation: true
---

# Initialise crew in this project

Input: **$ARGUMENTS**

Everything crew knows about a project lives in that project's `.crew/` directory, so this is done once per repository. Nothing here changes how other repositories behave.

## 1. Look before changing anything

```bash
crew doctor
git status --short
```

Tell the human what is already in place and what is missing.

## 2. Ask what to set up

Use AskUserQuestion (multi-select). With `minimal`, do only the first item.

- **Project configuration** - `.crew/config.json`, secret and state patterns in `.gitignore`, the work item directory. Always.
- **Commit-time secret scan** - a git pre-commit hook that blocks commits containing credentials (installs a small runtime under `~/.crew/runtime`).
- **pre-commit framework config** - a `.pre-commit-config.yaml` with gitleaks, Terraform, shell and workflow checks. Skip if the project already has one.
- **Scheduled CI scan** - a GitHub Actions workflow that scans daily and on pull requests.
- **Claude Code settings** - recommended permission rules and plugin enablement for everyone who works in this repository.

Then run `crew init` with the matching flags: `--git-hooks`, `--pre-commit`, `--ci`. It never overwrites an existing file.

## 3. Fill in the configuration with the human

Open `.crew/config.json` and settle these - by reading the repository first, asking only what cannot be found:

- **`tracker`** - Jira base URL (and the acceptance-criteria custom field, if the project uses one) or the GitHub repository. Credentials are never stored here: Jira reads `JIRA_EMAIL` + `JIRA_API_TOKEN` or `JIRA_PAT` from the environment; GitHub uses `gh`.
- **`git`** - default and protected branches, branch and commit formats. `crew init` detects these from history; confirm them against the project's contribution rules and commit lint configuration.
- **`cloud.readOnlyProfiles` / `readOnlyKubeContexts`** - the identities the personas must use. If none exist yet, say plainly that until they do, "read-only" rests on command checks alone, and point to the IAM module in the plugin's `templates/iam/`. Creating the role is infrastructure work - it goes through a ticket, not through this setup. Once profiles are listed, run `crew verify-profile`: it asks AWS whether each one can change anything or read secrets, and reports the ones that are not what they claim.
- **`cloud.mainSession`** - `ask` (default) confirms mutating cloud commands in the human's own session; `allow` suits a repository where applying from the terminal is the normal workflow; `deny` forbids it. Destroying always asks.
- **`environments`** - name, profile, region, kube context and read-only health-check commands per environment; the reviewer runs them.
- **`qualityGates.terraformRoots`** - the roots (directory, variable file) to plan with `crew gates --with-plan`.

Editing the configuration is confirmed by the human each time (it is a guardrail file).

## 4. Claude Code settings (if chosen)

`crew init --print-settings` prints the recommended entries. Show them, then merge them into `.claude/settings.json` without removing anything that is there. `crew init --print-sandbox-settings` prints optional sandbox hardening (credential-file protection and a network allowlist) - explain that it restricts what shell commands can reach, and apply it only if the human wants it.

## 5. Finish

```bash
crew doctor
crew scan --quick
```

Report what was set up, what `doctor` still flags and how to fix each item, and the first scan's result. If the scan has findings, offer `/crew:safeguard` for triage.

Suggest committing `.crew/config.json`, `.gitignore`, and any workflow or pre-commit file on a branch through a normal pull request, and adding the snippet from the plugin's `templates/project/CLAUDE.snippet.md` to the project's CLAUDE.md. Do not commit for the human unless asked.
