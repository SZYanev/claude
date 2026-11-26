# Configuration

Each repository has its own `.crew/config.json`. Nothing is shared between repositories, and nothing about a repository is stored in the plugin. The file is optional: without it the strict defaults apply and the guards still work.

`crew init` writes the file with detected values. It is a guardrail file - a persona cannot edit it, and an edit from your own session is confirmed.

**The project is resolved from the path being worked on**: the nearest directory, walking up from the file or working directory, that has `.crew/config.json` or is a git repository. A session started in a folder that merely contains several repositories applies each repository's own configuration to work inside it.

Unknown keys, wrong types and invalid values are reported by `crew doctor` and at session start. They never disable a guard: the default for that key is used.

## Reference

### `tracker`

| Key | Default | Meaning |
|---|---|---|
| `type` | `"auto"` | `auto` decides from the reference (`PROJ-1` is Jira, `#1` is GitHub); `jira` or `github` forces one |
| `jiraBaseUrl` | `""` | For example `https://example.atlassian.net`. Must be `https`. Credentials are only ever sent to this host |
| `jiraAcceptanceField` | `""` | Custom field holding acceptance criteria, for example `customfield_10042`. Otherwise they are extracted from the description |
| `githubRepo` | `""` | `owner/repo` for bare issue numbers; default is the current repository |

Credentials are read from the environment, never from this file:

| Tracker | Variables |
|---|---|
| Jira Cloud | `JIRA_EMAIL` and `JIRA_API_TOKEN` |
| Jira Data Center | `JIRA_PAT` |
| GitHub, GitHub Enterprise | the `gh` CLI's own login (`gh auth login`, `GH_HOST` for Enterprise) |

If a Jira or GitHub MCP server is connected to the session, the orchestrator can fetch tickets through it instead. Personas other than the engineer may only use MCP tools that read.

### `git`

| Key | Default | Meaning |
|---|---|---|
| `defaultBranch` | detected | Base for branches and diffs |
| `protectedBranches` | `main`, `master`, `develop`, `production`, `prod`, `release/*` | Glob patterns. Personas cannot commit or push to these; you are asked |
| `branchFormat` | `{type}/{ticket}-{slug}` | The branch name must contain the ticket key - the gates find the work item through it |
| `commitFormat` | `{type}({ticket}): {summary}` | Also used for the pull request title. `crew init` detects `{ticket}: {summary}` style from history |
| `aiAttribution` | `false` | When false, a commit carrying a `Co-Authored-By: Claude` or "generated with" trailer is refused |
| `draftPr` | `false` | Open pull requests as drafts |

### `paths`

| Key | Default |
|---|---|
| `workDir` | `.crew/work` |
| `adrDir` | `docs/adr` |
| `reportsDir` | `.crew/reports` |

### `cloud`

| Key | Default | Meaning |
|---|---|---|
| `provider` | `"aws"` | Informational |
| `readOnlyProfiles` | `[]` | When set, every cloud command from the architect, reviewer and sentinel - and from the engineer unless `engineerMutations` is `ask` - must select one of these explicitly (`assume <p> && …`, `AWS_PROFILE=<p> …`, `--profile <p>`, `aws-vault exec <p> -- …`) |
| `readOnlyKubeContexts` | `[]` | The same for `kubectl` and `helm` with `--context` / `--kube-context` |
| `engineerMutations` | `"deny"` | `ask` lets the engineer run a mutating command after you confirm that specific command. Destroying is always denied to personas |
| `mainSession` | `"ask"` | Mutating cloud commands in your own session: `ask`, `allow` (for a repository where applying from the terminal is the normal workflow) or `deny`. Destroying always asks |

### `environments`

A list the reviewer uses for environment checks, and that personas see as context:

```json
"environments": [
  {
    "name": "dev",
    "awsProfile": "nonprod-readonly",
    "region": "eu-central-1",
    "kubeContext": "dev-readonly",
    "healthChecks": [
      "curl -fsS https://dev.example.com/health",
      "AWS_PROFILE=nonprod-readonly aws ecs describe-services --cluster dev --services api --query 'services[].{running:runningCount,desired:desiredCount}'"
    ]
  }
]
```

Health checks run through the Bash tool and therefore through the guard: they must be read-only.

### `qualityGates`

| Key | Meaning |
|---|---|
| `terraformRoots` | Roots to plan with `crew gates --with-plan`: strings, or objects `{ "dir": "infra", "varFile": "env/dev.tfvars", "args": [], "name": "dev" }` |
| `extra` | More gates: `{ "name": "contract tests", "run": "make contract-test", "cwd": ".", "timeout": 600 }` |
| `skip` | Gate names to skip, for example `["node-test"]`. A skipped gate is reported as skipped, never as passed |

Built-in gates, each run only when relevant files changed and the tool exists: `secrets`, `exposure`, `ci-hardening`, `controls` (weakened checks), `dependencies` (new or changed third-party code), `terraform-fmt`, `terraform-validate`, `tflint`, `terraform-plan`, `shellcheck`, `actionlint`, `zizmor`, `hadolint`, `helm-lint`, `node-lint` / `node-typecheck` / `node-test`, `ruff` or `python-compile`, `pytest` or `unittest`, `gofmt`, `go-vet`, `go-test`, `pre-commit`.

### `review`

| Key | Default | Meaning |
|---|---|---|
| `maxRounds` | `3` | Review rounds before the loop stops and you decide |

### `safeguards`

| Key | Default | Meaning |
|---|---|---|
| `secrets` | `"deny"` | A secret being written into a file by your own session: `deny`, `ask` or `off`. Personas are always denied |
| `sensitiveFiles` | `"ask"` | Your own session reading a secret-bearing file: `ask`, `deny` or `off`. Personas are always denied |
| `prompt` | `"block"` | A credential pasted into a prompt: `block`, `warn` or `off` |
| `intervalHours` | `24` | How old the last scan may be before the session monitor rescans. `0` disables interval scans |
| `failOn` | `"high"` | Severity at which a scan fails and notices are raised. Credential findings fail from `medium` regardless - a hardcoded password must never wait for a threshold |
| `exclude` | `[]` | Extra glob patterns to leave out of scans (`legacy/**`). Dependencies, build output and lockfiles are excluded already |
| `sensitiveFilePatterns` | `[]` | Extra secret-bearing file patterns |
| `sensitiveFileAllow` | `[]` | Patterns that are not sensitive in this project (`fixtures/.env`) |
| `liveCloudChecks` | `false` | Include the live AWS checks in every full scan (otherwise only with `--cloud`) |
| `liveCloudProfile` | `""` | Read-only profile for the live checks |
| `liveCloudRegions` | `[]` | Regions to check; default is the profile's region |
| `audit` | `true` | Keep the local audit trail in `.crew/audit/` |

## Read-only cloud access

The guard checks commands; credentials decide what is possible. Set up a dedicated read-only role per account with the Terraform module in `templates/iam/architect-readonly/` (configuration reads allowed; secret values, data-plane reads, shells and privilege escalation explicitly denied), give it a named profile, and list that profile in `cloud.readOnlyProfiles`. `templates/iam/README.md` has the steps, including a matching Kubernetes role without access to Secrets.

Then prove it: `crew verify-profile` simulates what the role behind each read-only profile may do and fails if it can change anything, read a secret or open a shell. The guard refuses a profile that failed. `crew doctor` shows the last result and warns when it is older than seven days or was never run; `crew doctor --verify-cloud` refreshes it.

Until a read-only profile is configured, `crew doctor` reports it as a warning: the personas are limited by command checks only.

## Claude Code settings

`crew init --print-settings` prints entries to merge into the repository's `.claude/settings.json`: the marketplace and plugin enablement (so everyone who opens the repository gets the plugin), deny rules for secret-bearing files, and ask rules for commands that change things. They overlap the guard on purpose - two independent mechanisms.

`crew init --print-sandbox-settings` prints optional OS-level hardening: credential files denied to every subprocess and a network allowlist. Adjust the allowed domains to what your builds need before enabling it.

## Files crew creates in a repository

| Path | Commit it? |
|---|---|
| `.crew/config.json` | Yes |
| `.crew/baseline.json` | Yes - accepted findings are reviewed like code |
| `.crew/work/<KEY>/` | Yes, on the feature branch |
| `docs/adr/` | Yes |
| `.crew/reports/`, `.crew/audit/` | No - they ignore themselves |
| `.gitignore` block, `.pre-commit-config.yaml`, `.github/workflows/crew-safeguard.yml` | Yes |

Outside the repository: `~/.crew/runtime/` (a copy of the scanner for git hooks and schedulers, so they survive plugin updates), `~/.crew/logs/`, and on macOS a LaunchAgent per scheduled repository.

## Environment variables

| Variable | Use |
|---|---|
| `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PAT` | Jira access |
| `CREW_CONFIG` | Use a different configuration file |
| `CREW_BIN`, `CREW_PYTHON` | Override the runtime path and interpreter in the git hook |
| `CREW_HOOK_DEBUG` | Path of a file that records which hook fired for which persona (no content) |
