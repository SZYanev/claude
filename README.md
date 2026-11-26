# crew

A Claude Code plugin that turns a ticket into a reviewed pull request with a small delivery crew - an **architect**, an **engineer** and an independent **reviewer** - and wraps the whole thing in guardrails that keep credentials, over-permissive roles and exposed environments out of your repositories.

It is project-agnostic. Install it once; every repository keeps its own configuration, work items and reports in its own `.crew/` directory, and one session can move between repositories without carrying rules from one into another.

```mermaid
flowchart LR
  T([Ticket<br/>Jira / GitHub]) --> A[Architect<br/>read-only cloud]
  A -->|design, ADRs,<br/>diagrams, plan| G1{{Human approves<br/>the design}}
  G1 --> E[Engineer<br/>feature branch]
  E -->|code, tests,<br/>gates, tf plan| R[Reviewer<br/>independent]
  R -->|changes requested| E
  R -->|approved| G2{{Human confirms}}
  G2 --> PR([Pull request])
  PR --> H{{Humans review,<br/>merge, deploy}}
  S[[Guard hooks + safeguard scans]] -.-> A & E & R
```

## What you get

| | |
|---|---|
| **Personas** | `architect` designs and never edits code or infrastructure. `engineer` implements an approved plan on a branch and never applies or merges. `reviewer` verifies independently and never fixes. `sentinel` triages security findings. |
| **Workflow commands** | `/crew:deliver <ticket>` runs the whole pipeline; `/crew:design`, `/crew:implement`, `/crew:review`, `/crew:pr` run one phase; `/crew:safeguard`, `/crew:audit <environment>`, `/crew:status`, `/crew:init`. |
| **Guard hooks** | Every tool call is checked against the caller's role: no secrets written to files, no secret files read, no cloud mutation, no pushes to protected branches, no merges, no bypassed checks. Command output is redacted before the model sees it. |
| **Human gates** | Two decisions cannot be delegated: approving a design and opening (then merging) a pull request. Approvals are bound to content - change the plan or the code afterwards and they lapse. |
| **Safeguard scans** | Secrets, Terraform/Kubernetes/Docker exposure, GitHub Actions hardening, tracked secret files, optional live AWS posture - on an interval, in CI, and at commit time. Findings are fingerprinted; accepting one takes a human, a reason and an expiry. |
| **Environment audits** | `/crew:audit dev` inspects a live environment read-only - roles, trust and permissions, security groups and open ports, bucket access, networking, logging - traces each finding to the code that defines it, and reports what it could not check. |
| **A `crew` CLI** | The deterministic half: ticket intake, work-item state, quality gates, Terraform plan summaries, scans, project setup. Python standard library only. |

## Install

```text
/plugin marketplace add SZYanev/claude
/plugin install crew@crew-marketplace
```

Then, once per repository:

```text
/crew:init
```

which writes `.crew/config.json`, adds secret and state patterns to `.gitignore`, and optionally installs a commit-time secret scan, a scheduled CI scan and recommended Claude Code settings. `crew doctor` tells you what is still missing.

To try it from a checkout without installing: `claude --plugin-dir /path/to/this/repo`.

**Requirements:** Python 3.8+, git, and the GitHub CLI (`gh`). Everything else is optional and detected: terraform, tflint, trivy or checkov, gitleaks, shellcheck, actionlint, zizmor, hadolint, infracost, aws, kubectl.

## Use

```text
/crew:deliver PROJ-123
```

1. **Intake** - the ticket is fetched, normalised and checked against a Definition of Ready.
2. **Design** - the architect inspects the repository and the live cloud configuration read-only, asks you what it cannot determine, and writes `discovery.md`, `design.md` (options, diagrams, threat model, cost, rollout), ADRs and `plan.md`.
3. **You approve** the design, or send it back.
4. **Implement** - the engineer works task by task on `type/PROJ-123-slug`: change, test, verify, self-review, commit. Quality gates and a Terraform plan summary run before hand-off.
5. **Review** - a fresh reviewer checks conformance to the design, reviews the diff, re-runs the gates itself, looks for regressions, audits the plan and checks the environments. Findings go back to the engineer; the loop is capped.
6. **You confirm**, and the engineer pushes the branch and opens the pull request with a full summary.
7. **Humans** review, merge and deploy. `/crew:review PROJ-123 post-deploy` verifies the environment afterwards.

Everything is written to `.crew/work/PROJ-123/` and travels with the pull request. `crew status PROJ-123` shows the phase and the next step at any time.

## The guardrails, briefly

- **Least privilege per persona**, enforced by one hook that reads who is calling. The architect cannot write outside the work item; the reviewer cannot edit code; nobody can run `terraform apply`, `kubectl delete`, `gh pr merge`, a force push or `--no-verify`.
- **Secrets**: blocked when written into a file, a command or an external tool; blocked when pasted into a prompt; redacted from command output; secret-bearing files cannot be read by a persona.
- **Read-only cloud that is actually read-only**: configure a read-only profile per account (`templates/iam/` has the IAM role) and the guard refuses any persona command that does not select it.
- **Fail closed**: if the guard cannot run, the tool call is blocked.
- **Honest about limits**: a hook that reads shell text is a tripwire, not a sandbox. The boundaries that hold are the credentials an agent has, branch protection, and CI. [docs/safeguards.md](docs/safeguards.md) spells out what is enforced where.

## Configuration

`.crew/config.json`, per repository. The parts you will touch first:

```json
{
  "tracker": { "type": "jira", "jiraBaseUrl": "https://example.atlassian.net" },
  "git": { "protectedBranches": ["main", "release/*"], "commitFormat": "{type}({ticket}): {summary}" },
  "cloud": {
    "readOnlyProfiles": ["nonprod-readonly", "prod-readonly"],
    "mainSession": "ask"
  },
  "environments": [
    { "name": "dev", "awsProfile": "nonprod-readonly", "region": "eu-central-1",
      "healthChecks": ["curl -fsS https://dev.example.com/health"] }
  ],
  "qualityGates": { "terraformRoots": [{ "dir": "infra", "varFile": "env/dev.tfvars" }] }
}
```

Tracker credentials never go in this file: Jira reads `JIRA_EMAIL` + `JIRA_API_TOKEN` (Cloud) or `JIRA_PAT` (Data Center) from the environment, GitHub uses `gh`. Full reference: [docs/configuration.md](docs/configuration.md).

## Repository layout

```text
.claude-plugin/     plugin and marketplace manifests
agents/             the four personas
skills/             workflow commands and the knowledge the personas preload
hooks/hooks.json    hook wiring (guard, redaction, context, notices)
monitors/           the in-session interval scan
bin/crew            CLI entry point
lib/crew/           runtime: guard, classifier, scanner, tickets, gates, work items
templates/          work-item documents, project bootstrap files, CI workflow, IAM role
docs/               how it works, and why
tests/              the test suite (python3 -m unittest)
```

## Documentation

- [docs/workflow.md](docs/workflow.md) - the pipeline, the artifacts and the gates
- [docs/personas.md](docs/personas.md) - what each persona may and may not do
- [docs/safeguards.md](docs/safeguards.md) - threat model, controls, scans and their limits
- [docs/configuration.md](docs/configuration.md) - every configuration key, integrations, read-only cloud setup
- [docs/architecture.md](docs/architecture.md) - how the plugin is built, and the decisions behind it ([docs/adr/](docs/adr/))
- [CLAUDE.md](CLAUDE.md) - rules for working on this repository

## Development

```bash
make check        # tests on every available Python, shellcheck, manifest validation, self-scan
make test
```

## License

Apache-2.0. See [LICENSE](LICENSE).
