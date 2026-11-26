<p align="center">
  <img src=".claude-plugin/icon.png" width="96" alt="crew">
</p>

# crew

A Claude Code plugin for teams that ship infrastructure and backend work through tickets and pull requests.

You give it a ticket. An architect designs the change, an engineer builds it on a branch, and a separate reviewer checks the result before a pull request is opened. A guard watches every tool call along the way, so nobody on that crew can apply infrastructure, merge, push to `main`, or read and write secrets.

It isn't tied to any one project. Install it once, run `/crew:init` in a repository, and that repository keeps its own settings, work items and reports in a `.crew/` folder. A session that moves between repositories picks up each one's rules as it goes.

```mermaid
flowchart LR
  T([Ticket]) --> A[Architect]
  A -->|design + plan| G1{{You approve}}
  G1 --> E[Engineer]
  E -->|branch, tests, plan| R[Reviewer]
  R -->|changes requested| E
  R -->|approved| G2{{You confirm}}
  G2 --> PR([Pull request])
```

## Why it exists

Letting one agent design, write and "review" its own change gives you a fast way to produce unreviewed code. Splitting the work into roles only helps if the roles are real: the reviewer must not have seen the author's reasoning, the architect must not be able to quietly edit code, and nobody should be one command away from production.

So the split here is enforced, not suggested. Each persona runs in its own context with its own permissions, hand-offs happen through files that have exactly one owner, and the two decisions that matter most stay with a person.

## The personas

Four agents. Each is defined as much by what it can't do as by what it does.

### Architect

Reads the ticket, the repository and the live cloud configuration, then writes down what should be built and why. It is expected to push back: question the ticket, propose the smallest thing that works, compare real alternatives, and attack its own design before handing it over. If something important is unclear, it asks instead of guessing.

- **Produces:** a discovery note (current state, with evidence), a design with diagrams, a threat and cost assessment, an implementation plan, and ADRs for decisions that are expensive to reverse.
- **Cannot:** edit code, change anything in git, or do more than read cloud configuration. No data, no secret values, no shells into workloads.

### Engineer

Implements the approved plan on a feature branch, one task at a time: change, test, verify, read its own diff, commit. Before handing off it runs the quality gates and summarises the Terraform plan. If the plan turns out not to fit reality, it stops and says so rather than redesigning on its own.

- **Produces:** commits on a ticket branch, tests, an implementation log, and eventually the pull request.
- **Cannot:** start before the design is approved, apply or deploy anything, merge, push to a protected branch, skip a check, or open the pull request before the review approves that exact change.

### Reviewer

The last check before a person sees the pull request. It starts fresh every round and never sees the engineer's conversation, only the documents and the diff. It treats the engineer's summary as a list of claims and re-runs the checks itself.

- **Checks:** does the change match the approved design, is it correct, do the gates pass in its own run, did anything else break, is the infrastructure change what was planned, are the environments healthy.
- **Cannot:** edit anything. A problem becomes a finding with evidence and a required fix, and goes back to the engineer.

### Sentinel

The security role. It runs the scanners, reads the code around each finding, and sorts real exposure from noise. It also audits live environments.

- **Produces:** a triage report with fixes in priority order. Rotating a leaked credential always comes first.
- **Cannot:** fix anything, test whether a found credential works, or accept a finding. Accepting is a human decision.

## Commands

These are what you type. Each one makes your session the coordinator and hands the real work to the right persona.

| Command | What it does |
|---|---|
| `/crew:deliver <ticket>` | The whole pipeline, from ticket to open pull request. Resumes where it left off. |
| `/crew:design <ticket>` | Architect phase only. Stops for your approval. |
| `/crew:implement <ticket>` | Engineer phase only, or `fix` to address review findings. |
| `/crew:review <ticket>` | One independent review round, or `post-deploy` to verify the live environment. |
| `/crew:pr <ticket>` | Push the branch and open the pull request, once the review has approved. |
| `/crew:safeguard` | Scan the repository for secrets, exposed infrastructure and unsafe pipelines, then triage. |
| `/crew:audit <environment>` | Read-only security audit of a live environment: roles and permissions, security groups and ports, bucket access, networking. |
| `/crew:status` | Where each ticket stands, and whether the guardrails are healthy. |
| `/crew:init` | Set the plugin up in the current repository. |

A ticket can be a Jira key (`PROJ-123`), a GitHub issue (`#45`) or a URL.

## What the personas know

The personas load these when they start. They are the standards the work is held to, and they are plain Markdown, so you can read and change them.

| Skill | What it covers | Used by |
|---|---|---|
| `guardrails` | The rules nobody on the crew may break: secrets, cloud access, git, human decisions, honest reporting | everyone |
| `ticket-intake` | Reading a ticket critically: is it ready, what is missing, what must be asked | architect |
| `cloud-discovery` | Inspecting a system read-only and citing evidence, with command cookbooks for AWS, Kubernetes and Terraform | architect, reviewer, sentinel |
| `architecture-standards` | How to write a design that can be built and checked: options, ADRs, diagrams, failure and cost questions | architect |
| `engineering-standards` | Branching, small commits, testing, self-review, Terraform and pipeline practice | engineer |
| `security-baseline` | The security bar for designs and code, plus runbooks for a leaked credential and for auditing an environment | everyone |
| `cost-optimization` | Estimating what a change costs and what drives the bill | architect, engineer, reviewer |
| `review-protocol` | The review method: conformance, verification, regressions, severity, verdict | reviewer |

## Guardrails

One hook inspects every shell command, file write, file read and external tool call, and decides based on who is asking.

- **Secrets stay out.** Writing a credential into a file is blocked. So is reading `.env` files, keys, state files and kubeconfigs, and commands that print secret values. Command output is redacted before the model sees it, and a prompt with a pasted token is not sent.
- **Cloud is read-only for the crew.** Commands are classified as read, plan, change or destroy. Personas get the first two. Point the plugin at a read-only profile and it refuses any persona command that doesn't use it. `crew verify-profile` then checks the claim against AWS itself: if the role behind that profile can change something or read a secret, the profile is rejected.
- **New dependencies are never incidental.** Every package, Terraform module, GitHub Action or base image a change introduces is listed for the reviewer. Unpinned versions and stale lockfiles fail the gate; anything the approved plan didn't mention is flagged.
- **Git stays reviewable.** No pushes to protected branches, no plain force pushes, no `--no-verify`, no merging or approving pull requests.
- **Two decisions are yours.** Approving a design and opening the pull request. An approval is tied to the content it approved: edit the plan or the code afterwards and it no longer counts.
- **Scans run without being asked.** While you work, at commit time, and on a schedule in CI. A finding is closed by fixing it; accepting one takes a person, a written reason and an expiry date.

If the guard itself fails to run, the tool call is blocked rather than waved through.

## Checks you can run yourself

The personas use these, and so can you, from any terminal inside a Claude Code session:

| Command | Answers |
|---|---|
| `crew doctor` | Is this repository set up properly, and what is missing? |
| `crew status` | Where does each ticket stand, and what is the next step? |
| `crew gates` | Does this branch pass every check this stack supports, including the dependency gate? |
| `crew scan` | Are there secrets, exposed infrastructure or unsafe pipelines in the repository? |
| `crew audit --env <name>` | What is wrong in the live environment? (read-only) |
| `crew verify-profile` | Are the "read-only" cloud profiles really read-only? |
| `crew classify '<command>'` | Would the guard allow this command, and for which persona? |

## Getting started

You need Python 3.9+, git and the GitHub CLI. Everything else (terraform, tflint, trivy, gitleaks, shellcheck, actionlint and so on) is used when it's installed and reported as skipped when it isn't.

```text
/plugin marketplace add SZYanev/claude
/plugin install crew@crew-marketplace
```

Then, in each repository you want to use it in:

```text
/crew:init
```

That writes `.crew/config.json`, adds secret and state patterns to `.gitignore`, and offers a commit-time secret scan and a scheduled CI scan. Run `crew doctor` afterwards to see what is still missing.

If you gave it read-only cloud profiles, check that they are what they claim to be:

```text
crew verify-profile
```

It asks AWS to simulate what each profile's role is allowed to do. A profile that can change resources, read secrets or open a shell fails, and the crew is not allowed to use it until that is fixed.

Your first run:

```text
/crew:deliver PROJ-123
```

To try it from a checkout without installing: `claude --plugin-dir /path/to/this/repo`.

## Configuration

One file per repository. The settings most people touch first:

```json
{
  "tracker": { "type": "jira", "jiraBaseUrl": "https://example.atlassian.net" },
  "git": { "protectedBranches": ["main", "release/*"] },
  "cloud": { "readOnlyProfiles": ["nonprod-readonly", "prod-readonly"] },
  "environments": [
    { "name": "dev", "awsProfile": "nonprod-readonly", "region": "eu-central-1" }
  ]
}
```

Credentials never go in this file. Jira reads `JIRA_EMAIL` and `JIRA_API_TOKEN` (or `JIRA_PAT`) from your environment; GitHub uses your `gh` login. Every key is described in [docs/configuration.md](docs/configuration.md).

## Before you rely on it

A few things worth knowing up front.

**The guard is a tripwire, not a sandbox.** It reads commands before they run and catches the direct forms and the usual ways around them. It can't see inside an arbitrary script. What actually holds is the credentials an agent has, so set up the read-only role in [`templates/iam/`](templates/iam/README.md), confirm it with `crew verify-profile`, and keep production write access away from any agent. The plugin warns at session start if privileged credentials are exported in the shell you launched it from. Protect your default branch on GitHub as well: the plugin's own approval records are there to prevent mistakes, not to stop someone determined.

**It is strongest on AWS, Terraform and GitHub.** Commands for Kubernetes, Helm, GCP, Azure and others are classified too, but the built-in infrastructure rules and the live audit are AWS-first.

**This is an early release (0.2).** The guard, scanner and workflow logic are covered by a test suite that runs on Python 3.9 and 3.13, and the plugin has been loaded and probed inside Claude Code. It has not yet been through months of real tickets. Expect to tune it; [docs/safeguards.md](docs/safeguards.md) lists exactly what is enforced where and what isn't.

## What's in this repository

```text
agents/             the four personas
skills/             the commands and the standards the personas load
hooks/              wiring for the guard and the other hooks
monitors/           the in-session interval scan
bin/crew, lib/crew  the runtime: guard, scanner, ticket intake, gates
templates/          document templates, project setup files, CI workflow, IAM role
docs/               how it works and why
tests/              the test suite
```

The personas and skills are Markdown. Anything that has to behave the same way every time, such as who may do what, what counts as a secret, or what state a ticket is in, lives in the Python runtime, which uses only the standard library.

## Documentation

- [Workflow](docs/workflow.md): the pipeline, the files each persona writes, and the gates
- [Personas](docs/personas.md): what each one may and may not do, and how that is enforced
- [Safeguards](docs/safeguards.md): the controls, the scans, the audit, and their limits
- [Configuration](docs/configuration.md): every setting, tracker and cloud setup
- [Architecture](docs/architecture.md): how the plugin is built, with the decisions behind it in [docs/adr/](docs/adr/)
- [Contributing](CONTRIBUTING.md): rules for changing the plugin itself
- [Changelog](CHANGELOG.md) and [security policy](SECURITY.md)

## Development

```bash
make check    # tests on every Python found, lint, manifest validation, self-scan
```

## License

Apache-2.0. See [LICENSE](LICENSE).
