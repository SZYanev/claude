# Personas

Four subagents with fixed roles. A role is defined as much by what it may not do as by what it does: that separation is what makes a review independent and a design honest.

## At a glance

| | Architect | Engineer | Reviewer | Sentinel |
|---|---|---|---|---|
| Purpose | Design and plan | Implement an approved plan | Verify independently | Triage security findings |
| Reads the repository | yes | yes | yes | yes |
| Edits source code | **no** | yes, after design approval | **no** | **no** |
| Writes | work item design files, ADRs | source, tests, its own log | review reports only | reports only |
| Git | read-only | commits on a feature branch | read-only (+ a baseline worktree) | read-only |
| Push | no | feature branch only, never forced over others | no | no |
| Pull requests | no | opens, after review approval | no | no |
| Merge / approve PRs | no | no | no | no |
| Cloud | read-only, configuration only | plan only (apply only if the project opts in, with confirmation) | read-only, configuration only | read-only, configuration only |
| Secret values | never | never | never | never |
| Tracker / GitHub writes | no | PR and comments | no | no |
| Records | - | - | the review verdict | - |
| Effort | very high | high | very high | high |

"Read-only, configuration only" means describe, get and list of configuration and metadata. It excludes data-plane reads (objects, records, log events), decrypted secrets, and shells or tunnels into workloads.

## Architect

Turns a ticket into something that can be built and checked.

- **Inputs:** the ticket, the repository, live cloud configuration through a read-only profile, the project's CLAUDE.md and ADRs.
- **Outputs:** `discovery.md`, `design.md` with Mermaid diagrams, `plan.md`, ADRs.
- **Character:** critical first. It questions the ticket, proposes the smallest thing that works, compares at least two real options plus doing less, and red-teams its own design before handing it over. Every statement about the current system cites evidence or is listed as an assumption.
- **Asks rather than guesses** on anything that would change the architecture, security posture, cost class or blast radius.
- **Skills:** guardrails, ticket-intake, cloud-discovery, architecture-standards, security-baseline, cost-optimization.

## Engineer

Turns an approved plan into a small, verified change.

- **Modes:** *implement*, *fix* (address a review round), *pr* (open the pull request).
- **Loop, per plan task:** understand, change the minimum, test, verify, self-review the diff, commit, log. A hook checks every file it writes for syntax, formatting and secrets.
- **Before hand-off:** `crew gates`, a Terraform plan summarised by address and compared with the plan's expected change, documentation updated, everything committed.
- **Stops** when the plan does not fit reality (`NEEDS_ARCHITECT`) or a plan would destroy or replace something stateful (`BLOCKED`). It does not redesign, and it does not weaken a check to get green.
- **Skills:** guardrails, engineering-standards, security-baseline, cost-optimization.

## Reviewer

The last check before a human sees the pull request.

- **Independent by construction:** a fresh agent every round, no access to the engineer's conversation, no ability to edit code. It reads the artifacts and the diff, and re-runs the checks itself. The implementation log is a list of claims to verify.
- **Checks:** conformance to design and plan, correctness, tests, security, infrastructure-as-code quality, its own gate run, regressions (including weakened checks and deleted tests), the infrastructure change against the expected table, environment health.
- **Verdict:** `approve`, `changes_requested` or `blocked`, recorded with `crew verdict` and bound to the exact change reviewed.
- **Post-deploy mode:** verifies the live environment against the design, read-only.
- **Skills:** guardrails, review-protocol, security-baseline, cloud-discovery, cost-optimization.

Its approval is advice to the human reviewer. It never approves or merges a pull request on GitHub.

## Sentinel

Separates real exposure from scanner noise.

- Runs `crew scan`, reads the code around each finding, and classifies it: confirmed (with the concrete risk), false positive (with the evidence), or needs a human.
- Never opens a secret to check it, never tests a credential, never accepts a finding. It prepares the baseline command; a human runs it.
- Writes a triage report with fixes in priority order - rotation first for anything that looks like a credential.
- **Skills:** guardrails, security-baseline, cloud-discovery.

## How the boundaries are enforced

| Layer | What it does | Strength |
|---|---|---|
| Tool lists (`agents/*.md`) | Removes tools a role never needs - the reviewer and sentinel have no edit tool; no persona can spawn agents | Hard |
| Guard hook (`PreToolUse`) | Reads `agent_type` and applies that role's rules to every shell command, file write, read and external tool call | A tripwire: strong against mistakes and drift, not against deliberate obfuscation |
| File ownership zones | Each work-item file has one writer | Same hook |
| Gates | Design approval before source edits; review approval before a pull request | Same hook, plus content binding |
| Credentials | A read-only role for discovery; no production write credentials near an agent | Hard - this is the real boundary |
| Branch protection and CI | Required human review, required checks, no direct or force pushes | Hard |

The same rules apply when a persona runs as the main agent (`claude --agent crew:architect`).

## The human's own session

When you work without a persona, the guard assumes you know what you are doing and only adds a confirmation in front of the dangerous things: mutating or destroying cloud resources, reading secret files, bypassing git hooks, discarding uncommitted work, pushing to a protected branch, piping a download into a shell, changing a guardrail file. Writing a secret into a file is refused outright. Each of these is configurable per project.

## Changing a persona

Edit `agents/<name>.md` and the skills it lists. Keep three things stable, because the other personas and the orchestrator depend on them: the `STATUS:` line values, the file names in the work item, and who owns each file. A persona's model follows the session by default (`model: inherit`); set it per persona in the frontmatter if you want, for example, a faster model for the engineer.
