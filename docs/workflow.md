# Workflow

## The pipeline

```mermaid
sequenceDiagram
  autonumber
  actor H as Human
  participant O as Orchestrator<br/>(main session)
  participant A as Architect
  participant E as Engineer
  participant R as Reviewer
  H->>O: /crew:deliver PROJ-123
  O->>O: crew ticket PROJ-123 --save
  O->>A: design this ticket
  A-->>O: NEEDS_INPUT (questions)
  O->>H: questions
  H-->>O: answers
  O->>A: answers (same agent)
  A-->>O: READY_FOR_APPROVAL
  O->>H: decision, change, risks, cost
  H-->>O: approve
  O->>O: crew approve PROJ-123 (human confirms)
  O->>E: implement the plan
  E-->>O: READY_FOR_REVIEW
  loop until approved, at most review.maxRounds
    O->>R: review round N (fresh agent)
    R-->>O: CHANGES_REQUESTED
    O->>E: fix round N findings (same agent)
    E-->>O: READY_FOR_REVIEW
  end
  R-->>O: APPROVE
  O->>H: summary - open the pull request?
  H-->>O: yes
  O->>E: pr mode
  E-->>O: PR_CREATED (url)
  O->>H: pull request - review, merge and deploy are yours
```

The main session is the orchestrator. It dispatches personas as subagents, relays their questions (subagents cannot talk to the user), and holds the two human gates. It does not design, implement or review.

## Commands

| Command | Does | Stops at |
|---|---|---|
| `/crew:deliver <ticket>` | The whole pipeline, resumable | The open pull request |
| `/crew:design <ticket>` | Intake and architect phase | Human approval of the design |
| `/crew:implement <key> [fix]` | Engineer phase, or addressing review findings | Ready for review |
| `/crew:review <key> [post-deploy]` | One independent review round, or post-deploy verification | The verdict |
| `/crew:pr <key>` | Push the branch and open the pull request | The open pull request |
| `/crew:safeguard [cloud] [strict]` | Scan and triage security findings | The triage report |
| `/crew:audit <environment> [focus]` | Read-only security audit of a live environment, triaged and traced to code | The audit report |
| `/crew:status [key]` | Phase, next step, guardrail and scan health | - |
| `/crew:init` | Set the plugin up in this repository | - |

A ticket reference is a Jira key (`PROJ-123`), a GitHub issue (`#45`, `owner/repo#45`) or a ticket URL. GitHub issues get the key `GH-45`.

## Work items

Each ticket has a directory. Its files are the contract between the personas, and each file has exactly one owner - the guard refuses writes from anyone else.

```text
.crew/work/PROJ-123/
├── ticket.md             orchestrator   intake snapshot + readiness check
├── discovery.md          architect      current state, with evidence
├── design.md             architect      requirements, options, diagrams, security, cost, rollout
├── plan.md               architect      tasks, expected infrastructure change, test strategy
├── approval.json         crew approve   human approval, bound to design.md + plan.md
├── implementation.md     engineer       task log, deviations, gate and plan summaries
├── gates/latest.json     crew gates     quality gate evidence
├── review/
│   ├── round-1.md        reviewer       findings and evidence
│   └── verdict.json      crew verdict   verdict, bound to the reviewed change
├── pr.md                 engineer       pull request body
└── pr.json               engineer       pull request URL
docs/adr/NNNN-title.md    architect      decisions that are expensive to reverse
```

The directory is committed on the feature branch, so the design, the plan and the review travel with the pull request and stay in history. Reports and the audit trail (`.crew/reports/`, `.crew/audit/`) ignore themselves and are never committed.

## Phases

The phase is derived from the files that exist - it is never stored, so it cannot drift.

| Phase | Means | Next |
|---|---|---|
| `new` | No work item yet | `/crew:design` |
| `design` | Ticket fetched; design or plan missing | Architect |
| `awaiting-design-approval` | Design and plan exist; no valid approval | Human: `crew approve` |
| `ready-to-implement` | Approved | `/crew:implement` |
| `implementing` | Implementation log exists; no verdict | Engineer, then `/crew:review` |
| `changes-requested` | Latest verdict asks for changes | Engineer in fix mode |
| `blocked` | Reviewer needs a human or the architect | Human |
| `ready-for-pr` | Approved, and the code has not changed since | `/crew:pr` |
| `review-stale` | Approved, but the code changed afterwards | `/crew:review` again |
| `pr-open` | Pull request created | Humans |

## Gates

| Gate | Decided by | Enforced by | Bound to |
|---|---|---|---|
| Design approval | Human | `crew approve` always asks for confirmation; personas cannot run it. The engineer cannot edit source on the ticket's branch without it. | SHA-256 of `design.md` and `plan.md` |
| Review approval | Reviewer persona | Only the reviewer can run `crew verdict`; it needs a written report. `gh pr create` on a ticket branch is refused without a current approval. | A fingerprint of everything the branch changes outside the work item directory |
| Pull request | Human | The orchestrator asks; `git push` is confirmed by Claude Code's own permissions | - |
| Merge and deploy | Human | No persona can merge or approve a pull request, or apply infrastructure | Branch protection and the pipeline |

Committing the review report does not invalidate the review (the work item directory is excluded from the fingerprint). Changing one line of code does.

These records live in the working tree, so they are tamper-evident, not tamper-proof. They exist to stop mistakes and role drift. The controls that cannot be forged from a shell are branch protection - required human reviews, stale approvals dismissed on new commits, no direct pushes - and CI.

## Status contract

Every persona's final message begins with one line the orchestrator acts on.

| Persona | Status values |
|---|---|
| architect | `READY_FOR_APPROVAL`, `NEEDS_INPUT`, `BLOCKED` |
| engineer | `READY_FOR_REVIEW`, `NEEDS_INPUT`, `NEEDS_ARCHITECT`, `BLOCKED`, `PR_CREATED` |
| reviewer | `APPROVE`, `CHANGES_REQUESTED`, `BLOCKED` |
| sentinel | `CLEAN`, `FINDINGS`, `BLOCKED` |

## When things do not go straight

- **The ticket is unclear.** The architect returns numbered questions with why each matters. Blocking questions are never answered by guessing; non-blocking gaps become written assumptions.
- **The plan does not fit reality.** The engineer returns `NEEDS_ARCHITECT`. The architect revises; a changed plan needs approval again.
- **A Terraform plan would destroy or replace something stateful.** Always `BLOCKED`. A human decides, and the plan document must list it explicitly.
- **The review loop does not converge.** After `review.maxRounds` rounds the orchestrator stops and shows the open findings.
- **The session ends mid-way.** Run the command again; it resumes from the phase `crew status` reports.
- **You want to do one part yourself.** Use the phase commands. The gates still apply: an implementation written by hand on the ticket branch needs a review round before `/crew:pr`.

## Using a persona directly

Each persona can also be the main agent of a session, with the same guardrails:

```bash
claude --agent crew:architect      # explore and design interactively; it can ask you directly
claude --agent crew:reviewer       # review a branch interactively
```
