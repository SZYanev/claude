# Architecture of the plugin

## Shape

```mermaid
flowchart TB
  subgraph cc[Claude Code session]
    main[Main session<br/>orchestrator]
    subgraph personas[Subagents]
      arch[architect]
      eng[engineer]
      rev[reviewer]
      sen[sentinel]
    end
    main -->|Agent tool / SendMessage| personas
  end

  subgraph plugin[crew plugin]
    skills[skills/<br/>workflow commands + knowledge]
    agents[agents/<br/>persona definitions]
    hooks[hooks/hooks.json]
    monitor[monitors/]
    cli[bin/crew → lib/crew]
  end

  subgraph project[A project repository]
    cfg[.crew/config.json]
    work[.crew/work/KEY/]
    reports[.crew/reports + audit]
    code[source, IaC, pipelines]
  end

  main -. loads .-> skills
  personas -. defined by .-> agents
  personas -. preload .-> skills
  cc == every tool call ==> hooks
  hooks --> cli
  monitor --> cli
  personas -->|crew ticket / gates / tfplan / verdict| cli
  cli --> cfg
  cli --> work
  cli --> reports
  personas --> code
  cli -->|read-only| cloud[(Cloud APIs)]
  cli -->|read| tracker[(Jira / GitHub)]
```

Two halves:

- **The prompt half** - personas and skills. It carries judgement: how to design, implement, review. It is Markdown.
- **The deterministic half** - the `crew` runtime. It carries everything that must behave the same way every time: who may do what, what counts as a secret, what state a ticket is in, which checks ran. It is Python, standard library only, with tests.

Anything that matters for safety is in the second half or outside the plugin altogether (credentials, branch protection). The first half is never trusted to enforce a rule on itself.

## Components

| Component | Role |
|---|---|
| `agents/*.md` | Persona definitions: purpose, procedure, boundaries, the `STATUS:` contract, tool restrictions, preloaded skills |
| `skills/<workflow>/` | User-invoked commands (`disable-model-invocation: true`). They make the main session an orchestrator: dispatch, relay, gate |
| `skills/<knowledge>/` | Standards the personas preload at start (guardrails, ticket-intake, cloud-discovery, architecture-standards, engineering-standards, security-baseline, cost-optimization, review-protocol). Depth lives in `reference/` files, read on demand |
| `hooks/hooks.json` | Wires six hook events to `crew hook <event>` |
| `monitors/monitors.json` | A session-lifetime process that rescans on an interval and prints new findings |
| `lib/crew/shellparse.py` | Finds every command in a shell line: operators, substitutions, `bash -c`, `eval`, heredocs, wrappers, `find -exec` |
| `lib/crew/classify.py` | What a command does: cloud category, git and `gh` category, MCP tool category. No policy |
| `lib/crew/guard.py` | Policy: category + persona + project configuration → nothing, `ask` or `deny`. File ownership zones. Gates |
| `lib/crew/secrets.py` | Secret patterns, placeholder detection, redaction, sensitive-path rules |
| `lib/crew/hooks.py` | Hook handlers: guard, output redaction, post-edit checks, prompt screen, session and subagent context, hand-off gate, audit trail |
| `lib/crew/scan.py`, `rules_iac.py`, `rules_ci.py`, `cloudcheck.py` | The safeguard scanner and its rule packs; baseline; reports |
| `lib/crew/audit.py` | The read-only audit of a live environment: identity, network, storage, logging, with an inventory of what was examined |
| `lib/crew/workitem.py` | Work-item layout, derived phases, content-bound approvals |
| `lib/crew/tickets.py` | Jira and GitHub intake, normalisation, readiness check |
| `lib/crew/gates.py`, `tfplan.py`, `deps.py` | Quality gates; Terraform plan summaries by address; the dependency gate |
| `lib/crew/profilecheck.py` | Verification that a read-only profile is read-only (IAM policy simulation); credentials exported in the shell |
| `lib/crew/project.py`, `schedule.py` | `init`, `doctor`, runtime install; monitor and schedulers |
| `templates/` | Work-item documents, project bootstrap files, CI workflow, IAM role |

## How a tool call is judged

```mermaid
flowchart LR
  call[Tool call] --> root[Resolve the project<br/>from the file or cwd]
  root --> who[Persona from agent_type]
  who --> kind{Tool}
  kind -->|Bash| parse[Parse into commands] --> classify[Classify each] --> policy
  kind -->|Write / Edit| zone[Ownership zone] --> content[Scan new content] --> policy
  kind -->|Read / Grep| sens[Sensitive path?] --> policy
  kind -->|mcp__*| mcp[Read / write / merge<br/>+ scan input] --> policy
  policy[Policy table<br/>persona x category x config] --> out{Strongest decision}
  out -->|none| pass[No output - normal permissions apply]
  out -->|ask| ask[Human confirms]
  out -->|deny| deny[Blocked with an actionable reason]
```

Design choices that follow from this:

- **One hook, many roles.** Claude Code ignores `hooks` and `permissionMode` in a plugin agent's own definition, so per-persona rules cannot live there. The hook payload carries `agent_type`, so one handler applies each role's rules - including when a persona is the main agent.
- **Classify, then decide.** `classify.py` knows nothing about roles; `guard.py` knows nothing about `aws` syntax. A new tool is a classification change; a new rule is a policy change.
- **Never allow.** Returning "allow" from a hook would bypass the user's own permission settings. The guard only narrows.
- **Uncertainty is a decision.** A command the parser cannot follow, or a program name computed at run time, is denied to read-only personas and confirmed for the engineer.

## Project resolution

There is no global project state. For every hook event and CLI call the project is the nearest ancestor - of the file being touched, else of the working directory - that has `.crew/config.json` or is a git repository. A session opened in a folder that contains several repositories therefore applies each repository's own configuration, zones, gates and reports to work inside it. The only machine-level state is `~/.crew/runtime` (a copy of the runtime for git hooks and schedulers) and scheduler definitions, both keyed by repository path.

## State and approvals

Work-item state is derived from files, and approvals are bound to content hashes (see [workflow.md](workflow.md)). This keeps the state inspectable, diffable and resumable across sessions and machines, with no database and no server. The trade-off - the records can be forged by anything that can write to the working tree - is accepted and stated: they prevent mistakes; branch protection prevents abuse.

## Decisions

| ADR | Decision |
|---|---|
| [0001](adr/0001-personas-as-subagents-with-a-main-session-orchestrator.md) | Personas are subagents; the main session orchestrates and holds the human gates |
| [0002](adr/0002-enforce-roles-in-one-hook-and-in-credentials.md) | Roles are enforced by one plugin hook keyed on `agent_type`, with credentials as the real boundary |
| [0003](adr/0003-file-based-work-items-with-content-bound-approvals.md) | Hand-offs are files with single owners; approvals are bound to content |
| [0004](adr/0004-standard-library-python-runtime.md) | The runtime is standard-library Python behind one CLI |
| [0005](adr/0005-per-repository-configuration-resolved-from-the-path.md) | Configuration is per repository and resolved from the path being worked on |

## Extending

- **Another cloud or tool** - add a classifier in `classify.py` returning one of the existing categories; the policy applies automatically. Add static rules in `rules_iac.py` and, if wanted, live checks next to `cloudcheck.py`.
- **Another tracker** - add a fetcher in `tickets.py` that returns the normalised ticket dictionary, and a branch in `parse_reference`.
- **Another persona** - an agent file, an entry in `PERSONAS` (and `READ_ONLY_PERSONAS` if it never writes), a row in `WRITE_ZONES`, and a workflow skill that dispatches it.
- **Another gate** - a function in `gates.py` returning `pass`, `fail`, `warn` or `skip` with the reason. For a project-specific check, use `qualityGates.extra` instead.
- **Another secret shape** - a `Rule` in `secrets.py` with a test for a match and for the nearest non-match.

Every extension follows the repository rules in [CONTRIBUTING.md](../CONTRIBUTING.md): project-agnostic, standard library only, tested in both directions.
