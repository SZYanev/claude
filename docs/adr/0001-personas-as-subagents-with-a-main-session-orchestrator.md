# 0001. Personas are subagents; the main session orchestrates

- Status: Accepted
- Date: 2026-11-26

## Context and problem statement

The framework needs three roles with different permissions and an independent review, plus points where a human decides. Claude Code offers subagents (isolated context, own tool set), skills (instructions loaded into the current context) and main-session agents. Subagents cannot ask the user questions and, in practice, should not spawn further agents.

## Decision drivers

- The reviewer must not share context with the author of the change.
- The architect must be able to get answers from a human.
- Human gates must sit where a human actually is.
- A session can end mid-pipeline and must be resumable.

## Considered options

1. One agent that switches roles through skills.
2. Personas as subagents, dispatched by an orchestrating main session.
3. Personas as separate top-level sessions, coordinated by the user.

## Decision outcome

Chosen option: 2. Personas are plugin subagents (`agents/`). Workflow skills turn the main session into an orchestrator that dispatches a persona, relays its questions to the human, and holds the gates. A persona that needs input returns `STATUS: NEEDS_INPUT` with numbered questions; the orchestrator asks the human and continues the same agent, which keeps its context. Each review round uses a fresh reviewer.

### Consequences

- Good: real context isolation between author and reviewer; distinct tool sets and hook rules per role; the human talks to one counterpart.
- Good: any persona can still run as the main agent (`claude --agent crew:architect`) for interactive work, under the same guard rules.
- Bad: questions take a round trip through the orchestrator; the orchestrator's relay must be faithful, so persona status lines are a fixed contract.
- Bad: the orchestrator is itself a model following instructions. Nothing safety-critical depends on it behaving: the gates are enforced by the hook and the CLI.

### Confirmation

A headless run that dispatches `crew:architect` shows hook events carrying `agent_type=crew:architect`, the preloaded skills present, and a mutating command denied.

## Pros and cons of the options

### One role-switching agent

- Good, because it is simple and the agent can ask the human directly.
- Bad, because the "reviewer" has seen everything the "engineer" thought, and role permissions cannot differ.

### Separate top-level sessions

- Good, because isolation is total.
- Bad, because the human becomes the message bus, and nothing ties the sessions' state together.
