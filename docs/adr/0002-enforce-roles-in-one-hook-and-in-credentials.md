# 0002. Enforce roles in one plugin hook - and treat credentials as the boundary

- Status: Accepted
- Date: 2026-11-26

## Context and problem statement

"The architect has read-only cloud access" and "nobody applies or merges" must be more than sentences in a prompt. Claude Code ignores `hooks`, `mcpServers` and `permissionMode` in a plugin agent's frontmatter; a plugin cannot ship permission rules; tool lists cannot restrict Bash to patterns. Hooks fail open by default. And any check that reads shell text can be evaded by indirection.

## Decision drivers

- Different rules per role, from a single installable plugin.
- No weakening of the user's own permission settings.
- Failure of the control must not silently remove it.
- Honesty about what a hook can guarantee.

## Considered options

1. Rely on persona instructions.
2. Per-agent tool allowlists only.
3. One plugin-level `PreToolUse` hook that branches on `agent_type`, plus real credentials.
4. Require an OS sandbox for everything.

## Decision outcome

Chosen option: 3. A single guard handles every Bash, file and MCP call. It reads `agent_type` from the hook payload, classifies the call, and returns nothing, `ask` or `deny` according to that role's policy and the project's configuration. It never returns `allow`. It is registered with `onFailure: "block"`, and internal errors degrade to asking a human. In permission modes that show no prompts, `ask` becomes `deny`.

The guard is documented as a tripwire. The enforceable boundary is credentials: a dedicated read-only role with explicit denies (shipped as a Terraform module), which the guard requires personas to select once the project lists it. Branch protection and CI enforce the merge and deploy rules.

### Consequences

- Good: one place to read, test and audit every rule; per-role behaviour without per-agent hook support.
- Good: the user's permission system keeps working; the guard only adds friction.
- Bad: a Python process runs on every matched tool call (tens of milliseconds).
- Bad: shell-text analysis has a ceiling. Opaque scripts and programs that decide at run time are out of reach, so documentation must not overclaim - and does not.
- Neutral: tool lists still remove what a role never needs (no edit tool for the reviewer), as a second, hard layer.

### Confirmation

Unit tests cover each rule in both directions (blocked and left alone). A live headless probe confirms the hook fires for subagent tool calls with the expected `agent_type`.

## Pros and cons of the options

### Instructions only

- Bad, because a rule that is only a sentence fails exactly when it matters.

### Tool allowlists only

- Good, because they are hard limits.
- Bad, because they cannot express "Bash, but only reads", and MCP tool names differ per installation.

### OS sandbox required

- Good, because it is a real boundary for files and network.
- Bad, because it does not distinguish roles, does not see intent (`describe` versus `delete` go to the same host), and is not available everywhere. Recommended as a complement, not a prerequisite.
