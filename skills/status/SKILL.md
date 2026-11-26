---
name: status
description: Show where crew work stands in this project - the phase and next step of each ticket, guardrail and tool health, and the latest safeguard scan.
argument-hint: "[ticket key]"
disable-model-invocation: true
---

# Crew status

Input: **$ARGUMENTS**

Run and summarise - do not start any work:

```bash
crew status $ARGUMENTS
crew doctor
```

Report:

1. **Work items** - for each (or the one asked for): phase, the next step and who owns it (human, architect, engineer, reviewer), review round and verdict, pull request if open. Flag anything stale: an approval invalidated by a changed plan, a review invalidated by later commits.
2. **Guardrails** - what `doctor` flags as failing or missing, each with its fix. Call out specifically when no read-only cloud profile is configured, when there is no commit-time secret scan, and when the last safeguard scan is older than the configured interval.
3. **Safeguard** - the last scan's time and counts by severity from the reports directory, and any real-time warnings recorded since (`warnings.jsonl`).

End with the single most useful next command.
