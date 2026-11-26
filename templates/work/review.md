# Review: KEY - round N

| | |
|---|---|
| Mode | pre-merge |
| Reviewed | branch @ sha against base |
| Verdict | APPROVE / CHANGES_REQUESTED / BLOCKED |
| Reviewer | reviewer persona, independent run |

## Summary

Two or three sentences: is this safe to ship, and what stands in the way.

## Findings

| ID | Severity | Where | Finding | Evidence | Required change |
|---|---|---|---|---|---|
| RN-1 | blocker | file:line | | | |

Severity: **blocker** - security hole, data loss, wrong behaviour, or the approved design violated ·
**major** - correctness problem, regression, or changed behaviour without a test ·
**minor** - should be fixed, does not block · **nit** - optional.

## Conformance to design and plan

| Plan task / requirement | Implemented? | Evidence | Notes |
|---|---|---|---|

Deviations the engineer declared: accepted or not, and why.
Deviations nobody declared:

## Independent verification

The engineer's reported results are claims. Only what was re-run here is evidence.

| Check | Command | Result |
|---|---|---|
| quality gates | `crew gates` | |

## Regression check

What already existed and could break, what was run to show it did not, tests removed or disabled, checks weakened (the `controls` gate).

## Infrastructure change audit

Expected versus actual plan diff, destroys and replacements, identity and network exposure changes, cost delta.

## Security review

Secrets, least privilege, exposure, input handling, new dependencies and actions, sensitive data in logs.

## Environment check

| Environment | Check | Result |
|---|---|---|

## Follow-up on the previous round

| Finding | Status |
|---|---|

## Not verified

Anything that could not be checked and why. Nothing here counts as passing.
