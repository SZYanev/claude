# Implementation plan: KEY

| | |
|---|---|
| Design | design.md |
| Branch | type/KEY-slug |
| Size | S / M / L |

## Definition of done

- [ ] Every requirement in the traceability table is implemented and verified
- [ ] `crew gates` passes; the Terraform plan shows only the expected infrastructure change
- [ ] Tests cover the changed behaviour
- [ ] Documentation and runbooks are updated
- [ ] No secrets, credentials or state files in the diff

## Traceability

| Requirement (design §3) | Tasks | Verified by |
|---|---|---|
| F1 | T1, T2 | test / command |

## Tasks

Ordered, and each small enough to review on its own.

### T1 - imperative title

- **Why:** the requirement or decision this serves
- **Change:** files, modules and resources to add or modify (paths)
- **Details:** names, interfaces and values the engineer needs - never secret values
- **Tests:** what to add or extend
- **Verify:** exact commands and the result that means success
- **Expected plan diff:** resources to add / change / destroy (infrastructure tasks)
- **Risk:** low / medium / high, and why
- **Rollback:** how to undo this task
- **Depends on:** -

## Expected infrastructure change

| Action | Resource address | Notes |
|---|---|---|
| create | | |

Anything outside this table in `terraform plan` is a deviation: stop and report it.
Destroying or replacing a stateful resource is never implied - it must be listed here explicitly.

## Test strategy

What is covered by unit, integration and policy tests; what cannot be tested before deployment and how it will be verified afterwards.

## Rollout (after merge, by people or the pipeline)

1.

## Rollback

## Out of scope and follow-ups
