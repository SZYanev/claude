# Testing guide

## What to test at which level

| Level | Proves | Use for | Avoid |
|---|---|---|---|
| Unit | One piece of logic is right | Branching, parsing, validation, error handling, edge cases | Mocking so much that the test restates the code |
| Integration | Pieces work together | Database queries, HTTP handlers, queue consumers, module wiring | Real third-party services; flaky timing |
| Contract | Two sides agree on an interface | API schemas, event payloads, module inputs and outputs | Duplicating unit tests |
| End-to-end | The user-visible outcome works | A handful of critical journeys | Covering every case here - it is slow and brittle |
| Policy / static | A whole class of mistake is absent | IaC misconfiguration, lint, type checks, secret scans | Treating a clean scan as proof of correctness |

Most tests belong at the bottom of that table. Put each check at the lowest level that can prove it.

## A good test

- Has a name that states the behaviour and the condition: `rejects_expired_token`, not `test_auth_2`.
- Arranges, acts once, asserts the outcome that matters.
- Fails for one reason, with a message that says what went wrong.
- Does not depend on other tests, on wall-clock time, on the network, or on what happens to be in a shared environment.
- Would fail if the behaviour broke. Check this: revert the fix or break the code and watch the test go red.

## What to cover for a change

1. The acceptance criteria, each one traceable to at least one test or documented verification.
2. The failure paths you introduced: bad input, missing or denied permission, dependency timeout, partial failure, retries and idempotency.
3. The boundaries: empty, one, many, maximum, malformed, unicode, concurrent.
4. The regression: for a bug, the exact case that failed.
5. What you changed incidentally: callers of a function whose behaviour moved.

## Infrastructure code

- `terraform validate` and lint catch syntax and obvious mistakes; a security scan catches misconfiguration classes.
- The reviewed plan is the main test of intent: it shows exactly what will change.
- Module tests (`terraform test`, Terratest) create real resources. Run them only where the project already does, in the accounts it designates - never ad hoc from an agent's shell.
- Policy as code (OPA/Conftest, Sentinel, Checkov custom policies) is the place for organisation rules: add a policy when the same finding keeps recurring.
- After deployment, verification is read-only inspection plus the health checks defined in the design.

## Shell and pipelines

- Scripts start with `set -euo pipefail`, quote variables, and pass `shellcheck`.
- Workflow files pass `actionlint` (and `zizmor` when available). Test a changed workflow on a branch before relying on it.
- A script that mutates something supports a dry-run mode and is tested in that mode.

## Fixtures and secrets

- Fixtures use obviously fake values. Never copy a real token, key or customer record into a test.
- Build secret-shaped test values at run time (concatenation, generation) so no scanner, including the provider's push protection, treats the repository as leaking.
- Test data for personal information is synthetic.

## When a test fails

1. Read the failure. Reproduce it in isolation.
2. Decide which is wrong: the code or the test. Evidence, not convenience.
3. Fix the cause. If the test was wrong, fix it in its own commit and say why.
4. Never: skip it, delete it, loosen the assertion, add a retry to hide flakiness, or mark it expected-fail to get the gate green. Those are findings the reviewer is told to look for.
5. A failure that pre-dates your change is reported, with proof (the same failure on the base branch), not silently worked around.
