---
name: engineering-standards
description: Engineering and DevOps practice for implementing a change safely - branch and commit workflow, the small-change loop, testing, self-review, quality gates, infrastructure as code, pipelines and pull requests. Use when implementing a plan, fixing review findings, writing tests, running checks before handing off, or preparing a pull request.
user-invocable: false
---

# Engineering standards

## Workflow

1. **Branch** from an up-to-date default branch, named in the project's branch format with the ticket key. One ticket, one branch, one pull request.
2. **Small commits**, one logical change each, in the project's commit format with the ticket key. The message says what changed and why, not how. Never commit generated noise, editor files, secrets or state.
3. **Rebase or merge the default branch** before handing off if it moved; resolve conflicts by understanding both sides.
4. **Never rewrite shared history.** `--force-with-lease` on your own feature branch only, and only when unavoidable.

## The change loop

Understand, change, test, verify, self-review, commit, log - per plan task. Details that matter:

- **Read before writing.** The surrounding code, its tests, its callers, and how the project already solves the same kind of problem. Match existing conventions; do not introduce a second way of doing something.
- **Minimum diff.** Change what the task needs. No drive-by refactors, reformatting or dependency bumps - they hide the real change from the reviewer. Note improvements you saw as follow-ups.
- **Handle failure.** Every external call can fail, time out or return something unexpected. Decide what happens, and test it.
- **No dead code, no TODOs without a ticket, no commented-out blocks, no debug output.**

## Testing

- New behaviour gets a test. A bug fix starts with a test that fails for the reason the bug exists.
- Test behaviour through public interfaces, not implementation details. One reason to fail per test.
- Cover the unhappy paths: invalid input, missing permissions, dependency failure, empty and large inputs, concurrency where relevant.
- Tests are deterministic: no real network, clock or randomness without control; no dependence on order.
- Never make a failing test pass by weakening it, skipping it or deleting it. If the test is wrong, say why in the implementation log and fix the test in its own commit.
- Infrastructure code is tested too: `validate`, lint, policy checks, a reviewed plan, and module tests where the project has them. See `reference/testing.md`.

## Self-review - before every commit

Read your own `git diff` as a reviewer would:

- Does it do what the task says, and only that?
- What happens on the failure path?
- Any secret, credential, internal hostname, personal data or token in the diff or the test fixtures?
- Any permission, network path or public exposure broader than needed?
- Names, comments and docs still true?
- Would you approve this from someone else?

## Quality gates - before handing off

```bash
crew gates                 # everything this stack supports, on the branch's changes
crew gates --with-plan     # also terraform plan for the configured roots
```

- `fail` - fix it. `warn` - explain it in the implementation log. `skip` - a tool is missing; say what was not checked.
- The `controls` gate lists changes that weaken checks (suppression comments, skipped tests, scanner or pipeline configuration). Each one needs a written justification; expect the reviewer to challenge it.
- The `dependencies` gate lists every package, Terraform module, action and base image the change adds. It fails on unpinned versions and stale lockfiles. Anything marked "not in the approved plan" is yours to explain in the implementation log - or to remove.
- Run the project's own checks too if the gates do not cover them (the README, Makefile, package scripts and pipeline definitions say what the pipeline will run).

## Infrastructure as code

The essentials - full guidance in `reference/terraform.md`:

- Everything through code and the pipeline. No console or CLI changes, no manual fixes.
- `terraform fmt`, `validate`, lint and a security scan clean before review.
- Plan per root and per environment with the read-only profile; summarise with `crew tfplan`; compare with the plan's expected change table. Unexpected changes mean stop.
- A destroy or replace of anything stateful is a blocker unless the plan lists it explicitly.
- No secrets in code, variable files, outputs or state where avoidable; reference the secret manager.
- Pin provider and module versions; no wildcard IAM, no `0.0.0.0/0` on anything but public web ports, encryption on, deletion protection on for data.

## Pipelines and containers

- Workflow changes are security changes: least-privilege token permissions, actions pinned to a commit SHA, no untrusted input in `run:` (pass it through `env:`), OIDC federation instead of stored cloud keys, no secrets in logs.
- Containers: pinned base image, non-root user, no secrets in build arguments or layers, minimal packages, a health check.
- A new dependency, action, image or module needs a reason, a pinned version, a licence that fits, and a look at who maintains it. Prefer what the project already uses.

## Documentation

Update what the change makes stale in the same pull request: README, runbooks, architecture notes, the project's CLAUDE.md when you learned something the next person needs (a non-obvious constraint, a "do not fix this" with its reason).

## The pull request

- Title in the project's commit format. Body from `crew template pr`: what and why, ticket and design links, infrastructure impact with the plan summary, how it was verified, security and cost notes, rollout and rollback, deviations.
- Small enough to review in one sitting. If it is not, say how to read it (commit by commit, or which files first).
- You open it. People review and merge it.
