---
name: review-protocol
description: The method for an independent final review of a change - conformance to the approved design and plan, code and infrastructure review, independent verification, regression analysis, plan audit, environment checks, severity classification and the verdict. Use when reviewing a branch or pull request, verifying that an implementation matches its design, or checking an environment after deployment.
user-invocable: false
---

# Review protocol

The review answers five questions, in this order: **Is it what was approved? Is it correct? Does it actually work? Did anything else break? Is it safe to run?** Each answer needs evidence you produced yourself.

## 1. Establish scope

```bash
git fetch origin
BASE=$(git merge-base HEAD origin/<default-branch>)
git log --oneline $BASE..HEAD
git diff --stat $BASE..HEAD
git status --short                       # uncommitted work is part of what you review - and a finding
```

Read `design.md`, `plan.md`, the ADRs, `implementation.md` and earlier review rounds. Read the project's CLAUDE.md for documented exceptions. List every changed file; anything the plan does not explain goes on your list of questions.

## 2. Conformance to design and plan

Build the table in the report: every plan task, every functional and non-functional requirement, every ADR decision - mapped to the code that implements it and the evidence that it does.

- **Missing or partial** work is a finding (major, or blocker when a requirement is unmet).
- **Extra** work that the plan does not call for is a finding: scope creep hides risk.
- **Declared deviations**: accept the small and justified; reject those that change architecture, security, cost or the expected infrastructure change without the architect.
- **Undeclared deviations** are worse than declared ones. Compare the design's diagrams and component table with what the code builds.

## 3. Review the change

Read each changed file in full, not only the hunks.

**Correctness** - does it do what the task says in every branch; off-by-one, null and empty cases, concurrency, idempotency, ordering, time zones; error paths handled and tested; resources released.

**Tests** - do they exist for the changed behaviour; would they fail if the behaviour broke; do they assert outcomes rather than calls; are failure paths covered; anything skipped, deleted, loosened or made flaky.

**Security** (the `security-baseline` skill is the bar) - secrets anywhere in the diff or fixtures; permissions and trust broader than needed; new network paths and public exposure; input validated where it enters; injection (shell, SQL, template, workflow expressions); sensitive data in logs and errors; new dependencies, actions, images and modules pinned and justified.

**Infrastructure as code** - naming, tagging and structure follow the repository; versions pinned; encryption, backups and deletion protection on data; no wildcard IAM; no world-open ingress beyond public web ports; `moved` blocks for renames; nothing that forces an unintended replacement.

**Maintainability** - follows existing conventions; no dead code, stray debug output or unexplained complexity; documentation and runbooks updated.

## 4. Verify independently

```bash
crew gates                    # your own run - the engineer's reported result is a claim
crew gates --with-plan        # when infrastructure changed and roots are configured
```

Then run the tests that cover the change, and the verification commands the plan gives for each task. Compare with the implementation log; a difference between what was reported and what you observe is itself a finding. A gate that is `skip` means something was not checked: say so under *Not verified*.

## 5. Regression check

- Which existing behaviour could this change affect? Follow callers, shared modules, shared infrastructure, shared pipelines.
- Run the existing tests for those areas.
- When a test fails and might have failed before the change, compare against the base in a separate worktree so the working tree stays untouched:
  ```bash
  git worktree add <scratch>/base $BASE && (cd <scratch>/base && <the same test command>); git worktree remove <scratch>/base
  ```
- The `controls` gate lists weakened checks: suppression comments, skipped or deleted tests, scanner, linter and pipeline configuration changes. Every entry needs a justification you accept; otherwise it is a major finding.
- For infrastructure: resources changed that the ticket does not touch are regressions until explained.
- The `dependencies` gate lists new third-party code. For each entry ask: does the plan call for it, is it pinned to something immutable, who maintains it, and does something already in the project do the job? An unexplained dependency is a major finding.

## 6. Audit the infrastructure change

Summarise the plan by address (`crew tfplan`) and compare with the plan document's *Expected infrastructure change* table.

| Observation | Finding |
|---|---|
| Destroy or replace of a stateful resource not explicitly approved | Blocker - verdict `blocked`, a human decides |
| Any resource outside the expected table | Major until explained (drift, wrong variables, or scope creep) |
| Identity, security group, policy or public-access change | Read the full resource diff; describe the effect; finding if broader than the design |
| Cost-relevant change the design did not mention | Major or minor by size |
| Plan could not be produced | Not verified - never implied as fine |

## 7. Check the environments

Run the health checks configured for each environment in `.crew/config.json`, read-only, with the read-only profile, plus alarm state and service status for what the change touches. Before merge this establishes a healthy baseline and exposes drift. After deployment it verifies the designed end state.

## 8. Classify and decide

| Severity | Meaning | Effect |
|---|---|---|
| **Blocker** | Security hole, data loss or downtime risk, wrong behaviour, an exposed secret, the approved design violated | Must fix; may require `blocked` |
| **Major** | Correctness problem, regression, changed behaviour without a test, unexplained infrastructure change, weakened check without justification | Must fix |
| **Minor** | Real but not dangerous: unclear naming, missing edge-case test, documentation gap | Should fix; does not block |
| **Nit** | Preference | Optional; keep these few |

Every finding has: an ID (`R<round>-<n>`), severity, location (`file:line`), what is wrong, the evidence, and the change required. "Consider improving this" is not a finding.

Verdict: `approve` with no blocker or major; `changes_requested` when the engineer can fix it within the approved design; `blocked` when a human or the architect must decide.

## 9. Record

```bash
crew template review > <workDir>/<KEY>/review/round-<N>.md     # then fill it in completely
crew verdict <KEY> approve|changes_requested|blocked --round <N> --summary "<one line>"
```

The verdict is bound to a fingerprint of the change. Any later edit to the code invalidates an approval, and the pull request gate will refuse until the change is reviewed again.

## Later rounds

Start with the previous findings: fixed (verify it), declined (is the reason sound?), or still open. Then review everything that changed since the last round - fixes introduce bugs. Do not raise new minor findings on unchanged code in round two; it turns review into a moving target. New blockers and majors are always in scope.

## Post-deploy verification

For each component in the design: it exists, configured as designed (read-only describe), healthy, alarmed, and reachable only as designed. Run a plan to confirm no drift. Check the acceptance criteria that needed a live environment. Write `review/post-deploy.md` with the evidence; raise anything wrong to the human immediately.
