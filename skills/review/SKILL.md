---
name: review
description: Reviewer phase only - an independent final review of a ticket's branch against its approved design and plan (conformance, correctness, own verification, regressions, infrastructure change, security, environments), or a post-deploy verification of the environment.
argument-hint: "<ticket key> [post-deploy]"
disable-model-invocation: true
---

# Review a ticket

Input: **$ARGUMENTS**

You orchestrate; the **reviewer** persona reviews. Do not review the code yourself and do not soften its findings.

1. **Locate.** `crew status <KEY>`. There must be an approved design and an implementation on a branch that contains the key. Check out nothing and change nothing.
2. **Pick the mode.**
   - *pre-merge* (default) - the round number is one more than the last `review/round-N.md`.
   - *post-deploy* - the human wrote "post-deploy": the change is merged and deployed, and the reviewer verifies the live environment against the design.
3. **Dispatch a fresh reviewer every time.** Agent tool, `subagent_type: crew:reviewer`, with the key, the work item directory, the mode and the round number. Do not reuse an earlier reviewer and do not pass it the engineer's summary - it reads the artifacts and the diff itself. Independence is the point.
4. **Check the result.** Read `review/round-N.md`. Confirm that a verdict was recorded (`crew status <KEY>`) and that it matches the report.
5. **Report to the human**, without editorialising: the verdict; blockers and majors, one line each with location; what the reviewer verified itself (gates, tests, plan summary, environments); what it could not verify.
6. **Next step by verdict.**
   - `approve` → `/crew:pr <KEY>`.
   - `changes_requested` → `/crew:implement <KEY> fix`. If the round count has reached the project's limit (`review.maxRounds`), do not loop again: show the open findings and let the human decide.
   - `blocked` → a human decision is needed, possibly with the architect (`/crew:design <KEY>` as a revision).

A review approval is bound to the exact change that was reviewed. Any code change afterwards - including a "small fix" - needs another round before a pull request can be opened.
