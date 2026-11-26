---
name: implement
description: Engineer phase only - implement an approved plan on a feature branch with tests, quality gates and a reviewed Terraform plan, or address the findings of a review round.
argument-hint: "<ticket key> [fix]"
disable-model-invocation: true
---

# Implement a ticket

Input: **$ARGUMENTS**

You orchestrate; the **engineer** persona implements. Do not edit source yourself.

1. **Check the gate.** `crew status <KEY>` and `crew gate-check design <KEY>`. If the design is not approved (or changed since approval), stop and point to `/crew:design <KEY>`.
2. **Check the working tree.** `git status --short`. Uncommitted changes that do not belong to this ticket are the human's - ask before continuing.
3. **Pick the mode.**
   - *implement* - no review verdict yet.
   - *fix* - the latest verdict is `changes_requested`, or the human wrote "fix": the input is `review/round-N.md`.
4. **Dispatch.** Start the engineer with the Agent tool, `subagent_type: crew:engineer`, with the key, the work item directory and the mode. In fix mode, prefer SendMessage to the engineer that did the implementation if it is still available in this session.
5. **Act on the status.**
   - `NEEDS_INPUT` → ask the human, send the answer to the same engineer.
   - `NEEDS_ARCHITECT` → the plan does not fit reality. Show the human the engineer's finding and run `/crew:design <KEY>` as a revision; implementation resumes after re-approval.
   - `BLOCKED` → present the reason. A Terraform plan that would destroy or replace a stateful resource, or a failed approval gate, lands here; the human decides.
   - `READY_FOR_REVIEW` → continue.
6. **Verify the hand-off.** `git log --oneline` on the branch, `git status --short` (should be clean), and read the gate summary in `implementation.md`. Report to the human: the branch, tasks done, deviations, gates, the Terraform plan summary.
7. Tell the human the next step: `/crew:review <KEY>`.

The engineer never applies infrastructure, pushes to a protected branch or merges. If a change seems to need one of those, it belongs in the pull request and the pipeline.
