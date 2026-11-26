# 0003. File-based work items with single owners and content-bound approvals

- Status: Accepted
- Date: 2026-11-26

## Context and problem statement

Personas run in separate contexts and often in separate sessions. They need a shared, durable description of the work: what was asked, what was decided, what was built, what was found. Two approvals gate progress - a human approves the design, the reviewer approves the change - and both are worthless if the approved thing can change afterwards unnoticed.

## Decision drivers

- Resumable across sessions and machines, without a server.
- Reviewable by humans in the same pull request as the code.
- Clear ownership: an engineer must not be able to "fix" the plan or the review.
- An approval must refer to exactly what was approved.

## Considered options

1. Pass everything through conversation context.
2. A state file with an explicit phase field.
3. A directory of documents per ticket, phase derived from what exists, approvals as hashes.
4. Store state in the tracker or in pull request metadata.

## Decision outcome

Chosen option: 3. Each ticket has `<workDir>/<KEY>/` with one owner per file (the guard's ownership zones enforce it). The phase is computed from the files present, never stored. `approval.json` holds SHA-256 hashes of `design.md` and `plan.md`; `review/verdict.json` holds a fingerprint of everything the branch changes outside the work item directory. Editing the plan, or one line of code, makes the corresponding approval stale. The directory is committed on the feature branch.

### Consequences

- Good: the design, the plan and the review are in the pull request and in history; nothing depends on a live session.
- Good: no phase can be "set" - it can only be reached by producing the artifacts.
- Good: committing review artifacts does not invalidate the review, because the work item directory is excluded from the fingerprint.
- Bad: the records are tamper-evident, not tamper-proof. Anything that can write to the working tree can forge them. They guard against mistakes and role drift; forging requires deliberate steps that leave an audit trail, and branch protection is the control that cannot be forged.
- Neutral: work-item files add to the pull request diff. Reviewers can collapse the directory.

### Confirmation

Tests walk a work item through every phase, and show that a changed plan and a changed source file each invalidate their approval while committing work-item files does not.

## Pros and cons of the options

### Conversation context

- Bad, because it is lost on compaction and at session end, and the reviewer would inherit the author's context.

### Explicit phase field

- Bad, because a field can be wrong: nothing ties "approved" to what was approved.

### Tracker or pull request metadata

- Good, because it is server-side and harder to forge.
- Bad, because it ties the framework to one tracker and needs write access for every persona; not available before a pull request exists. A reasonable later addition for the review verdict.
