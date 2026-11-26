---
name: architecture-standards
description: How to produce an architecture design that holds up - requirements, options and trade-offs, decision records, diagrams, threat model, reliability, cost, rollout, and an implementation plan another engineer can execute. Use when designing a solution, writing an ADR, drawing architecture diagrams, or judging whether an implementation matches its design.
user-invocable: false
---

# Architecture standards

## The shape of a good design

A design is good when a competent engineer who was not in the room can build it, a reviewer can check the result against it, and an operator knows what to do when it breaks. Test every section against those three readers.

1. **Requirements before solutions.** Functional requirements come from acceptance criteria. Non-functional requirements get numbers: availability target, latency, recovery point and time, data classification, cost ceiling. A requirement without a way to verify it is a wish.
2. **Options before a decision.** Minimum: two real alternatives and the smallest possible change (which may be "do nothing"). Compare on complexity, security, cost, operational burden, reversibility and fit with what already exists. Write why the rejected options lost - that is what stops the debate from reopening.
3. **Decisions as ADRs.** One ADR per decision that is costly to reverse: data store choice, network boundary, identity model, build-versus-buy, anything that changes the blast radius. Numbered, immutable once accepted, superseded rather than edited. Template: `crew template adr`.
4. **The architecture, drawn.** Diagrams live in the design as Mermaid so they are reviewed and versioned with it. See `reference/diagrams.md`.
5. **Failure, attack and cost, explicitly.** Every design answers the questions below before it is handed over.
6. **A plan that is executable.** Tasks small enough to review alone, each with its verification; the expected infrastructure change as a table; the rollout and the rollback.

## Questions every design answers

**Reliability**
- What are the failure modes of each component, and what is the blast radius of each?
- What happens under double the expected load, and at zero?
- What is the recovery point and recovery time, and has the restore path ever been tested?
- Which dependencies can take this down, and what is the degraded behaviour?

**Security** (detail in the `security-baseline` skill)
- Where are the trust boundaries, and what crosses each one?
- What is reachable from the internet, and why is each of those things necessary?
- Which identities exist, what can each do, and who can become them?
- Where does each secret live, who can read it, and how is it rotated?
- What would an attacker with one compromised component be able to reach next?

**Operations**
- How will someone know it is broken before a user tells them? Which alarm, routed where?
- What does the on-call person do? Is the runbook part of this change?
- How is it deployed, by whom, with what approval, and how is that rolled back?
- What new toil does this create?

**Cost** (detail in the `cost-optimization` skill)
- What does it cost per month at rest and at expected load, and what drives the bill?
- What scales with usage, and is anything unbounded?
- What stops a mistake from becoming an invoice (budgets, alarms, quotas)?

**Change**
- What is the migration path from today, step by step, with verification after each step?
- Which steps are one-way doors, and what is the last safe point before each?
- What existing behaviour must not change, and how will regression be detected?

## Principles that settle most arguments

- Prefer managed services, existing platform patterns and boring technology. New technology needs a reason that outweighs its operational cost.
- Private by default: no public endpoint, bucket, database or admin surface without a written justification and compensating controls.
- Least privilege by construction: scoped actions on scoped resources, short-lived credentials, no wildcard principals. Roles over users; federation (OIDC) over stored keys.
- Encrypt in transit and at rest; keep secrets in a secret manager, out of code, state outputs and environment files.
- Stateless where possible; state in managed stores with backups, deletion protection and tested restores.
- Everything as code, per environment through variables, promoted through the same pipeline. No hand-made resources.
- Make changes reversible: additive first, switch, then remove. Separate deploy from release where it matters.
- Design the smallest thing that meets the requirements. Record what was deliberately left out and what would trigger adding it.

## Writing the plan

- Order tasks so that each leaves the system working. Infrastructure that other tasks depend on comes first; removals come last.
- Each task states: why, what changes (paths and resources), tests, exact verification commands with the expected result, expected plan diff, risk, rollback, dependencies.
- The *Expected infrastructure change* table is a contract. The engineer stops and the reviewer objects on anything outside it. Destroying or replacing stateful resources must be listed explicitly, with the data-safety argument.
- Include what cannot be verified before deployment and how it will be verified after.
- Size honestly. If the plan has more than about ten tasks, propose splitting the ticket.

## Judging conformance (for reviewers)

An implementation conforms when every requirement and plan task maps to code, the actual plan diff matches the expected table, the declared deviations are small and justified, and no decision recorded in an ADR was silently reversed. "It works" is not conformance.
