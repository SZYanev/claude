# Design: KEY - title

| | |
|---|---|
| Ticket | KEY (url) |
| Author | architect persona |
| Status | Draft - awaiting human approval |
| Date | YYYY-MM-DD |
| ADRs | docs/adr/NNNN-title.md |

## 1. Summary

Three to five sentences: the problem, the chosen approach, the main trade-off, and the blast radius if it goes wrong.

## 2. Context and problem

- Why this is needed now, who is affected, and what happens if nothing is done.
- Current state, with every claim backed by `discovery.md`.

## 3. Requirements

### Functional (from the ticket's acceptance criteria)

| ID | Requirement | Source |
|---|---|---|
| F1 | | ticket AC 1 |

### Non-functional

| ID | Attribute | Target | How it will be verified |
|---|---|---|---|
| N1 | Availability | | |
| N2 | Security / compliance | | |
| N3 | Cost ceiling | | |
| N4 | Operability (alerts, runbooks) | | |

### Out of scope

### Assumptions

Each assumption is a risk until someone confirms it.

| ID | Assumption | How to confirm | Confirmed? |
|---|---|---|---|

## 4. Options considered

At least two real options plus the smallest possible change (or doing nothing).

| | Option A | Option B | Smallest change / do nothing |
|---|---|---|---|
| Summary | | | |
| Complexity | | | |
| Security impact | | | |
| Monthly cost (estimate) | | | |
| Operational burden | | | |
| Reversibility | | | |
| Fit with the existing platform | | | |

**Decision:** Option X, because … (recorded in ADR NNNN).
**What would change this decision:** …

## 5. Target architecture

### 5.1 Context

```mermaid
flowchart LR
  user([User]) --> system[System under change]
  system --> dep[(Dependency)]
```

### 5.2 Components

```mermaid
flowchart TB
  subgraph vpc[VPC - private subnets]
    svc[Service] --> db[(Database)]
  end
  lb[Load balancer] --> svc
```

| Component | Responsibility | Technology | New / changed / unchanged |
|---|---|---|---|

### 5.3 Key flow

```mermaid
sequenceDiagram
  participant C as Caller
  participant S as Service
  C->>S: request
  S-->>C: response
```

### 5.4 Network and trust boundaries

What is reachable from where. Nothing is public unless this section justifies it.

## 6. Data

Stores, classification, retention, encryption at rest and in transit, backup and restore, migration.

## 7. Security

### Threat model

One row per trust boundary crossed (STRIDE as the prompt list).

| Threat | Component | Mitigation | Residual risk |
|---|---|---|---|

### Identity and access

Principals, policies and trust relationships, each scoped to least privilege. No wildcard actions, resources or principals without a written justification.

### Secrets

Where each secret lives, who can read it, how it rotates. Names and ARNs only - never a value.

### Logging and audit

## 8. Reliability and operations

Failure modes and blast radius, scaling behaviour, metrics and alarms, dashboards, runbook changes, disaster-recovery impact.

## 9. Cost

| Item | Basis | Monthly estimate | Notes |
|---|---|---|---|

Total delta, the assumptions behind it, and the controls that keep it bounded (budgets, alarms, right-sizing, lifecycle rules).

## 10. Rollout and rollback

Environment order, migration steps, verification after each step, the rollback trigger and procedure, and the point of no return (if any).

## 11. Risks and open questions

| ID | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|

**Open questions** - blocking ones must be answered before approval:

1.

## 12. Self-review

The architect's own red-team pass: the weakest part of this design, what was deliberately left out, and where the reviewer should look hardest.
