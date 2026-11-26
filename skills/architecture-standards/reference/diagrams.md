# Architecture diagrams

Diagrams are Mermaid, embedded in `design.md`, so they render on GitHub and are reviewed with the text. One diagram answers one question. If a diagram needs a paragraph to explain it, redraw it.

## Which diagrams

| Level | Question it answers | Mermaid type |
|---|---|---|
| Context | Who and what does this system talk to? | `flowchart LR` |
| Components / deployment | What runs where, inside which network boundary? | `flowchart TB` with `subgraph` |
| Key flow | What happens, in order, for the request that matters? | `sequenceDiagram` |
| State or lifecycle | What states can it be in, and what moves it? | `stateDiagram-v2` |
| Data | What is stored and how it relates | `erDiagram` |
| Rollout | What happens when, with which dependency? | `flowchart LR` or `gantt` |

A design normally needs the first three. Add the others only when the design depends on them.

## Rules

- **Show trust boundaries.** Internet, account, VPC, subnet tier, cluster and namespace are `subgraph`s. An arrow crossing a boundary is where the threat model looks.
- **Label every arrow** with protocol and purpose (`HTTPS 443 - API calls`, `IAM role - read secret`). Unlabelled arrows hide the interesting part.
- **Mark what changes.** Suffix new components with `(new)` and changed ones with `(changed)`; leave existing ones plain. The reviewer should see the delta at a glance. Quote any label that contains parentheses, commas or colons: `worker["Worker (new)"]`.
- **Names match the code.** Use the resource and service names from the repository so a reader can search for them.
- **Keep it to about a dozen nodes.** Split by concern rather than shrinking the font.
- **No secrets, account IDs or internal hostnames** that the document's audience should not see.

## Skeletons

Context:

```mermaid
flowchart LR
  user([Customer]) -->|HTTPS 443| edge[CDN / WAF]
  edge -->|HTTPS 443| api[API service]
  api -->|TLS 5432| db[(Database)]
  api -->|HTTPS - events| queue[["Queue (new)"]]
  queue --> worker["Worker (new)"]
  worker -->|HTTPS| vendor[[External vendor API]]
```

Deployment with boundaries:

```mermaid
flowchart TB
  internet((Internet))
  subgraph account[Cloud account - production]
    subgraph public[Public subnets]
      alb[Load balancer]
    end
    subgraph private[Private subnets]
      svc[Service tasks]
      worker["Worker tasks (new)"]
    end
    subgraph data[Isolated subnets]
      db[("Database - encrypted, multi-AZ")]
    end
    sm[Secret manager]
  end
  internet -->|HTTPS 443| alb
  alb -->|HTTP 8080 - security group ref| svc
  svc -->|TLS 5432 - security group ref| db
  svc -.->|task role: read one secret| sm
  worker -.->|task role: read one secret| sm
```

Key flow, including the failure path:

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant A as API
  participant Q as Queue
  participant W as Worker
  C->>A: POST /orders
  A->>Q: enqueue (idempotency key)
  A-->>C: 202 Accepted
  Q->>W: deliver
  alt processed
    W-->>Q: delete message
  else fails 3 times
    Q->>Q: move to dead-letter queue
    Note over Q: alarm when the dead-letter queue is not empty
  end
```

## Checks before handing over

- Does every component in the diagrams appear in the component table, and the reverse?
- Does every boundary-crossing arrow have a row in the threat model?
- Would the diagram still be true after the change is deployed? (Draw the target state; describe the current state in `discovery.md`.)
- Does it render? Mermaid is strict: an unquoted parenthesis, bracket or colon inside a label breaks the whole diagram. Quote such labels.
