---
name: cost-optimization
description: Cost awareness for cloud designs and changes - estimating the monthly delta, finding what drives the bill, right-sizing, and the controls that stop a mistake becoming an invoice. Use when designing infrastructure, reviewing a Terraform change for cost impact, or choosing between options with different cost profiles.
user-invocable: false
---

# Cost optimization

Cost is a design property, like availability. Every design and every infrastructure pull request states its cost delta and the assumption behind it.

## Estimating

1. **List what is added, changed and removed** - from the plan's expected infrastructure change, or `crew tfplan`.
2. **Find the driver of each item**: hours, requests, GB stored, GB transferred, GB scanned, provisioned capacity. Most bills are three or four drivers.
3. **Estimate with stated assumptions**: expected load, growth, environments multiplied out. Give a range when the load is uncertain.
4. **Use the tools when available**:
   ```bash
   infracost breakdown --path <root>                  # absolute monthly estimate
   infracost diff --path <root>                       # delta against the base branch
   ```
   Otherwise use the provider's pricing API or published prices, and say which price date you used.
5. **Write the table** in the design (item, basis, monthly estimate, notes), the total delta, and what would make the estimate wrong.

An estimate that is honest about its uncertainty beats a precise-looking number.

## Where the money usually goes

| Driver | Watch for |
|---|---|
| Idle compute | Always-on instances and tasks sized for peak; non-production running nights and weekends; oversized nodes |
| Data transfer | Cross-AZ and cross-region chatter, NAT gateway processing, internet egress, traffic that should use a VPC endpoint |
| NAT gateways and load balancers | One per AZ per environment adds up; many small load balancers where one would route |
| Managed databases and caches | Instance class, multi-AZ and replicas in non-production, provisioned IOPS, storage that only grows |
| Storage | No lifecycle rules, every object in the most expensive class, old snapshots and unattached volumes, versioning without expiry |
| Logs and metrics | Ingestion without retention limits, debug logging in production, high-cardinality custom metrics |
| Per-request services | Unbounded concurrency, retries without backoff, chatty polling, scans instead of queries |
| Data platforms | Queries that scan everything, no partitioning, always-on clusters |
| Idle and orphaned | Elastic IPs, old images, forgotten environments, test stacks never destroyed |

## Design choices that keep cost down

- Right-size from measurements, not from guesses; start small with autoscaling and explicit maximums.
- Scale non-production down or off outside working hours; single-AZ and smaller classes where the availability requirement allows.
- Prefer consumption-priced services for spiky or low-volume work, provisioned for steady high-volume work. Know where the crossover is.
- Keep traffic inside one AZ where resilience allows; use gateway endpoints for object storage and key-value traffic.
- Lifecycle rules and retention on every bucket, log group, snapshot schedule and image repository.
- Commitments (savings plans, reserved capacity) are a finance decision after usage is stable - flag the opportunity; do not design around an assumed discount.
- Spot or preemptible capacity for interruptible work, with a fallback.

## Controls - part of the change

- Tags that let the bill be attributed: owner, environment, service, cost centre, per the project's scheme.
- A budget with an alert for anything new that can grow; anomaly detection where the provider offers it.
- Quotas, concurrency limits and maximum capacities so a bug or an attack cannot scale spending without bound.
- Something that makes temporary resources expire.

## For reviewers

- Does the pull request state the cost delta, and does it match the plan?
- Did anything get more expensive that the design did not mention (instance class, replica count, multi-AZ, retention, a new NAT gateway or load balancer)?
- Is anything unbounded?
- Is cost being cut by removing something the requirements need (backups, redundancy, logs needed for audit)? That is a finding too.

## Trade-offs

Cost never wins by default. When a cheaper option weakens security, durability or the stated availability target, say what is being traded and let the human decide. When a more expensive option buys nothing the requirements ask for, say that as well.
