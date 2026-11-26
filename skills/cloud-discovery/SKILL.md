---
name: cloud-discovery
description: Read-only discovery of the current state of a system - repository, infrastructure code, pipelines and live cloud configuration - with evidence for every claim and drift detection between code and reality. Use when validating the current cloud setup before a design, or when verifying an environment during review.
user-invocable: false
---

# Cloud discovery (read-only)

Goal: know what exists, how it is configured, and where reality differs from the code - without changing anything and without touching data or secrets.

## Order of work

1. **Repository first.** It is the cheapest and most complete source: infrastructure code and modules, variable files per environment, pipelines, Helm charts and manifests, runbooks, ADRs, the project's CLAUDE.md. Note documented exceptions and "by design" choices before you judge anything.
2. **Establish identity** before the first cloud call, and record it in `discovery.md`:
   ```bash
   <select the read-only profile> && aws sts get-caller-identity
   ```
   The project context lists the read-only profiles and kube contexts. Select one explicitly in every command (`assume <profile> && …`, `AWS_PROFILE=<profile> …`, `--profile <profile>`, `--context <context>`); shell state does not persist between commands. If none is configured, ask which identity to use rather than taking whatever is active.
3. **Verify what the code claims**, resource by resource, for the area the ticket touches. Do not inventory the whole account.
4. **Look for drift.** `terraform plan -lock=false` against the relevant root with the read-only profile shows whether code and cloud agree. A plan that cannot run (no access, no backend) is an unknown, not a pass.
5. **Write `discovery.md`** as you go: finding, evidence, and whether it matches the code.

## Rules of evidence

- Every row cites the command or the `file:line` behind it. No evidence, no claim - it goes under *Unknowns*.
- Prefer field-selected queries. They are faster, cheaper to read, and keep secrets out of the output:
  ```bash
  aws lambda list-functions --query 'Functions[].{name:FunctionName,runtime:Runtime,role:Role}'
  aws ecs describe-task-definition --task-definition app --query 'taskDefinition.{cpu:cpu,memory:memory,roles:[taskRoleArn,executionRoleArn]}'
  ```
  Whole-object reads of Lambda functions, task definitions, launch templates and build projects return environment variables and user data, so the guard refuses them without a `--query`.
- Never: secret values, decrypted parameters, object contents, table items, log events, `kubectl get secret -o …`, `helm get values`, exec, port-forward, SSM sessions. If discovery seems to need one, record the gap and ask.
- Cost Explorer calls cost money per request; use them deliberately.

## What to establish

| Area | Questions |
|---|---|
| Topology | Which accounts, regions, VPCs, subnets, clusters does the change touch? |
| Exposure | What is reachable from the internet today (load balancers, public IPs, security groups, bucket policies, API endpoints)? |
| Identity | Which roles and policies are involved, who can assume them, what do they allow? |
| Data | Which stores, how encrypted, how backed up, who has access (configuration only)? |
| Resilience | Multi-AZ, scaling configuration, health checks, alarms that exist today |
| Delivery | How does a change reach each environment - pipeline, approvals, state backends? |
| Limits | Quotas, reserved capacity, existing cost, anything already at its limit |
| Health | Are the affected services healthy right now (service status, alarm state, failing checks)? |

## Reference

Command cookbooks live in this skill's `reference/` directory under the plugin root given in your project context:

- `reference/aws.md` - AWS, by service area
- `reference/kubernetes.md` - Kubernetes and Helm
- `reference/terraform.md` - state and plan inspection

## When access is missing

Say exactly what you could not read and why (`AccessDenied` on which call, no profile for which account). It becomes an unknown in the discovery and either a question or a named assumption in the design. Do not widen your own access, and do not infer live state from code alone without marking it as inferred.
