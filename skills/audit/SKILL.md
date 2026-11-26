---
name: audit
description: Read-only security audit of a live environment - IAM roles, trust and permissions, security groups and open ports, S3 bucket access, networking and public exposure, logging - traced back to the infrastructure code, with a prioritised report and fixes.
argument-hint: <environment name | aws profile> [region] [focus: identity|network|storage|kubernetes]
disable-model-invocation: true
---

# Audit an environment

Input: **$ARGUMENTS**

A point-in-time security audit of one environment. It looks at what is actually deployed, which the repository scan (`/crew:safeguard`) cannot see. It is read-only: configuration and metadata, never data, secret values or log events, and nothing is changed.

## 1. Establish the target - and stop if it is unsafe

1. Read `.crew/config.json`: `environments`, `cloud.readOnlyProfiles`, `cloud.readOnlyKubeContexts`.
2. Resolve the argument to an environment (its profile, region and kube context) or to an explicit profile.
3. **The audit runs with a read-only identity.** If the project lists read-only profiles, the profile must be one of them - `crew audit` refuses otherwise. If the project lists none, say so plainly, name the identity that would be used, and ask the human to confirm before continuing. Never suggest `--force-profile`; that override is the human's to type.
4. If nothing identifies an environment, ask which one. Do not default to production, and do not audit "whatever credentials are active".

## 2. Dispatch the sentinel

Agent tool, `subagent_type: crew:sentinel`, in **environment audit** mode. Give it: the environment name or profile, the regions, the kube context if there is one, any focus the human asked for, and where the infrastructure code for this environment lives if you know.

It runs `crew audit` (the deterministic pass), verifies and deepens the findings by hand with read-only commands, traces each one to the code that defines it, and writes `audit-<label>-triage.md` in the reports directory.

## 3. Relay the result

Read the triage report and tell the human, most urgent first:

- **Act now** - anything reachable from the internet that should not be, any role that anyone or any repository can assume, any administrator-level access that is not needed, root or user keys.
- **Fix in code** - each confirmed finding with the resource, the file that defines it (or "not in code: created by hand"), and the change.
- **By design** - findings the sentinel judged intentional, with the evidence, and the baseline command a human could run to accept each.
- **Not checked** - calls that were denied or skipped, and what that leaves unaudited. Coverage gaps are part of the result.
- **Drift** - resources that exist in the cloud but not in the code.

Give the paths of the report files.

## 4. Follow up

- Fixes are infrastructure changes: offer to open a ticket, or to run the findings through `/crew:deliver`. Never patch a live resource by hand - not even "just closing a port".
- Accepting a finding as intended is a human decision with a reason and an expiry: `/crew:safeguard accept <fingerprint>`.
- For a recurring audit, the live checks can run with every scheduled scan (`safeguards.liveCloudChecks`, `liveCloudProfile`, `liveCloudRegions`).

## Scope today

The deterministic pass covers AWS: identity (roles, trust policies, wildcard and administrator permissions, cross-account access, unused roles, users, root, access keys, Access Analyzer), network (security groups and every internet-open port, network ACLs, public IP addresses, internet-facing load balancers and their listeners, public cluster endpoints, flow logs), storage (bucket public access blocks, ACLs, policies, TLS enforcement, public snapshots and images, database exposure and encryption) and logging (CloudTrail, GuardDuty). Kubernetes and other providers are audited by the sentinel by hand, read-only, from the checklist in the `security-baseline` skill - say so in the report when that applies.
