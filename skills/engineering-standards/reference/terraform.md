# Terraform and infrastructure-as-code standards

## Structure

- Follow the repository's existing layout: where roots, modules and environment variable files live, how backends are configured, how names and tags are built. Do not introduce a parallel structure.
- Reuse existing modules before writing resources by hand; extend a module rather than forking it.
- One concern per module; inputs typed and described, with validation where a wrong value is dangerous; outputs only for what consumers need.
- Environments differ by variables, not by copied code.
- Renaming or moving a resource uses a `moved` block. A rename without one is a destroy and a create.

## Versions and reproducibility

- `required_version` and `required_providers` with constraints in every root; commit `.terraform.lock.hcl`.
- Modules pinned to a version or commit, never a moving branch.
- No `-target` in normal operation. If a targeted run is unavoidable, it is a decision for a human and is recorded.

## Safety

- `prevent_destroy` and deletion protection on data stores, keys, state buckets and anything that cannot be recreated.
- `create_before_destroy` where a replacement must not cause downtime - and check that names allow two to exist at once.
- Know which attribute changes force replacement before you change them (identifiers, engine settings, subnet groups, encryption keys, names).
- Backends are encrypted, versioned, locked and private. State files are never committed, printed or pasted.
- Imports and state surgery are human decisions.

## Security

- **Identity:** specific actions on specific resource ARNs. No `Action: "*"`, no `Resource: "*"` with write actions, no wildcard principals. Trust policies name principals and add conditions (`aws:SourceArn`, `aws:SourceAccount`, external IDs; for GitHub OIDC the `sub` and `aud` claims pinned to repository and ref). `iam:PassRole` scoped to named roles.
- **Network:** private subnets by default; security groups reference other security groups instead of CIDRs; nothing but public web ports open to `0.0.0.0/0` or `::/0`; no public IPs on workloads; VPC endpoints for cloud APIs where traffic is sensitive.
- **Data:** encryption at rest with managed keys, TLS in transit, public access blocked on storage, versioning and backups with retention, logs with retention and encryption.
- **Secrets:** generated or stored in the secret manager, referenced by ARN; never literal in `.tf`, `.tfvars` or outputs. Mark sensitive variables and outputs `sensitive = true`. Prefer designs where the secret never enters state at all.
- **Compute:** IMDSv2 required, no long-lived access keys, least-privilege task and instance roles, images pinned.

## Cost and operations

- Tag everything through provider `default_tags` (owner, environment, service, cost centre) following the project's scheme.
- Right-size from evidence; non-production smaller and schedulable; lifecycle rules on storage and logs; autoscaling with explicit minimum and maximum.
- Alarms, dashboards and log retention are part of the change, not a follow-up.

## The check sequence

```bash
terraform fmt -check -recursive
terraform init -backend=false && terraform validate
tflint                                  # with the repository's configuration
trivy config .                          # or checkov; respect the repository's ignore file and its reasons
<read-only profile> && terraform plan -input=false -lock=false -var-file=<env>.tfvars -out=<scratch>/plan.tfplan
crew tfplan <scratch>/plan.tfplan
infracost diff --path <root>            # when available: the cost delta goes into the pull request
```

`crew gates --with-plan` runs these for the roots listed in `.crew/config.json`.

## Reading your own plan

- Compare every line of the summary with the plan's *Expected infrastructure change* table.
- `replace` or `destroy` on a database, cache, bucket, volume, key, cluster or load balancer: stop. Return `BLOCKED` unless the approved plan lists it.
- Changes outside your work: drift, a provider upgrade, or the wrong variable file or account. Stop and report; do not "fix" drift you did not cause.
- A change to IAM, security groups, policies or public access: read the full diff of that resource and describe it in the pull request.
- Run the plan for every environment the change will reach, not only the first.

## Ignoring a scanner finding

Only with a reason next to it, in the repository's ignore file, scoped to the one resource, and listed in the implementation log. Expect the reviewer to challenge it. If the project documents the exception as by-design, cite that document.

## Kubernetes and Helm

- Requests and limits on every container; liveness and readiness probes; a pod disruption budget for anything with more than one replica.
- `runAsNonRoot`, read-only root filesystem, no privilege escalation, all capabilities dropped; no host namespaces or host paths.
- Images pinned by tag and preferably digest; no `latest`.
- No Secret manifests with values in the repository: External Secrets, Sealed Secrets or SOPS.
- Network policies default-deny with explicit allows; services internal unless the design says public.
- `helm lint`, `helm template` and schema validation clean; `kubectl diff` against the read-only context to preview.
