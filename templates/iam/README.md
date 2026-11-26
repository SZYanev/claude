# Read-only cloud access for the personas

The architect, reviewer and sentinel personas inspect live cloud configuration. They must not be able to change it, read data, or read secrets - and that has to be true even if a guard hook is bypassed. The only control that guarantees it is the credential the agent holds.

`architect-readonly/` is a Terraform module that creates such a role in AWS:

- **Allows** configuration and metadata reads through the AWS managed policies `ViewOnlyAccess` and `SecurityAudit`.
- **Explicitly denies** secret values (Secrets Manager, SSM parameters, KMS decrypt, registry tokens), data-plane reads (S3 objects, DynamoDB items, logs, queues, database queries, code downloads), shells and remote execution (SSM sessions, ECS exec, Lambda invoke) and privilege escalation (`sts:AssumeRole`, `iam:PassRole`, access-key creation).
- **Optionally denies** configuration reads whose responses embed secrets - Lambda environment variables, EC2 user data, ECS task definitions (`deny_secret_carrying_config = true`). This is the safer setting, at the cost of Lambda and ECS inventory in discovery. The better long-term fix is to keep secrets out of environment variables and user data.

## Use it

```hcl
module "crew_readonly" {
  source = "./architect-readonly" # copy the module into your infrastructure repository

  role_name              = "crew-readonly"
  trusted_principal_arns = ["arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Engineers_0123456789abcdef"]
}
```

Create one role per account. Then give it a named profile and tell crew about it:

```ini
# ~/.aws/config
[profile nonprod-readonly]
role_arn       = arn:aws:iam::111122223333:role/crew-readonly
source_profile = nonprod
region         = eu-central-1
```

```json
// .crew/config.json
"cloud": { "readOnlyProfiles": ["nonprod-readonly", "prod-readonly"] }
```

Once `readOnlyProfiles` is set, the guard refuses any cloud command from a read-only persona that does not select one of those profiles explicitly (`assume nonprod-readonly && …`, `AWS_PROFILE=nonprod-readonly …`, `--profile nonprod-readonly`).

## Kubernetes

Map the role to a read-only Kubernetes group and exclude Secrets:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: crew-readonly
rules:
  - apiGroups: ["", "apps", "batch", "networking.k8s.io", "autoscaling", "policy", "rbac.authorization.k8s.io"]
    resources: ["pods", "services", "endpoints", "configmaps", "namespaces", "nodes", "events", "deployments", "statefulsets",
                "daemonsets", "replicasets", "jobs", "cronjobs", "ingresses", "networkpolicies", "horizontalpodautoscalers",
                "poddisruptionbudgets", "roles", "rolebindings", "clusterroles", "clusterrolebindings", "serviceaccounts"]
    verbs: ["get", "list", "watch"]
```

Secrets are deliberately absent, and so are `pods/exec`, `pods/portforward` and `pods/log`. List the kube contexts that use this role in `cloud.readOnlyKubeContexts`.

## Verify it

```bash
crew verify-profile nonprod-readonly
```

This simulates about forty actions against the role - creating and deleting resources, passing roles, reading secrets, opening shells, reading data - and fails if any that matter is allowed. The module grants the role permission to simulate its own policies, nothing else. Run it after creating the role and whenever its policies change; `crew doctor` reminds you when the last check is more than a week old.

## Keep it honest

- AWS re-versions its managed policies; re-run `aws iam simulate-principal-policy` against the deny list when they change.
- Enable IAM Access Analyzer and run its policy checks (`aws accessanalyzer validate-policy`, `check-no-public-access`) in the pipeline for the policies you write.
- Keep the human's own admin profiles out of the agent's reach: do not export them in the shell that starts Claude Code, and consider the sandbox credential settings in `templates/project/claude-settings.sandbox.json`.
