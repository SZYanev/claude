# Environment audit checklist

How to audit a live environment read-only. `crew audit` does the deterministic pass for AWS and reports what it examined; this checklist is for verifying its findings, covering what it does not, and auditing Kubernetes.

Every command needs the read-only profile or context selected explicitly. Configuration and metadata only: no object contents, secret values, log events, shells or tunnels.

## Method

1. **Run the deterministic pass**: `crew audit --env <name>` (or `--profile <p> --region <r>`). Read the JSON report: findings, `inventory` (how much was examined) and `skipped` (what could not be checked).
2. **Verify each finding at or above medium** with the specific read-only command for that resource. A finding you could not reproduce is reported as unverified, not dropped.
3. **Trace it to code.** Search the infrastructure code for the resource name or ID. Three outcomes: defined in code (name the file and the attribute to change), defined in code as intended (cite the comment, ADR or project note that says so), or not in code at all (drift - created or changed by hand, which is itself a finding).
4. **Judge exposure, not just configuration.** An open security group on an instance with no public address in a private subnet is lower risk than the same rule on a public instance. Follow the path: internet → load balancer or public IP → security group → workload → role → data.
5. **Cover what the pass does not** (below), within the focus you were given.
6. **Write the triage report** with the evidence for each judgement.

## Identity and permissions

| Check | Why |
|---|---|
| Roles whose trust policy has a wildcard principal, or an external account without a condition | Anyone, or another organisation, can become this role |
| CI federation roles (GitHub, GitLab) without a subject condition pinned to repository and ref | Any repository can assume the role |
| Administrator-level policies on roles and users; wildcard actions on wildcard resources | Blast radius of one compromised workload |
| `iam:PassRole`, `sts:AssumeRole`, policy-editing and key-administration permissions | Privilege-escalation paths: trace what the principal could become |
| Roles unused for months; users with console passwords, without MFA, or with old access keys | Standing access nobody is watching |
| Resource policies (buckets, queues, topics, keys, repositories, secrets, functions) with wildcard or external principals | Access that bypasses identity policies |

```bash
aws iam get-role --role-name <r> --query 'Role.{trust:AssumeRolePolicyDocument,lastUsed:RoleLastUsed}'
aws iam list-attached-role-policies --role-name <r>
aws iam simulate-principal-policy --policy-source-arn <role-arn> --action-names iam:PassRole sts:AssumeRole s3:GetObject --resource-arns '*'
aws accessanalyzer list-findings --analyzer-arn <arn> --filter '{"status":{"eq":["ACTIVE"]}}'
aws kms get-key-policy --key-id <k> --policy-name default
aws sqs get-queue-attributes --queue-url <u> --attribute-names Policy
aws lambda get-policy --function-name <f>
```

## Network, ports and exposure

| Check | Why |
|---|---|
| Every security group rule open to `0.0.0.0/0` or `::/0`, with the ports and what is attached to the group | The attack surface |
| Which of those groups are attached to something with a public address or behind a public load balancer | Whether the rule is actually reachable |
| Internet-facing load balancers: listeners, plain HTTP, TLS policy, WAF association | The intended front door |
| Instances and network interfaces with public addresses; subnets that assign them automatically | Unintended front doors |
| Route tables: which subnets route to an internet gateway; network ACL exceptions | Whether "private" subnets are private |
| Public endpoints of managed services: cluster APIs, databases, caches, search domains, function URLs, API gateways without authorisation | Exposure outside the load balancers |
| VPC peering, transit gateways, VPN and private-link connections | Paths in from other networks |
| Flow logs | Whether any of this could be investigated |

```bash
aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0 --query 'SecurityGroups[].{id:GroupId,name:GroupName,rules:IpPermissions[].{proto:IpProtocol,from:FromPort,to:ToPort}}'
aws ec2 describe-network-interfaces --filters Name=group-id,Values=<sg> --query 'NetworkInterfaces[].{id:NetworkInterfaceId,type:InterfaceType,public:Association.PublicIp,desc:Description}'
aws ec2 describe-route-tables --query 'RouteTables[].{id:RouteTableId,subnets:Associations[].SubnetId,igw:Routes[?starts_with(GatewayId, `igw-`)].DestinationCidrBlock}'
aws elbv2 describe-load-balancers --query 'LoadBalancers[?Scheme==`internet-facing`].{name:LoadBalancerName,dns:DNSName,sg:SecurityGroups}'
aws wafv2 get-web-acl-for-resource --resource-arn <lb-arn>
aws lambda list-function-url-configs --function-name <f> --query 'FunctionUrlConfigs[].AuthType'
aws ec2 describe-vpc-peering-connections --query 'VpcPeeringConnections[].{id:VpcPeeringConnectionId,peer:AccepterVpcInfo.OwnerId,status:Status.Code}'
```

## Storage and data stores (configuration only)

| Check | Why |
|---|---|
| Account- and bucket-level public access blocks; bucket ACL grants to everyone; bucket policies with wildcard principals | Public data |
| Whether a public bucket is public by design (static assets behind a CDN) and whether it holds only what it should | Intended versus accidental |
| TLS enforcement, default encryption and key choice, versioning, access logging | Data protection baseline |
| Databases and caches: public accessibility, encryption, backup retention, deletion protection, subnet placement | Exposure and recoverability |
| Public or cross-account shared snapshots, images and repositories | Data that left the account |

```bash
aws s3api get-public-access-block --bucket <b>
aws s3api get-bucket-policy-status --bucket <b>
aws s3api get-bucket-acl --bucket <b> --query 'Grants[].{who:Grantee.URI,perm:Permission}'
aws s3api get-bucket-policy --bucket <b> --query Policy --output text
aws rds describe-db-instances --query 'DBInstances[].{id:DBInstanceIdentifier,public:PubliclyAccessible,encrypted:StorageEncrypted,subnets:DBSubnetGroup.DBSubnetGroupName}'
aws ec2 describe-snapshots --owner-ids self --restorable-by-user-ids all --query 'Snapshots[].SnapshotId'
```

Listing objects or reading their contents is out of scope. If "what is in this public bucket" matters, that is a question for the bucket's owner.

## Logging and detection

Control-plane audit trail in every region with validation and a protected bucket; threat detection enabled; alarms on root use, policy changes, security group changes and public-access changes; retention on log groups.

## Kubernetes (by hand, read-only)

Pass `--context <read-only context>` on every command.

| Check | Command |
|---|---|
| Who is cluster-admin | `kubectl get clusterrolebindings -o custom-columns=NAME:.metadata.name,ROLE:.roleRef.name,SUBJECTS:.subjects[*].name` |
| Bindings for anonymous or unauthenticated groups | same output - look for `system:anonymous`, `system:unauthenticated` |
| Wildcard roles | `kubectl get clusterroles -o json --context <ctx>` filtered to rules with `*` verbs and resources |
| Services exposed to the internet | `kubectl get svc -A --field-selector spec.type=LoadBalancer -o wide` ; `kubectl get ingress -A` |
| Privileged or host-namespace pods | `kubectl get pods -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,PRIV:.spec.containers[*].securityContext.privileged,HOSTNET:.spec.hostNetwork` |
| Namespaces without network policies | `kubectl get networkpolicy -A` against `kubectl get ns` |
| Workload identity | `kubectl get sa -A -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,ROLE:.metadata.annotations` - then audit each cloud role it maps to |
| Cluster endpoint and logging | the cloud provider's describe-cluster call |

Secrets: names and types only (`kubectl get secrets -A`). Never an output format that prints values.

## Severity

Use the guide in the `security-baseline` skill, then adjust for reachability: raise a finding that is on a path from the internet to data; lower one that is unreachable in practice - and say why in the report.

## The report

For each confirmed finding: the resource, what is wrong, how you verified it (the command), the risk in one sentence (who could do what), where it is defined in code, and the fix. Then: by-design items with the evidence and a prepared `crew baseline add` command; drift; what could not be checked and why. No secret values, anywhere.
