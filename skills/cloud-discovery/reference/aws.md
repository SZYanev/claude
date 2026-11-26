# AWS read-only discovery cookbook

Every command needs an explicit read-only profile in front of it (for example `assume <profile> && …` or `AWS_PROFILE=<profile> …`) and usually `--region`. Add `--output json` and a `--query` that selects the fields you need.

## Identity and account

```bash
aws sts get-caller-identity
aws iam list-account-aliases
aws ec2 describe-regions --query 'Regions[].RegionName'
```

## Network and exposure

```bash
aws ec2 describe-vpcs --query 'Vpcs[].{id:VpcId,cidr:CidrBlock,name:Tags[?Key==`Name`]|[0].Value}'
aws ec2 describe-subnets --filters Name=vpc-id,Values=<vpc> --query 'Subnets[].{id:SubnetId,az:AvailabilityZone,cidr:CidrBlock,public:MapPublicIpOnLaunch}'
aws ec2 describe-route-tables --filters Name=vpc-id,Values=<vpc> --query 'RouteTables[].{id:RouteTableId,routes:Routes[].[DestinationCidrBlock,GatewayId,NatGatewayId]}'
aws ec2 describe-security-groups --group-ids <sg> --query 'SecurityGroups[].{name:GroupName,in:IpPermissions,out:IpPermissionsEgress}'
# anything open to the world
aws ec2 describe-security-groups --filters Name=ip-permission.cidr,Values=0.0.0.0/0 --query 'SecurityGroups[].{id:GroupId,name:GroupName}'
aws elbv2 describe-load-balancers --query 'LoadBalancers[].{name:LoadBalancerName,scheme:Scheme,dns:DNSName,sg:SecurityGroups}'
aws elbv2 describe-listeners --load-balancer-arn <arn> --query 'Listeners[].{port:Port,proto:Protocol,policy:SslPolicy}'
aws ec2 describe-vpc-endpoints --query 'VpcEndpoints[].{service:ServiceName,type:VpcEndpointType,state:State}'
aws wafv2 list-web-acls --scope REGIONAL --query 'WebACLs[].Name'
aws route53 list-hosted-zones --query 'HostedZones[].{name:Name,private:Config.PrivateZone}'
```

## Identity and access

```bash
aws iam get-role --role-name <role> --query 'Role.{trust:AssumeRolePolicyDocument,max:MaxSessionDuration}'
aws iam list-attached-role-policies --role-name <role>
aws iam list-role-policies --role-name <role>
aws iam get-role-policy --role-name <role> --policy-name <name>
aws iam get-policy-version --policy-arn <arn> --version-id <v> --query 'PolicyVersion.Document'
aws iam simulate-principal-policy --policy-source-arn <role-arn> --action-names s3:GetObject --resource-arns <arn>
aws accessanalyzer list-analyzers
aws accessanalyzer list-findings --analyzer-arn <arn> --filter '{"status":{"eq":["ACTIVE"]}}'
```

## Compute

```bash
aws ecs list-clusters
aws ecs describe-services --cluster <c> --services <s> --query 'services[].{name:serviceName,desired:desiredCount,running:runningCount,status:status,taskdef:taskDefinition,deployments:deployments[].rolloutState}'
aws ecs describe-task-definition --task-definition <td> --query 'taskDefinition.{cpu:cpu,memory:memory,taskRole:taskRoleArn,execRole:executionRoleArn,images:containerDefinitions[].image,secretRefs:containerDefinitions[].secrets[].name}'
aws eks describe-cluster --name <c> --query 'cluster.{version:version,endpoint:resourcesVpcConfig,logging:logging,encryption:encryptionConfig}'
aws lambda list-functions --query 'Functions[].{name:FunctionName,runtime:Runtime,memory:MemorySize,timeout:Timeout,role:Role,vpc:VpcConfig.VpcId}'
aws lambda get-policy --function-name <f>
aws ec2 describe-instances --filters Name=tag:Name,Values=<n> --query 'Reservations[].Instances[].{id:InstanceId,type:InstanceType,state:State.Name,imds:MetadataOptions.HttpTokens,publicIp:PublicIpAddress,profile:IamInstanceProfile.Arn}'
aws application-autoscaling describe-scalable-targets --service-namespace ecs
aws application-autoscaling describe-scaling-policies --service-namespace ecs
```

Task definitions, Lambda functions, launch templates and CodeBuild projects embed environment variables: always select fields with `--query`. Secret references (`secrets[].name`, `valueFrom` ARNs) are fine to read; plain `environment` values are not.

## Data stores (configuration only)

```bash
aws rds describe-db-clusters --query 'DBClusters[].{id:DBClusterIdentifier,engine:Engine,version:EngineVersion,multiAZ:MultiAZ,encrypted:StorageEncrypted,backup:BackupRetentionPeriod,deletionProtection:DeletionProtection}'
aws rds describe-db-instances --query 'DBInstances[].{id:DBInstanceIdentifier,class:DBInstanceClass,public:PubliclyAccessible,encrypted:StorageEncrypted,az:AvailabilityZone}'
aws elasticache describe-replication-groups --query 'ReplicationGroups[].{id:ReplicationGroupId,transit:TransitEncryptionEnabled,rest:AtRestEncryptionEnabled,failover:AutomaticFailover}'
aws s3api list-buckets --query 'Buckets[].Name'
aws s3api get-public-access-block --bucket <b>
aws s3api get-bucket-policy-status --bucket <b>
aws s3api get-bucket-encryption --bucket <b>
aws s3api get-bucket-versioning --bucket <b>
aws dynamodb describe-table --table-name <t> --query 'Table.{billing:BillingModeSummary,sse:SSEDescription,streams:StreamSpecification}'
aws secretsmanager list-secrets --query 'SecretList[].{name:Name,rotation:RotationEnabled,lastRotated:LastRotatedDate}'
aws kms describe-key --key-id <k> --query 'KeyMetadata.{state:KeyState,manager:KeyManager}'
aws kms get-key-rotation-status --key-id <k>
```

Names, configuration and rotation status of secrets are fine. Their values are not.

## Health, operations and delivery

```bash
aws cloudwatch describe-alarms --state-value ALARM --query 'MetricAlarms[].{name:AlarmName,reason:StateReason}'
aws cloudwatch describe-alarms --alarm-name-prefix <prefix> --query 'MetricAlarms[].{name:AlarmName,state:StateValue,metric:MetricName,threshold:Threshold}'
aws cloudwatch get-metric-statistics --namespace AWS/ApplicationELB --metric-name TargetResponseTime --dimensions Name=LoadBalancer,Value=<lb> --start-time <iso> --end-time <iso> --period 300 --statistics Average
aws logs describe-log-groups --log-group-name-prefix <p> --query 'logGroups[].{name:logGroupName,retention:retentionInDays,kms:kmsKeyId}'
aws cloudtrail describe-trails --query 'trailList[].{name:Name,multiRegion:IsMultiRegionTrail,validation:LogFileValidationEnabled}'
aws service-quotas list-service-quotas --service-code ecs --query 'Quotas[].{name:QuotaName,value:Value}'
aws codepipeline list-pipelines
```

Log *groups* (retention, encryption) are configuration. Log *events* are data and are off limits.

## Cost

```bash
aws ce get-cost-and-usage --time-period Start=<yyyy-mm-01>,End=<yyyy-mm-dd> --granularity MONTHLY --metrics UnblendedCost --group-by Type=DIMENSION,Key=SERVICE
aws pricing get-products --service-code AmazonEC2 --filters Type=TERM_MATCH,Field=instanceType,Value=<type> --region us-east-1 --max-results 1
aws compute-optimizer get-ecs-service-recommendations
```

Cost Explorer bills per request. Query once and reuse the result.
