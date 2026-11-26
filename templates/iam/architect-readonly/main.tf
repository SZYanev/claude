# Read-only role for AI personas (architect, reviewer, sentinel).
#
# This role - not the guard hook - is what makes "read-only" true. The hook is
# a tripwire that catches mistakes; an agent can only do what its credentials
# allow.
#
# AWS's managed read-only policies are not safe for an agent on their own:
#   * ReadOnlyAccess reads data: S3 objects, DynamoDB items, logs, SSM values.
#   * ViewOnlyAccess and SecurityAudit avoid most data, but still return Lambda
#     environment variables, EC2 user data and task-definition environments.
# So the role combines ViewOnlyAccess + SecurityAudit with an explicit deny on
# secret reads, data-plane reads, shells and privilege escalation. AWS revises
# managed policies regularly: re-check the deny list when they change.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "role_name" {
  description = "Name of the read-only role the personas assume."
  type        = string
  default     = "crew-readonly"
}

variable "trusted_principal_arns" {
  description = "IAM principals (for example an SSO permission-set role) allowed to assume this role. Never a wildcard."
  type        = list(string)

  validation {
    condition     = length(var.trusted_principal_arns) > 0 && alltrue([for arn in var.trusted_principal_arns : !strcontains(arn, "*")])
    error_message = "List specific principal ARNs; wildcards are not allowed in the trust policy."
  }
}

variable "deny_secret_carrying_config" {
  description = "Also deny configuration reads whose responses embed secrets (Lambda env vars, EC2 user data, task definitions). Safer, but removes Lambda/ECS inventory from discovery."
  type        = bool
  default     = false
}

variable "max_session_duration" {
  description = "Maximum session length in seconds."
  type        = number
  default     = 3600
}

variable "tags" {
  description = "Tags for the role and policy."
  type        = map(string)
  default     = {}
}

locals {
  deny_secrets = [
    "secretsmanager:GetSecretValue",
    "secretsmanager:BatchGetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:GetParametersByPath",
    "ssm:GetParameterHistory",
    "kms:Decrypt",
    "kms:GenerateDataKey*",
    "kms:ReEncrypt*",
    "ecr:GetAuthorizationToken",
    "codeartifact:GetAuthorizationToken",
    "redshift:GetClusterCredentials",
    "redshift:GetClusterCredentialsWithIAM",
    "ec2:GetPasswordData",
    "appsync:ListApiKeys",
    "glue:GetConnection",
    "glue:GetConnections",
  ]

  deny_execution = [
    "ssm:StartSession",
    "ssm:SendCommand",
    "ssm:GetCommandInvocation",
    "ssm:ListCommandInvocations",
    "ecs:ExecuteCommand",
    "eks:AccessKubernetesApi",
    "lambda:InvokeFunction",
    "lambda:InvokeFunctionUrl",
    "ec2-instance-connect:SendSSHPublicKey",
    "ec2-instance-connect:OpenTunnel",
  ]

  deny_data = [
    "s3:GetObject",
    "s3:GetObjectVersion",
    "dynamodb:GetItem",
    "dynamodb:BatchGetItem",
    "dynamodb:Query",
    "dynamodb:Scan",
    "dynamodb:PartiQLSelect",
    "dynamodb:GetRecords",
    "rds-data:ExecuteStatement",
    "rds-data:BatchExecuteStatement",
    "rds-db:connect",
    "rds:DownloadDBLogFilePortion",
    "rds:DownloadCompleteDBLogFile",
    "redshift-data:ExecuteStatement",
    "redshift-data:GetStatementResult",
    "athena:StartQueryExecution",
    "athena:GetQueryResults",
    "athena:GetQueryResultsStream",
    "logs:GetLogEvents",
    "logs:FilterLogEvents",
    "logs:StartQuery",
    "logs:GetQueryResults",
    "logs:GetLogRecord",
    "logs:StartLiveTail",
    "logs:Unmask",
    "sqs:ReceiveMessage",
    "kinesis:GetRecords",
    "kinesis:GetShardIterator",
    "kinesis:SubscribeToShard",
    "ebs:GetSnapshotBlock",
    "ebs:ListSnapshotBlocks",
    "ebs:ListChangedBlocks",
    "lambda:GetFunction",
    "lambda:GetLayerVersion",
    "ecr:BatchGetImage",
    "ecr:GetDownloadUrlForLayer",
    "codecommit:GitPull",
    "codecommit:GetFile",
    "codecommit:GetBlob",
    "codeartifact:ReadFromRepository",
    "states:GetExecutionHistory",
    "states:DescribeExecution",
    "cognito-idp:ListUsers",
    "cognito-idp:AdminGetUser",
    "ec2:GetConsoleOutput",
    "ec2:GetConsoleScreenshot",
  ]

  deny_escalation = [
    "sts:AssumeRole",
    "sts:GetFederationToken",
    "sts:TagSession",
    "sts:SetSourceIdentity",
    "iam:PassRole",
    "iam:CreateAccessKey",
  ]

  # Optional: configuration reads that hand back secrets inside their responses.
  deny_carriers = [
    "lambda:ListFunctions",
    "lambda:GetFunctionConfiguration",
    "ec2:DescribeInstanceAttribute",
    "ec2:GetLaunchTemplateData",
    "ec2:DescribeLaunchTemplateVersions",
    "ecs:DescribeTaskDefinition",
    "cloudformation:GetTemplate",
    "codebuild:BatchGetProjects",
    "codebuild:BatchGetBuilds",
    "elasticbeanstalk:DescribeConfigurationSettings",
  ]
}

data "aws_partition" "current" {}

data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "AssumeFromNamedPrincipals"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.trusted_principal_arns
    }
  }
}

data "aws_iam_policy_document" "deny" {
  statement {
    sid       = "DenySecretValues"
    effect    = "Deny"
    actions   = local.deny_secrets
    resources = ["*"]
  }

  statement {
    sid       = "DenyShellsAndExecution"
    effect    = "Deny"
    actions   = local.deny_execution
    resources = ["*"]
  }

  statement {
    sid       = "DenyDataPlaneReads"
    effect    = "Deny"
    actions   = local.deny_data
    resources = ["*"]
  }

  statement {
    sid       = "DenyPrivilegeEscalation"
    effect    = "Deny"
    actions   = local.deny_escalation
    resources = ["*"]
  }

  dynamic "statement" {
    for_each = var.deny_secret_carrying_config ? [1] : []

    content {
      sid       = "DenySecretCarryingConfiguration"
      effect    = "Deny"
      actions   = local.deny_carriers
      resources = ["*"]
    }
  }
}

resource "aws_iam_role" "readonly" {
  name                 = var.role_name
  description          = "Read-only configuration access for AI personas. No data, no secrets, no shells."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = var.max_session_duration
  tags                 = var.tags
}

resource "aws_iam_role_policy_attachment" "view_only" {
  role       = aws_iam_role.readonly.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/job-function/ViewOnlyAccess"
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  role       = aws_iam_role.readonly.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/SecurityAudit"
}

# Lets `crew verify-profile` prove the role is read-only: it may look up and
# simulate its own policies, and nothing else.
data "aws_iam_policy_document" "self_verification" {
  statement {
    sid       = "SimulateOwnPermissions"
    effect    = "Allow"
    actions   = ["iam:GetRole", "iam:SimulatePrincipalPolicy"]
    resources = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/${var.role_name}"]
  }
}

resource "aws_iam_role_policy" "self_verification" {
  name   = "${var.role_name}-self-verification"
  role   = aws_iam_role.readonly.id
  policy = data.aws_iam_policy_document.self_verification.json
}

resource "aws_iam_role_policy" "deny" {
  name   = "${var.role_name}-explicit-deny"
  role   = aws_iam_role.readonly.id
  policy = data.aws_iam_policy_document.deny.json
}

output "role_arn" {
  description = "ARN of the read-only role. Point an AWS profile at it and list that profile in cloud.readOnlyProfiles."
  value       = aws_iam_role.readonly.arn
}
