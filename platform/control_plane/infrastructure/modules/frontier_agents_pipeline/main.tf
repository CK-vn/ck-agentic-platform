data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

locals {
  module_prefix = "${var.name_prefix}-frontier-agents"
  account_id    = data.aws_caller_identity.current.account_id
}

# ============================================================================
# CloudWatch log groups
# ============================================================================

resource "aws_cloudwatch_log_group" "codebuild" {
  name              = "/aws/codebuild/${local.module_prefix}-deploy"
  retention_in_days = 14
  tags              = var.tags
}

resource "aws_cloudwatch_log_group" "state_machine" {
  name              = "/aws/vendedlogs/states/${local.module_prefix}-pipeline"
  retention_in_days = 7
  tags              = var.tags
}

# ============================================================================
# CodeBuild IAM role
#
# The agent templates run with this role, so it is treated as untrusted. Its policies come from
# modules/build_authority; docs/secure-build-boundary.md explains them.
# ============================================================================

resource "aws_iam_role" "codebuild" {
  name = "${local.module_prefix}-codebuild-role"

  # Only this account's CodeBuild, and only for this role's own project.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "codebuild.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:aws:codebuild:*:${local.account_id}:project/${local.module_prefix}-deploy" }
        }
      },
    ]
  })

  tags = var.tags
}

module "authority" {
  source = "../build_authority"

  authority                     = "frontier"
  name_prefix                   = var.name_prefix
  account_id                    = local.account_id
  role_name                     = aws_iam_role.codebuild.name
  log_group_arn                 = "arn:aws:logs:${data.aws_region.current.name}:${local.account_id}:log-group:/aws/codebuild/${local.module_prefix}-deploy"
  project_archives_bucket_arn   = var.project_archives_bucket_arn
  state_backend_bucket_arn      = var.state_backend_bucket_arn
  lock_table_arn                = var.lock_table_arn
  control                       = var.control
  extra_protected_name_prefixes = var.extra_protected_name_prefixes
  peer_networks                 = var.peer_networks
  gateway_distribution_arns     = var.gateway_distribution_arns
  foundation_distribution_arns  = var.foundation_distribution_arns
  isolated_deployment_ids       = var.isolated_deployment_ids
  legacy_iam_arns               = var.legacy_iam_arns
  tags                          = var.tags
}

# ============================================================================
# CodeBuild project
# ============================================================================

resource "aws_codebuild_project" "deploy" {
  name                   = "${local.module_prefix}-deploy"
  description            = "Runs Terraform for Frontier Agent deployments."
  service_role           = aws_iam_role.codebuild.arn
  build_timeout          = 30
  concurrent_build_limit = 10

  artifacts {
    type = "NO_ARTIFACTS"
  }

  environment {
    compute_type                = var.compute_type
    image                       = "aws/codebuild/amazonlinux2-aarch64-standard:3.0"
    type                        = "ARM_CONTAINER"
    image_pull_credentials_type = "CODEBUILD"

    environment_variable {
      name  = "ENVIRONMENT"
      value = var.environment
    }

    environment_variable {
      name  = "LOCK_TABLE"
      value = "${var.name_prefix}-tf-lock"
    }

    environment_variable {
      name  = "BUILD_IAM_PATH"
      value = module.authority.iam_path
    }

    environment_variable {
      name  = "BUILD_PERMISSIONS_BOUNDARY"
      value = module.authority.permissions_boundary_arn
    }
  }

  source {
    type      = "NO_SOURCE"
    buildspec = file("${path.module}/buildspec.yml")
  }

  logs_config {
    cloudwatch_logs {
      group_name = aws_cloudwatch_log_group.codebuild.name
      status     = "ENABLED"
    }
  }

  tags = var.tags

  # A build must never start with a role that has rights and no guard.
  depends_on = [module.authority]
}

# ============================================================================
# Step Functions state machine
# ============================================================================

resource "aws_iam_role" "state_machine" {
  name = "${local.module_prefix}-sfn-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "states.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "state_machine_codebuild" {
  name = "codebuild-access"
  role = aws_iam_role.state_machine.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["codebuild:StartBuild", "codebuild:BatchGetBuilds", "codebuild:StopBuild"]
        Resource = aws_codebuild_project.deploy.arn
      },
      # `startBuild.sync` uses a managed EventBridge rule to signal completion.
      # Step Functions creates and attaches a managed rule on first invocation.
      # AWS docs call for wildcard on these three actions for sync patterns.
      {
        Effect   = "Allow"
        Action   = ["events:PutTargets", "events:PutRule", "events:DescribeRule"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_role_policy" "state_machine_dynamodb" {
  name = "dynamodb-access"
  role = aws_iam_role.state_machine.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:UpdateItem", "dynamodb:GetItem"]
      Resource = [var.deployments_table_arn]
    }]
  })
}

resource "aws_iam_role_policy" "state_machine_outputs" {
  name = "read-build-outputs"
  role = aws_iam_role.state_machine.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:GetObjectVersion"]
      Resource = "${var.state_backend_bucket_arn}/frontier-agents/*/outputs.ddb.json"
    }]
  })
}

resource "aws_iam_role_policy" "state_machine_logs" {
  name = "cloudwatch-logs"
  role = aws_iam_role.state_machine.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery",
        "logs:DeleteLogDelivery", "logs:ListLogDeliveries",
        "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
      ]
      Resource = "*"
    }]
  })
}

resource "aws_sfn_state_machine" "deployment" {
  name     = "${local.module_prefix}-pipeline"
  role_arn = aws_iam_role.state_machine.arn

  definition = jsonencode({
    Comment = "Frontier Agents deployment pipeline — Terraform only."
    StartAt = "MarkDeploying"
    States = {
      MarkDeploying = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":status" = { S = "deploying" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
          }
        }
        ResultPath = null
        Next       = "InvokeCodeBuild"
        Catch = [
          { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordFailure" },
        ]
      }

      InvokeCodeBuild = {
        Type     = "Task"
        Resource = "arn:aws:states:::codebuild:startBuild.sync"
        Parameters = {
          ProjectName = aws_codebuild_project.deploy.name
          EnvironmentVariablesOverride = [
            { Name = "DEPLOYMENT_ID", "Value.$" = "$.deployment_id", Type = "PLAINTEXT" },
            { Name = "DEPLOYMENT_NAME", "Value.$" = "$.deployment_name", Type = "PLAINTEXT" },
            { Name = "AGENT_ID", "Value.$" = "$.agent_id", Type = "PLAINTEXT" },
            { Name = "IAC_TYPE", "Value.$" = "$.iac_type", Type = "PLAINTEXT" },
            { Name = "AWS_TARGET_REGION", "Value.$" = "$.aws_region", Type = "PLAINTEXT" },
            { Name = "ARCHIVE_BUCKET", "Value.$" = "$.s3_bucket", Type = "PLAINTEXT" },
            { Name = "ARCHIVE_KEY", "Value.$" = "$.s3_key", Type = "PLAINTEXT" },
            { Name = "ARCHIVE_SHA256", "Value.$" = "$.s3_sha256", Type = "PLAINTEXT" },
            { Name = "STATE_BUCKET", Value = var.state_backend_bucket_name, Type = "PLAINTEXT" },
            { Name = "ACTION", "Value.$" = "$.action", Type = "PLAINTEXT" },
            { Name = "PARAMETERS_JSON", "Value.$" = "States.JsonToString($.parameters)", Type = "PLAINTEXT" },
          ]
        }
        ResultPath = "$.buildResult"
        Next       = "StoreBuildId"
        Catch = [
          { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordFailure" },
        ]
      }

      StoreBuildId = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression = "SET build_id = :bid, updated_at = :ts"
          ExpressionAttributeValues = {
            ":bid" = { "S.$" = "$.buildResult.Build.Id" }
            ":ts"  = { "S.$" = "$$.State.EnteredTime" }
          }
        }
        ResultPath = null
        Next       = "FindOutputs"
        Catch = [
          { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordFailure" },
        ]
      }

      # The build cannot write the deployments table. It uploads its outputs and exports the
      # version id it wrote, and this role stores them on this deployment's record and no other.
      FindOutputs = {
        Type = "Choice"
        Choices = [
          { Variable = "$.action", StringEquals = "destroy", Next = "MarkDeployed" },
          {
            And = [
              { Variable = "$.buildResult.Build.ExportedEnvironmentVariables[0].Value", IsPresent = true },
              { Not = { Variable = "$.buildResult.Build.ExportedEnvironmentVariables[0].Value", StringEquals = "" } },
            ]
            Next = "ReadOutputArtifact"
          },
        ]
        Default = "OutputsMissing"
      }

      OutputsMissing = {
        Type       = "Pass"
        Result     = { Error = "OutputsMissing", Cause = "The build finished without recording its outputs." }
        ResultPath = "$.error"
        Next       = "RecordFailure"
      }

      ReadOutputArtifact = {
        Type     = "Task"
        Resource = "arn:aws:states:::aws-sdk:s3:getObject"
        Parameters = {
          Bucket        = var.state_backend_bucket_name
          "Key.$"       = "States.Format('frontier-agents/{}/{}/outputs.ddb.json', $.agent_id, $.deployment_id)"
          "VersionId.$" = "$.buildResult.Build.ExportedEnvironmentVariables[0].Value"
        }
        ResultSelector = { "Body.$" = "$.Body" }
        ResultPath     = "$.outputArtifact"
        Next           = "StoreBuildOutputs"
        Catch = [
          { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordFailure" },
        ]
      }

      # The file holds DynamoDB attribute values and can only become the value of `outputs`.
      StoreBuildOutputs = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression = "SET outputs = :o"
          ExpressionAttributeValues = {
            ":o" = { "M.$" = "States.StringToJson($.outputArtifact.Body)" }
          }
        }
        ResultPath = null
        Next       = "MarkDeployed"
        Catch = [
          { ErrorEquals = ["States.ALL"], ResultPath = "$.error", Next = "RecordFailure" },
        ]
      }

      MarkDeployed = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":status" = { S = "deployed" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
          }
        }
        ResultPath = null
        End        = true
      }

      RecordFailure = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, error_message = :err, updated_at = :ts"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":status" = { S = "failed" }
            ":err"    = { "S.$" = "States.JsonToString($.error)" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
          }
        }
        ResultPath = null
        Next       = "Fail"
      }

      Fail = {
        Type  = "Fail"
        Error = "FrontierAgentsPipelineFailure"
        Cause = "Deployment failed — see DynamoDB record for details."
      }
    }
  })

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.state_machine.arn}:*"
    include_execution_data = true
    level                  = "ERROR"
  }

  tags = var.tags
}
