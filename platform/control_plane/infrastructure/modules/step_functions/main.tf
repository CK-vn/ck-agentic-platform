# ============================================================================
# CloudWatch Log Group
# ============================================================================

resource "aws_cloudwatch_log_group" "step_functions" {
  name              = "/aws/vendedlogs/states/${var.name_prefix}-deployment"
  retention_in_days = 7

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-step-functions-logs"
  })
}

# ============================================================================
# IAM Role for Step Functions
# ============================================================================

resource "aws_iam_role" "step_functions" {
  name = "${var.name_prefix}-step-functions-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "states.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })

  tags = var.tags
}

# Policy for DynamoDB access
resource "aws_iam_role_policy" "step_functions_dynamodb" {
  name = "dynamodb-access"
  role = aws_iam_role.step_functions.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:Query"
        ]
        Resource = compact([
          var.application_catalog_table_arn,
          "${var.application_catalog_table_arn}/index/*",
          var.deployment_metadata_table_arn,
          "${var.deployment_metadata_table_arn}/index/*",
          var.deployments_table_arn,
          var.deployments_table_arn != "" ? "${var.deployments_table_arn}/index/*" : "",
        ])
      }
    ]
  })
}

# Policy for S3 access
resource "aws_iam_role_policy" "step_functions_s3" {
  name = "s3-access"
  role = aws_iam_role.step_functions.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Resource = [
          "${var.project_archives_bucket_arn}/*"
        ]
      }
    ]
  })
}

# Policy for ECS access
resource "aws_iam_role_policy" "step_functions_ecs" {
  name = "ecs-access"
  role = aws_iam_role.step_functions.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "ecs:RunTask",
          "ecs:DescribeTasks",
          "ecs:StopTask"
        ]
        Resource = [
          var.ecs_task_definition_arn,
          "arn:aws:ecs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:task/${split("/", var.ecs_cluster_arn)[1]}/*"
        ]
      },
      {
        Effect = "Allow"
        Action = [
          "iam:PassRole"
        ]
        Resource = ["*"]
        Condition = {
          StringLike = {
            "iam:PassedToService" = "ecs-tasks.amazonaws.com"
          }
        }
      }
    ]
  })
}

# Policy for CloudWatch Logs
resource "aws_iam_role_policy" "step_functions_logs" {
  name = "cloudwatch-logs"
  role = aws_iam_role.step_functions.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogDelivery",
          "logs:GetLogDelivery",
          "logs:UpdateLogDelivery",
          "logs:DeleteLogDelivery",
          "logs:ListLogDeliveries",
          "logs:PutResourcePolicy",
          "logs:DescribeResourcePolicies",
          "logs:DescribeLogGroups"
        ]
        Resource = "*"
      }
    ]
  })
}

# Policy for CodeBuild access (pipeline builds)
resource "aws_iam_role_policy" "step_functions_codebuild" {
  count = var.enable_pipeline ? 1 : 0
  name  = "codebuild-access"
  role  = aws_iam_role.step_functions.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "codebuild:StartBuild",
          "codebuild:BatchGetBuilds",
          "codebuild:StopBuild"
        ]
        Resource = [for p in local.projects : p.arn]
      }
    ]
  })
}

# Policy for EventBridge access (deployment events)
resource "aws_iam_role_policy" "step_functions_eventbridge" {
  count = var.enable_pipeline ? 1 : 0
  name  = "eventbridge-access"
  role  = aws_iam_role.step_functions.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "events:PutEvents"
        ]
        Resource = var.eventbridge_bus_arn
      }
    ]
  })
}

# Policy for State Backend S3 access
resource "aws_iam_role_policy" "step_functions_state_backend" {
  count = var.enable_pipeline ? 1 : 0
  name  = "state-backend-s3-access"
  role  = aws_iam_role.step_functions.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:GetObjectVersion",
          "s3:PutObject",
          "s3:ListBucket"
        ]
        Resource = [
          var.state_backend_bucket_arn,
          "${var.state_backend_bucket_arn}/*"
        ]
      }
    ]
  })
}

# ============================================================================
# Step Functions State Machine - Enhanced CI/CD Pipeline
# ============================================================================

locals {
  # Without `build_projects` every build goes to the one project given, as before.
  projects = var.build_projects != null ? var.build_projects : { shared = { name = var.codebuild_project_name, arn = var.codebuild_project_arn } }

  # Templates whose build may do more than a catalog template may. They run in their own project
  # with their own role (modules/build_authority), and only from a bundle the server packaged.
  isolated_builds = { for k, t in { gateway = "llm-gateway", foundation = "foundation-stack" } : k => t if contains(keys(local.projects), k) }

  # Where a build writes its outputs. No other build may write under gateway/ or foundation/.
  output_prefixes = { shared = "", gateway = "gateway/", foundation = "foundation/" }
}

resource "aws_sfn_state_machine" "deployment" {
  name     = "${var.name_prefix}-deployment"
  role_arn = aws_iam_role.step_functions.arn

  definition = jsonencode({
    Comment = "CI/CD Deployment Pipeline Orchestration"
    StartAt = "CheckLease"
    States = merge({
      # Stage 1: ValidateInput
      # The backend claims a lease on what a run works on (services/state_lock.py) before it
      # starts the run. A run without that lease does nothing and writes nothing, and every
      # record write below is conditional on the same token: a late or repeated completion
      # cannot overwrite, confirm or release anything a newer run owns.
      CheckLease = {
        Type = "Choice"
        Choices = [
          {
            And = [
              { Variable = "$.state_lock_key", IsPresent = true },
              { Variable = "$.state_lock_token", IsPresent = true }
            ]
            Next = "ConfirmLease"
          }
        ]
        Default = "LeaseNotHeld"
      }

      LeaseNotHeld = {
        Type  = "Fail"
        Cause = "This execution does not hold the state lease; nothing was built or recorded"
        Error = "StateLeaseNotHeld"
      }

      ConfirmLease = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('STATE#{}', $.state_lock_key)" }
            sk = { S = "LOCK" }
          }
          UpdateExpression    = "SET holder_execution_arn = :execution"
          ConditionExpression = "holder_token = :token"
          ExpressionAttributeValues = {
            ":token"     = { "S.$" = "$.state_lock_token" }
            ":execution" = { "S.$" = "$$.Execution.Id" }
          }
        }
        ResultPath = null
        Next       = "ValidateInput"
        Catch = [
          {
            ErrorEquals = ["DynamoDB.ConditionalCheckFailedException"]
            ResultPath  = "$.error"
            Next        = "LeaseNotHeld"
          },
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureLease"
          }
        ]
      }

      RecordFailureLease = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "ValidateInput"
          "error"        = { "Cause" = "The state lease could not be confirmed" }
          "release"      = true
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      ValidateInput = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:getItem"
        Parameters = {
          TableName = var.application_catalog_table_name
          Key = {
            application_id = { "S.$" = "$.template_id" }
            version        = { S = "latest" }
          }
        }
        ResultPath = "$.catalogData"
        Next       = "UpdateStatusValidating"
        Retry = [
          {
            ErrorEquals     = ["States.TaskFailed"]
            IntervalSeconds = 2
            MaxAttempts     = 3
            BackoffRate     = 2.0
          }
        ]
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureValidateInput"
          }
        ]
      }

      UpdateStatusValidating = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, status_history = list_append(if_not_exists(status_history, :empty), :entry)"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "validating" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "validating" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { S = "Pipeline validation started" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "PackageTemplate"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureValidateInput"
          }
        ]
      }

      RecordFailureValidateInput = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "ValidateInput"
          "error"        = { "Cause" = "Template validation failed" }
          "release"      = true
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      # Stage 2: PackageTemplate
      PackageTemplate = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, status_history = list_append(if_not_exists(status_history, :empty), :entry)"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "packaging" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "packaging" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { S = "Packaging template" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "StartBuild"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailurePackageTemplate"
          }
        ]
      }

      RecordFailurePackageTemplate = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "PackageTemplate"
          "error"        = { "Cause" = "Template packaging failed" }
          "release"      = true
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      # Stage 3: StartBuild — set status based on action
      StartBuild = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.action"
            StringEquals = "destroy"
            Next         = "RecordStatusDestroying"
          }
        ]
        Default = "RecordStatusDeploying"
      }

      RecordStatusDeploying = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, status_history = list_append(if_not_exists(status_history, :empty), :entry)"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "deploying" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "deploying" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { S = "Starting infrastructure deployment" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "NormalizeBuildInput"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureBeforeBuild"
          }
        ]
      }

      RecordStatusDestroying = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, status_history = list_append(if_not_exists(status_history, :empty), :entry)"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "destroying" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "destroying" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { S = "Destroying infrastructure" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "NormalizeBuildInput"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureBeforeBuild"
          }
        ]
      }

      # Normalize input: ensure codecommit_repo/branch and s3_bucket/key keys
      # always exist (empty if not provided) so InvokeCodeBuild JSONPath
      # lookups don't fail for S3-only or CodeCommit-only deployments.
      # JsonMerge with false: input values (right side) override defaults (left side).
      NormalizeBuildInput = {
        Type = "Pass"
        Parameters = {
          "result.$" = "States.JsonMerge(States.StringToJson('{\"s3_bucket\":\"\",\"s3_key\":\"\",\"codecommit_repo\":\"\",\"codecommit_branch\":\"\",\"codecommit_commit\":\"\",\"s3_sha256\":\"\",\"state_expected\":\"\"}'), $, false)"
        }
        OutputPath = "$.result"
        Next       = "SelectBuild"
      }

      # Which project, and so which role, runs this template. The template id was looked up in the
      # catalog above; the buildspec checks it again before it runs a tool.
      SelectBuild = {
        Type = "Choice"
        Choices = concat(
          [for build, template in local.isolated_builds : {
            And = [
              { Variable = "$.template_id", StringEquals = template },
              { Variable = "$.codecommit_repo", StringEquals = "" },
              { Not = { Variable = "$.s3_sha256", StringEquals = "" } },
            ]
            Next = "Use${title(build)}Build"
          }],
          [for build, template in local.isolated_builds : {
            Variable     = "$.template_id"
            StringEquals = template
            Next         = "RefuseBuildSource"
          }],
          # Always false. A Choice needs at least one rule when no build is isolated.
          length(local.isolated_builds) > 0 ? [] : [{ Variable = "$.template_id", StringEquals = "", Next = "RefuseBuildSource" }],
        )
        Default = "UseSharedBuild"
      }

      RefuseBuildSource = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "StartBuild"
          "error"        = { "Cause" = "This template is built only from the bundle the platform packaged. No build was started." }
          "release"      = true # no build exists, so whoever holds the deployment may let go of it
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      # Checked again right before the build: since ConfirmLease, an operator may have released
      # the lease or another run taken it (a stale or redriven execution). Every way into
      # InvokeCodeBuild goes through here. Redriving an execution that stopped inside
      # InvokeCodeBuild itself does not, so never redrive one (docs/secure-teardown-runbook.md).
      RecheckLease = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('STATE#{}', $.state_lock_key)" }
            sk = { S = "LOCK" }
          }
          UpdateExpression    = "SET holder_execution_arn = :execution"
          ConditionExpression = "holder_token = :token"
          ExpressionAttributeValues = {
            ":token"     = { "S.$" = "$.state_lock_token" }
            ":execution" = { "S.$" = "$$.Execution.Id" }
          }
        }
        ResultPath = null
        Next       = "InvokeCodeBuild"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureBeforeBuild"
          }
        ]
      }

      InvokeCodeBuild = {
        Type     = "Task"
        Resource = "arn:aws:states:::codebuild:startBuild"
        Parameters = {
          "ProjectName.$" = "$.build.project"
          EnvironmentVariablesOverride = [
            { Name = "DEPLOYMENT_ID", "Value.$" = "$.deployment_id", Type = "PLAINTEXT" },
            { Name = "TEMPLATE_ID", "Value.$" = "$.template_id", Type = "PLAINTEXT" },
            { Name = "DEPLOYMENT_NAME", "Value.$" = "$.deployment_name", Type = "PLAINTEXT" },
            { Name = "IAC_TYPE", "Value.$" = "$.iac_type", Type = "PLAINTEXT" },
            { Name = "AWS_TARGET_REGION", "Value.$" = "$.aws_region", Type = "PLAINTEXT" },
            { Name = "STATE_BUCKET", Value = var.state_backend_bucket_name, Type = "PLAINTEXT" },
            { Name = "ARCHIVE_BUCKET", "Value.$" = "$.s3_bucket", Type = "PLAINTEXT" },
            { Name = "ARCHIVE_KEY", "Value.$" = "$.s3_key", Type = "PLAINTEXT" },
            # SHA-256 of the bundle the server packaged. The buildspec refuses any other bytes.
            { Name = "ARCHIVE_SHA256", "Value.$" = "$.s3_sha256", Type = "PLAINTEXT" },
            { Name = "CODECOMMIT_REPO", "Value.$" = "$.codecommit_repo", Type = "PLAINTEXT" },
            { Name = "CODECOMMIT_BRANCH", "Value.$" = "$.codecommit_branch", Type = "PLAINTEXT" },
            # The approved immutable commit. The buildspec builds exactly this SHA and
            # fails closed when it is empty, malformed or unfetchable.
            { Name = "CODECOMMIT_COMMIT", "Value.$" = "$.codecommit_commit", Type = "PLAINTEXT" },
            { Name = "DEPLOYMENTS_TABLE", Value = var.deployments_table_name, Type = "PLAINTEXT" },
            { Name = "USE_CASE_ID", "Value.$" = "$.parameters.USE_CASE_ID", Type = "PLAINTEXT" },
            { Name = "FRAMEWORK", "Value.$" = "$.parameters.FRAMEWORK", Type = "PLAINTEXT" },
            { Name = "DEPLOYMENT_PATTERN", "Value.$" = "$.parameters.DEPLOYMENT_PATTERN", Type = "PLAINTEXT" },
            { Name = "ENABLE_TRACING", "Value.$" = "$.parameters.ENABLE_TRACING", Type = "PLAINTEXT" },
            { Name = "LANGFUSE_HOST", "Value.$" = "$.parameters.LANGFUSE_HOST", Type = "PLAINTEXT" },
            { Name = "LANGFUSE_SECRET_NAME", "Value.$" = "$.parameters.LANGFUSE_SECRET_NAME", Type = "PLAINTEXT" },
            { Name = "GUARDRAIL_ID", "Value.$" = "$.parameters.GUARDRAIL_ID", Type = "PLAINTEXT" },
            { Name = "GUARDRAIL_VERSION", "Value.$" = "$.parameters.GUARDRAIL_VERSION", Type = "PLAINTEXT" },
            { Name = "SUBMISSION_ID", "Value.$" = "$.parameters.SUBMISSION_ID", Type = "PLAINTEXT" },
            { Name = "APP_FACTORY_TABLE_NAME", "Value.$" = "$.parameters.APP_FACTORY_TABLE_NAME", Type = "PLAINTEXT" },
            { Name = "ENABLE_AGENTCORE_OBSERVABILITY", "Value.$" = "$.parameters.ENABLE_AGENTCORE_OBSERVABILITY", Type = "PLAINTEXT" },
            { Name = "ENABLE_XRAY_TRANSACTION_SEARCH", "Value.$" = "$.parameters.ENABLE_XRAY_TRANSACTION_SEARCH", Type = "PLAINTEXT" },
            { Name = "CREATE_FLEET_DASHBOARD", "Value.$" = "$.parameters.CREATE_FLEET_DASHBOARD", Type = "PLAINTEXT" },
            { Name = "LLM_GATEWAY_BASE_URL", "Value.$" = "$.parameters.LLM_GATEWAY_BASE_URL", Type = "PLAINTEXT" },
            { Name = "LLM_GATEWAY_API_KEY_SECRET_ARN", "Value.$" = "$.parameters.LLM_GATEWAY_API_KEY_SECRET_ARN", Type = "PLAINTEXT" },
            # "true" when the platform knows this deployment exists: no build may then start from
            # an empty state and create it a second time.
            { Name = "STATE_EXPECTED", "Value.$" = "$.state_expected", Type = "PLAINTEXT" },
            { Name = "ACTION", "Value.$" = "$.action", Type = "PLAINTEXT" }
          ]
        }
        ResultPath = "$.buildResult"
        Next       = "StoreBuildId"
        Catch = [
          {
            ErrorEquals = ["CodeBuild.AccountLimitExceededException", "CodeBuild.InvalidInputException", "CodeBuild.ResourceNotFoundException"]
            ResultPath  = "$.error"
            Next        = "RecordFailureBeforeBuild"
          },
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureStartBuild"
          }
        ]
      }

      # Store build_id in DynamoDB so logs endpoint can retrieve them
      StoreBuildId = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression    = "SET build_id = :bid, updated_at = :ts"
          ConditionExpression = "lifecycle_token = :token"
          ExpressionAttributeValues = {
            ":token" = { "S.$" = "$.state_lock_token" }
            ":bid"   = { "S.$" = "$.buildResult.Build.Id" }
            ":ts"    = { "S.$" = "$$.State.EnteredTime" }
          }
        }
        ResultPath = null
        Next       = "StoreLeaseBuild"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = null
            Next        = "StoreLeaseBuild"
          }
        ]
      }

      # For the operator who has to tell whether a run whose lease is still held has ended.
      StoreLeaseBuild = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('STATE#{}', $.state_lock_key)" }
            sk = { S = "LOCK" }
          }
          UpdateExpression    = "SET holder_build_id = :build"
          ConditionExpression = "holder_token = :token"
          ExpressionAttributeValues = {
            ":token" = { "S.$" = "$.state_lock_token" }
            ":build" = { "S.$" = "$.buildResult.Build.Id" }
          }
        }
        ResultPath = null
        Next       = "MonitorBuild"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = null
            Next        = "MonitorBuild"
          }
        ]
      }

      RecordFailureStartBuild = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "StartBuild"
          "error"        = { "Cause" = "CodeBuild start failed" }
          "release"      = false
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      RecordFailureBeforeBuild = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "StartBuild"
          "error"        = { "Cause" = "CodeBuild did not start" }
          "release"      = true
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      # Stage 4: MonitorBuild (wait-loop)
      MonitorBuild = {
        Type    = "Wait"
        Seconds = 30
        Next    = "CheckBuildStatus"
      }

      CheckBuildStatus = {
        Type     = "Task"
        Resource = "arn:aws:states:::aws-sdk:codebuild:batchGetBuilds"
        Parameters = {
          "Ids.$" = "States.Array($.buildResult.Build.Id)"
        }
        ResultPath = "$.buildStatus"
        Next       = "EvaluateBuildStatus"
        Retry = [
          {
            ErrorEquals     = ["States.TaskFailed"]
            IntervalSeconds = 5
            MaxAttempts     = 3
            BackoffRate     = 2.0
          }
        ]
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureBuildUnknown"
          }
        ]
      }

      EvaluateBuildStatus = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.buildStatus.Builds[0].BuildStatus"
            StringEquals = "SUCCEEDED"
            Next         = "CaptureOutputs"
          },
          {
            Variable     = "$.buildStatus.Builds[0].BuildStatus"
            StringEquals = "FAILED"
            Next         = "RecordFailureMonitorBuild"
          },
          {
            Variable     = "$.buildStatus.Builds[0].BuildStatus"
            StringEquals = "FAULT"
            Next         = "RecordFailureBuildUnknown"
          },
          {
            Variable     = "$.buildStatus.Builds[0].BuildStatus"
            StringEquals = "TIMED_OUT"
            Next         = "RecordFailureBuildUnknown"
          },
          {
            Variable     = "$.buildStatus.Builds[0].BuildStatus"
            StringEquals = "STOPPED"
            Next         = "RecordFailureBuildUnknown"
          }
        ]
        Default = "MonitorBuild"
      }

      RecordFailureMonitorBuild = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "MonitorBuild"
          "error"        = { "Cause" = "CodeBuild execution failed" }
          "release"      = true
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      # A killed or unreadable build may have left cloud operations running: the lease stays.
      RecordFailureBuildUnknown = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "MonitorBuild"
          "error"        = { "Cause" = "The CodeBuild outcome is unknown" }
          "release"      = false
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      # Stage 5: CaptureOutputs
      CaptureOutputs = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, status_history = list_append(if_not_exists(status_history, :empty), :entry)"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "verifying" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "verifying" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { S = "Verifying deployment outputs" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "FindOutputs"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureCaptureOutputs"
          }
        ]
      }

      # The build cannot write the deployments table. It uploads its outputs and exports the
      # version id it wrote, and this role stores them on this deployment's record and no other.
      FindOutputs = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.action"
            StringEquals = "destroy"
            Next         = "RecordSuccess"
          },
          {
            And = [
              { Variable = "$.buildStatus.Builds[0].ExportedEnvironmentVariables[0].Value", IsPresent = true },
              { Not = { Variable = "$.buildStatus.Builds[0].ExportedEnvironmentVariables[0].Value", StringEquals = "" } },
            ]
            Next = "ReadOutputArtifact"
          }
        ]
        Default = "RecordFailureCaptureOutputs"
      }

      ReadOutputArtifact = {
        Type     = "Task"
        Resource = "arn:aws:states:::aws-sdk:s3:getObject"
        Parameters = {
          Bucket        = var.state_backend_bucket_name
          "Key.$"       = "States.Format('{}{}/outputs.ddb.json', $.build.output_prefix, $.deployment_id)"
          "VersionId.$" = "$.buildStatus.Builds[0].ExportedEnvironmentVariables[0].Value"
        }
        ResultSelector = { "Body.$" = "$.Body" }
        ResultPath     = "$.outputArtifact"
        Next           = "StoreBuildOutputs"
        Retry = [
          {
            ErrorEquals     = ["States.TaskFailed"]
            IntervalSeconds = 5
            MaxAttempts     = 3
            BackoffRate     = 2.0
          }
        ]
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureCaptureOutputs"
          }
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
          # Like every record write: a run that no longer owns the record stores nothing.
          ConditionExpression = "lifecycle_token = :token"
          ExpressionAttributeValues = {
            ":o"     = { "M.$" = "States.StringToJson($.outputArtifact.Body)" }
            ":token" = { "S.$" = "$.state_lock_token" }
          }
        }
        ResultPath = null
        Next       = "RecordSuccess"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureCaptureOutputs"
          }
        ]
      }

      RecordFailureCaptureOutputs = {
        Type = "Pass"
        Parameters = {
          "failed_stage" = "CaptureOutputs"
          "error"        = { "Cause" = "Failed to capture deployment outputs" }
          "release"      = true
        }
        ResultPath = "$.failureInfo"
        Next       = "RecordFailureWrite"
      }

      # Stage 6: RecordSuccess — branch on action type
      RecordSuccess = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.action"
            StringEquals = "destroy"
            Next         = "RecordSuccessDestroy"
          }
        ]
        Default = "RecordSuccessDeploy"
      }

      RecordSuccessDeploy = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, status_history = list_append(if_not_exists(status_history, :empty), :entry) REMOVE destroy_confirmed_at"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "deployed" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "deployed" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { S = "Deployment completed successfully" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "ReleaseLease"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureCaptureOutputs"
          }
        ]
      }

      RecordSuccessDestroy = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, status_history = list_append(if_not_exists(status_history, :empty), :entry), destroy_confirmed_at = :ts"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "destroyed" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "destroyed" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { S = "Destroy completed successfully" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "ReleaseLease"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = "$.error"
            Next        = "RecordFailureCaptureOutputs"
          }
        ]
      }

      ReleaseLease = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('STATE#{}', $.state_lock_key)" }
            sk = { S = "LOCK" }
          }
          UpdateExpression    = "REMOVE holder_token, holder_deployment_id, holder_action, holder_execution_name, holder_state_machine_arn, holder_execution_arn, holder_build_id, acquired_at"
          ConditionExpression = "holder_token = :token"
          ExpressionAttributeValues = {
            ":token" = { "S.$" = "$.state_lock_token" }
          }
        }
        ResultPath = null
        End        = true
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = null
            Next        = "LeaseStillHeld"
          }
        ]
      }

      # The work is recorded; only the release failed. An operator releases it.
      LeaseStillHeld = {
        Type = "Succeed"
      }

      # Error Path: RecordFailure -> FailState
      RecordFailureWrite = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('DEPLOY#{}', $.deployment_id)" }
            sk = { S = "META" }
          }
          UpdateExpression         = "SET #status = :status, updated_at = :ts, error_message = :err, failed_stage = :stage, status_history = list_append(if_not_exists(status_history, :empty), :entry) REMOVE destroy_confirmed_at"
          ConditionExpression      = "lifecycle_token = :token"
          ExpressionAttributeNames = { "#status" = "status" }
          ExpressionAttributeValues = {
            ":token"  = { "S.$" = "$.state_lock_token" }
            ":status" = { S = "failed" }
            ":ts"     = { "S.$" = "$$.State.EnteredTime" }
            ":err"    = { "S.$" = "$.failureInfo.error.Cause" }
            ":stage"  = { "S.$" = "$.failureInfo.failed_stage" }
            ":entry"  = { "L" = [{ "M" = { "status" = { S = "failed" }, "timestamp" = { "S.$" = "$$.State.EnteredTime" }, "message" = { "S.$" = "States.Format('Failed at stage: {}', $.failureInfo.failed_stage)" } } }] }
            ":empty"  = { L = [] }
          }
        }
        ResultPath = null
        Next       = "ReleaseDecision"
        Retry = [
          {
            ErrorEquals     = ["States.TaskFailed"]
            IntervalSeconds = 2
            MaxAttempts     = 3
            BackoffRate     = 2.0
          }
        ]
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = null
            Next        = "ReleaseDecision"
          }
        ]
      }

      ReleaseDecision = {
        Type = "Choice"
        Choices = [
          {
            Variable      = "$.failureInfo.release"
            BooleanEquals = true
            Next          = "ReleaseLeaseAfterFailure"
          }
        ]
        Default = "FailState"
      }

      ReleaseLeaseAfterFailure = {
        Type     = "Task"
        Resource = "arn:aws:states:::dynamodb:updateItem"
        Parameters = {
          TableName = var.deployments_table_name
          Key = {
            pk = { "S.$" = "States.Format('STATE#{}', $.state_lock_key)" }
            sk = { S = "LOCK" }
          }
          UpdateExpression    = "REMOVE holder_token, holder_deployment_id, holder_action, holder_execution_name, holder_state_machine_arn, holder_execution_arn, holder_build_id, acquired_at"
          ConditionExpression = "holder_token = :token"
          ExpressionAttributeValues = {
            ":token" = { "S.$" = "$.state_lock_token" }
          }
        }
        ResultPath = null
        Next       = "FailState"
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            ResultPath  = null
            Next        = "FailState"
          }
        ]
      }

      FailState = {
        Type  = "Fail"
        Cause = "Deployment pipeline failed"
        Error = "DeploymentPipelineError"
      }
      }, {
      for build, project in local.projects : "Use${title(build)}Build" => {
        Type       = "Pass"
        Result     = { project = project.name, output_prefix = local.output_prefixes[build] }
        ResultPath = "$.build"
        Next       = "RecheckLease"
      }
    })
  })

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.step_functions.arn}:*"
    include_execution_data = true
    level                  = "ALL"
  }

  tags = merge(var.tags, {
    Name = "${var.name_prefix}-deployment"
  })
}

# ============================================================================
# Data Sources
# ============================================================================

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}