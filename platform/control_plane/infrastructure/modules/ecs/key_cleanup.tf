# ============================================================================
# Scheduled gateway-key cleanup
# ============================================================================
# Every 15 minutes a short Fargate task runs `python -m cli.gateway_key_cleanup`
# (docs/llm-gateway-key-ownership.md). It has its own role: the backend's role, builds
# and HTTP callers get nothing from this file.
#
# NOT PROVEN AGAINST LIVE IAM: the policy below was checked by `terraform validate` and by
# tests that read this file. Confirm the DynamoDB attribute conditions on the first run
# (runbook, "Check the cleanup task").

locals {
  key_cleanup_name = "${var.name_prefix}-key-cleanup"

  key_cleanup_partition = data.aws_partition.current.partition
  key_cleanup_scope     = "${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}"
  key_cleanup_secrets   = "arn:${local.key_cleanup_partition}:secretsmanager:${local.key_cleanup_scope}:secret"

  # IAM sees a row's partition key but not its sort key, so it cannot tell a key row from the
  # deployment record beside it. The attribute names do: this must equal
  # `services.gateway_key_ledger.ATTRIBUTES`, and none of them is a deployment record's field.
  # `status_history` is the one field of the record the task adds to.
  key_cleanup_attributes = [
    "key_state", "key_reason", "key_use_case", "key_framework", "key_region", "key_secret_name",
    "key_gateway_id", "key_gateway_endpoint", "key_state_machine_arn", "key_opened_at", "key_attempts",
    "key_next_attempt_at", "key_lease", "key_lease_until", "key_outcome", "key_code", "key_finished_at",
    "key_events", "key_audited",
  ]
}

data "aws_partition" "current" {}

resource "aws_cloudwatch_log_group" "key_cleanup" {
  name              = "/ecs/${local.key_cleanup_name}"
  retention_in_days = 90
  tags              = var.tags
}

# ---------------------------------------------------------------- task role

resource "aws_iam_role" "key_cleanup" {
  name = "${local.key_cleanup_name}-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:${local.key_cleanup_partition}:ecs:${local.key_cleanup_scope}:*" }
      }
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "key_cleanup" {
  name = "gateway-key-cleanup"
  role = aws_iam_role.key_cleanup.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # A Scan cannot be limited to some rows by IAM. This role can therefore READ every row
        # of this one table, including deployment parameters. Those hold secret references,
        # never secret values.
        Sid      = "ReadDeployments"
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:GetItem"]
        Resource = var.deployments_table_arn
      },
      {
        # UpdateItem only: no PutItem, which could replace a deployment record, and no DeleteItem.
        # The `Null` conditions matter: ForAllValues is true when a key is absent.
        Sid      = "WriteKeyRows"
        Effect   = "Allow"
        Action   = "dynamodb:UpdateItem"
        Resource = var.deployments_table_arn
        Condition = {
          "ForAllValues:StringLike" = { "dynamodb:LeadingKeys" = ["DEPLOY#*"] }
          "ForAllValues:StringEquals" = {
            "dynamodb:Attributes" = concat(["pk", "sk", "status_history"], local.key_cleanup_attributes)
          }
          Null                 = { "dynamodb:LeadingKeys" = "false", "dynamodb:Attributes" = "false" }
          StringEqualsIfExists = { "dynamodb:ReturnValues" = ["NONE", "UPDATED_OLD", "UPDATED_NEW"] }
        }
      },
      {
        # Names and tags only. No tag condition: a key without this platform's tags must be seen
        # to be left alone, and a denial would look like an outage.
        Sid      = "DescribeGatewayKeys"
        Effect   = "Allow"
        Action   = "secretsmanager:DescribeSecret"
        Resource = "${local.key_cleanup_secrets}:llm-gateway-foundry-*"
      },
      {
        Sid       = "ReadAndDeleteOwnGatewayKeys"
        Effect    = "Allow"
        Action    = ["secretsmanager:GetSecretValue", "secretsmanager:DeleteSecret"]
        Resource  = "${local.key_cleanup_secrets}:llm-gateway-foundry-*"
        Condition = { StringEquals = { "aws:ResourceTag/managed_by" = "ava-llm-gateway-provisioning" } }
      },
      {
        # Only a gateway's master key can revoke a key on it.
        Sid      = "ReadGatewayMasterKey"
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = "${local.key_cleanup_secrets}:ck-secure-input/deployment/llm-gateway/master_key/*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/ck-secure:managed-by" = "control-plane"
            "aws:ResourceTag/ck-secure:kind"       = "deployment/llm-gateway/master_key"
          }
        }
      },
      {
        # Gateways deployed before master keys were passed by reference.
        Sid       = "ReadLegacyGatewayMasterKey"
        Effect    = "Allow"
        Action    = "secretsmanager:GetSecretValue"
        Resource  = "${local.key_cleanup_secrets}:*-litellm-????-secrets-??????"
        Condition = { StringEquals = { "aws:ResourceTag/Module" = "llm-gateway" } }
      },
      {
        # Whether a deploy's pipeline ever started.
        Sid      = "AskStepFunctions"
        Effect   = "Allow"
        Action   = "states:DescribeExecution"
        Resource = "arn:${local.key_cleanup_partition}:states:${local.key_cleanup_scope}:execution:${var.name_prefix}-deployment:*"
      },
      {
        Sid      = "AppendGovernanceAudit"
        Effect   = "Allow"
        Action   = "dynamodb:PutItem"
        Resource = "arn:${local.key_cleanup_partition}:dynamodb:${local.key_cleanup_scope}:table/${var.name_prefix}-govern-audit"
      },
    ]
  })
}

# ---------------------------------------------------------------- task

resource "aws_security_group" "key_cleanup" {
  name_prefix = "${local.key_cleanup_name}-"
  description = "Gateway key cleanup task: no inbound traffic"
  vpc_id      = var.vpc_id

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "AWS APIs and the gateway, HTTPS only"
  }

  tags = merge(var.tags, { Name = "${local.key_cleanup_name}-sg" })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_ecs_task_definition" "key_cleanup" {
  family                   = local.key_cleanup_name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 1024
  execution_role_arn       = aws_iam_role.ecs_task_execution.arn
  task_role_arn            = aws_iam_role.key_cleanup.arn

  container_definitions = jsonencode([
    {
      name      = "key-cleanup"
      image     = var.container_image
      essential = true
      command   = ["python", "-m", "cli.gateway_key_cleanup"]

      environment = [
        { name = "ENVIRONMENT", value = var.environment },
        { name = "AWS_REGION", value = data.aws_region.current.name },
        { name = "AWS_DEFAULT_REGION", value = data.aws_region.current.name },
        { name = "DEPLOYMENTS_TABLE_NAME", value = var.deployments_table_name },
        { name = "GOVERN_AUDIT_TABLE_NAME", value = "${var.name_prefix}-govern-audit" },
      ]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.key_cleanup.name
          "awslogs-region"        = data.aws_region.current.name
          "awslogs-stream-prefix" = "sweep"
        }
      }
    }
  ])

  tags = var.tags
}

# ---------------------------------------------------------------- schedule

resource "aws_iam_role" "key_cleanup_schedule" {
  name = "${local.key_cleanup_name}-schedule-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id } }
    }]
  })

  tags = var.tags
}

resource "aws_iam_role_policy" "key_cleanup_schedule" {
  name = "run-key-cleanup"
  role = aws_iam_role.key_cleanup_schedule.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "ecs:RunTask"
        Resource  = "arn:${local.key_cleanup_partition}:ecs:${local.key_cleanup_scope}:task-definition/${local.key_cleanup_name}:*"
        Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.main.arn } }
      },
      {
        Effect    = "Allow"
        Action    = "iam:PassRole"
        Resource  = [aws_iam_role.key_cleanup.arn, aws_iam_role.ecs_task_execution.arn]
        Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } }
      },
    ]
  })
}

resource "aws_scheduler_schedule" "key_cleanup" {
  name                = local.key_cleanup_name
  description         = "Revokes LLM gateway keys that no deployment uses any more"
  schedule_expression = "rate(15 minutes)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.main.arn
    role_arn = aws_iam_role.key_cleanup_schedule.arn

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.key_cleanup.arn
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = var.public_subnet_ids
        security_groups  = [aws_security_group.key_cleanup.id]
        assign_public_ip = true
      }
    }

    # The next run is 15 minutes away, so a late one is worth nothing. Two that overlap are
    # safe: each key is claimed by one of them.
    retry_policy {
      maximum_event_age_in_seconds = 600
      maximum_retry_attempts       = 2
    }
  }
}

# ---------------------------------------------------------------- monitoring
# The task prints one JSON line per sweep. Like the other alarms of this stack, these have no
# action until an operator adds one.

resource "aws_cloudwatch_log_metric_filter" "key_cleanup_ok" {
  name           = "${local.key_cleanup_name}-ok"
  log_group_name = aws_cloudwatch_log_group.key_cleanup.name
  pattern        = "{ ($.event = \"gateway_key_cleanup\") && ($.ok IS TRUE) }"

  metric_transformation {
    name      = "SweepsCompleted"
    namespace = local.key_cleanup_name
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "key_cleanup_attention" {
  name           = "${local.key_cleanup_name}-attention"
  log_group_name = aws_cloudwatch_log_group.key_cleanup.name
  pattern        = "{ ($.event = \"gateway_key_cleanup\") && ($.attention = *) }"

  metric_transformation {
    name      = "KeysNeedingAttention"
    namespace = local.key_cleanup_name
    value     = "$.attention"
  }
}

# One alarm for every way the cleanup can stop: schedule off or denied, task not starting,
# crash, denied table, or rows that fail in every sweep.
resource "aws_cloudwatch_metric_alarm" "key_cleanup_stopped" {
  alarm_name          = "${local.key_cleanup_name}-stopped"
  alarm_description   = "No gateway key cleanup completed without errors for an hour. Keys of destroyed deployments may still work."
  namespace           = local.key_cleanup_name
  metric_name         = "SweepsCompleted"
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  treat_missing_data  = "breaching"
  alarm_actions       = []
  tags                = var.tags
}

resource "aws_cloudwatch_metric_alarm" "key_cleanup_attention" {
  alarm_name          = "${local.key_cleanup_name}-attention"
  alarm_description   = "A gateway key could not be revoked, or its state could not be proven. An operator must check it."
  namespace           = local.key_cleanup_name
  metric_name         = "KeysNeedingAttention"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  treat_missing_data  = "missing"
  alarm_actions       = []
  tags                = var.tags
}
