# What other builds and workloads of the account can see or reach of a foundation. Offline (mock
# providers, plan only). test_template_isolation.py runs it on a copy of the Langfuse module whose
# ecr.tf is replaced: the image digests are only known after an apply.

mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-1", name = "us-east-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_vpc" {
    defaults = { cidr_block = "10.0.0.0/16" }
  }
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1b", "us-east-1c"] }
  }
}
mock_provider "random" {}
mock_provider "null" {}
mock_provider "time" {}
mock_provider "archive" {}

# Values only AWS knows, made up so that the plan can show the documents that use them.
override_resource {
  target          = random_string.langfuse_secret_key_suffix
  override_during = plan
  values          = { result = "projectkeyprojectkey" }
}
override_resource {
  target          = random_string.langfuse_public_key_suffix
  override_during = plan
  values          = { result = "publickey" }
}
override_resource {
  target          = aws_cognito_user_pool_client.langfuse
  override_during = plan
  values          = { id = "client-id", client_secret = "client-secret-value" }
}
override_resource {
  target          = aws_secretsmanager_secret.langfuse
  override_during = plan
  values          = { arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fdn-test-langfuse-secrets-AbCdEf" }
}
override_resource {
  target          = aws_secretsmanager_secret.langfuse_init
  override_during = plan
  values          = { id = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fdn-test-langfuse-init-AbCdEf", arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fdn-test-langfuse-init-AbCdEf" }
}
override_resource {
  target          = aws_rds_cluster.postgres
  override_during = plan
  values          = { endpoint = "pg.test.internal" }
}
override_resource {
  target          = aws_elasticache_replication_group.redis
  override_during = plan
  values          = { primary_endpoint_address = "redis.test.internal" }
}
override_resource {
  target          = aws_cloudfront_distribution.langfuse
  override_during = plan
  values          = { domain_name = "d111.cloudfront.net" }
}
override_resource {
  target          = aws_s3_bucket.langfuse
  override_during = plan
  values          = { id = "fdn-test-langfuse", bucket = "fdn-test-langfuse", arn = "arn:aws:s3:::fdn-test-langfuse" }
}
override_resource {
  target          = aws_iam_role.ecs_task_role
  override_during = plan
  values          = { arn = "arn:aws:iam::111122223333:role/ck-build/foundation/fdn-test-langfuse-ecs-task-role" }
}
override_resource {
  target          = aws_iam_role.ecs_execution_role
  override_during = plan
  values          = { arn = "arn:aws:iam::111122223333:role/ck-build/foundation/fdn-test-langfuse-ecs-execution-role" }
}
override_resource {
  target          = aws_security_group.ecs_tasks
  override_during = plan
  values          = { id = "sg-tasks" }
}
override_resource {
  target          = aws_efs_file_system.clickhouse
  override_during = plan
  values          = { id = "fs-1", arn = "arn:aws:elasticfilesystem:us-east-1:111122223333:file-system/fs-1" }
}

variables {
  name                        = "fdn-test-langfuse"
  project_name                = "fdn-test"
  environment                 = "dev"
  vpc_id                      = "vpc-0123456789abcdef0"
  private_subnet_ids          = ["subnet-1", "subnet-2"]
  public_subnet_ids           = ["subnet-3", "subnet-4"]
  langfuse_init_user_email    = "admin@example.com"
  langfuse_init_user_password = "admin-password-value"
  cognito_user_pool_id        = "us-east-1_OTHER"
  cognito_region              = "us-east-1"
  fsi_app_signing_secret      = "signing-key-value"
  ava_ui_login_url            = "https://ava.example.com/"
}

# IAM has no resource for ecs:DescribeTaskDefinition: a build of any template reads what is written
# into a task definition.
run "a_task_definition_holds_no_secret_value" {
  command = plan

  assert {
    condition = alltrue(flatten([for definition in [aws_ecs_task_definition.langfuse, aws_ecs_task_definition.langfuse_worker, aws_ecs_task_definition.clickhouse] : [
      for value in ["admin-password-value", "projectkeyprojectkey", "client-secret-value", "signing-key-value"] : !strcontains(nonsensitive(definition.container_definitions), value)
    ]]))
    error_message = "a secret value is in the environment of a task definition"
  }
  assert {
    condition = alltrue([for definition in [aws_ecs_task_definition.langfuse, aws_ecs_task_definition.langfuse_worker] : alltrue([
      for name in ["LANGFUSE_INIT_USER_PASSWORD", "LANGFUSE_INIT_PROJECT_SECRET_KEY"] : contains([for s in jsondecode(nonsensitive(definition.container_definitions))[0].secrets : s.name], name)
    ])])
    error_message = "the containers no longer get their first user and project"
  }
}

run "only_the_clickhouse_task_reaches_the_trace_files" {
  command = plan

  assert {
    condition     = length(aws_security_group.efs.ingress) == 1 && alltrue([for rule in aws_security_group.efs.ingress : length(coalesce(rule.cidr_blocks, [])) == 0 && rule.security_groups == toset(["sg-tasks"])])
    error_message = "the file system accepts more than the task's security group"
  }
  assert {
    condition     = one(one(aws_ecs_task_definition.clickhouse.volume).efs_volume_configuration).transit_encryption == "ENABLED" && one(one(one(aws_ecs_task_definition.clickhouse.volume).efs_volume_configuration).authorization_config).iam == "ENABLED"
    error_message = "ClickHouse mounts without its role"
  }
}

run "the_file_system_answers_one_role" {
  command = plan

  assert {
    condition     = [for s in jsondecode(aws_efs_file_system_policy.clickhouse.policy).Statement : s.Principal.AWS if s.Effect == "Allow"] == ["arn:aws:iam::111122223333:role/ck-build/foundation/fdn-test-langfuse-ecs-task-role"]
    error_message = "somebody else than the task role may mount the file system"
  }
}

run "without_single_sign_on_there_is_no_client_secret" {
  command = plan
  variables {
    cognito_user_pool_id = ""
  }

  assert {
    condition     = !contains([for s in jsondecode(nonsensitive(aws_ecs_task_definition.langfuse_worker.container_definitions))[0].secrets : s.name], "AUTH_CUSTOM_CLIENT_SECRET")
    error_message = "a client secret is asked for that does not exist"
  }
}
