# Secure T07: what the gateway config renders for the mandatory guardrail. Offline (mock
# providers, plan only): `terraform init -backend=false && terraform test` in modules/litellm.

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
}
mock_provider "random" {}
mock_provider "null" {}

# Computed attributes the rendered config and task definition read, known at plan time.
override_resource {
  target          = aws_elasticache_replication_group.redis
  override_during = plan
  values          = { primary_endpoint_address = "redis.test.internal" }
}
override_resource {
  target          = aws_rds_cluster.postgres
  override_during = plan
  values          = { endpoint = "pg.test.internal" }
}
override_resource {
  target          = random_password.postgres_password
  override_during = plan
  values          = { result = "test-only" }
}
override_resource {
  target          = aws_ecr_repository.litellm
  override_during = plan
  values          = { repository_url = "111122223333.dkr.ecr.us-east-1.amazonaws.com/gw-test-litellm" }
}
override_resource {
  target          = aws_secretsmanager_secret.litellm
  override_during = plan
  values          = { arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:gw-test-AbCdEf" }
}
override_resource {
  target          = aws_iam_role.ecs_execution_role
  override_during = plan
  values          = { arn = "arn:aws:iam::111122223333:role/gw-test-ecs-execution" }
}
override_resource {
  target          = aws_iam_role.ecs_task_role
  override_during = plan
  values          = { arn = "arn:aws:iam::111122223333:role/gw-test-ecs-task" }
}

variables {
  name                  = "gw-test"
  project_name          = "gw"
  environment           = "test"
  vpc_id                = "vpc-0123456789abcdef0"
  private_subnet_ids    = ["subnet-1", "subnet-2"]
  public_subnet_ids     = ["subnet-3", "subnet-4"]
  enabled_models        = ["us.amazon.nova-pro-v1:0"]
  litellm_version       = "v1.106.6"
  master_key_secret_arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:gw-master-AbCdEf"
  # A release of the current sources. The committed record may hold no digest yet.
  overlay_release = { repository = "ck-secure-litellm-overlay", source_tag = "v1.106.6-ck-50723036cb13", digest = "sha256:1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a" }
}

run "binds_numeric_version_default_on_pre_and_post_call" {
  command = plan
  variables {
    attach_guardrail_id         = "gr0abc123"
    attach_guardrail_version    = "3"
    guardrail_binding_revision  = 7
    require_mandatory_guardrail = true
  }
  assert {
    condition     = length(yamldecode(aws_ssm_parameter.config.value).guardrails) == 1
    error_message = "exactly one top-level guardrail"
  }
  assert {
    condition = (
      yamldecode(aws_ssm_parameter.config.value).guardrails[0].litellm_params.guardrail == "ck_secure_guardrails.CKSecureBedrockGuardrail" &&
      yamldecode(aws_ssm_parameter.config.value).guardrails[0].litellm_params.default_on == true &&
      yamldecode(aws_ssm_parameter.config.value).guardrails[0].litellm_params.guardrailVersion == "3" &&
      yamldecode(aws_ssm_parameter.config.value).guardrails[0].litellm_params.ck_binding_revision == 7 &&
      yamldecode(aws_ssm_parameter.config.value).guardrails[0].litellm_params.ck_mode == "enforce"
    )
    error_message = "mandatory guardrail params"
  }
  assert {
    condition     = toset(yamldecode(aws_ssm_parameter.config.value).guardrails[0].litellm_params.mode) == toset(["pre_call", "post_call"])
    error_message = "pre_call (blocks before the model) and post_call"
  }
  assert {
    condition     = !contains(keys(yamldecode(aws_ssm_parameter.config.value).litellm_settings), "guardrails")
    error_message = "no legacy litellm_settings.guardrails block (v1.106.6 crashes on it)"
  }
  assert {
    condition     = yamldecode(aws_ssm_parameter.config.value).litellm_settings.cache_params.namespace == "ck-gr:gr0abc123:v3:r7"
    error_message = "cache partitioned by binding"
  }
  assert {
    condition     = strcontains(jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].command[0], "ck_secure_guardrails.py --startup")
    error_message = "startup check before the proxy"
  }
  assert {
    condition     = strcontains(jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].healthCheck.command[1], "--ready")
    error_message = "readiness requires the loaded binding"
  }
  assert {
    condition     = strcontains(jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].image, "@sha256:")
    error_message = "the released overlay image, by digest"
  }
}

# Reviews R3 and F6: ECS runs the released digest. The per-gateway repository, where anybody
# with ECR rights could push under the predictable tag, is not what the task runs.
run "ecs_runs_the_released_digest_and_no_tag" {
  command = plan
  assert {
    condition     = jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].image == "111122223333.dkr.ecr.us-east-1.amazonaws.com/ck-secure-litellm-overlay@sha256:1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"
    error_message = "the released digest, in the release repository"
  }
  assert {
    condition     = null_resource.released_image.triggers.image == jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].image
    error_message = "the confirmed image is the one that runs"
  }
}

run "an_unreleased_image_is_refused" {
  command = plan
  variables {
    overlay_release = { repository = "ck-secure-litellm-overlay", source_tag = "v1.106.6-ck-50723036cb13", digest = "" }
  }
  expect_failures = [null_resource.released_image]
}

run "a_tag_instead_of_a_digest_is_refused" {
  command = plan
  variables {
    overlay_release = { repository = "ck-secure-litellm-overlay", source_tag = "v1.106.6-ck-50723036cb13", digest = "v1.106.6-ck-50723036cb13" }
  }
  expect_failures = [null_resource.released_image]
}

run "an_image_released_from_other_sources_is_refused" {
  command = plan
  variables {
    overlay_release = { repository = "ck-secure-litellm-overlay", source_tag = "v1.106.6-ck-000000000000", digest = "sha256:1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a" }
  }
  expect_failures = [null_resource.released_image]
}

run "a_release_without_a_reviewed_digest_is_refused" {
  command = plan
  variables {
    litellm_version = "v1.106.5"
  }
  expect_failures = [null_resource.released_image]
}

run "draft_is_refused" {
  command = plan
  variables {
    attach_guardrail_id      = "gr0abc123"
    attach_guardrail_version = "DRAFT"
  }
  expect_failures = [aws_ssm_parameter.config]
}

run "required_but_missing_is_refused" {
  command = plan
  variables {
    require_mandatory_guardrail = true
  }
  expect_failures = [aws_ssm_parameter.config]
}

run "no_guardrail_renders_none_and_no_startup_check" {
  command = plan
  assert {
    condition     = length(yamldecode(aws_ssm_parameter.config.value).guardrails) == 0
    error_message = "no guardrail"
  }
  assert {
    condition     = !strcontains(jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].command[0], "--startup")
    error_message = "no startup check without a guardrail"
  }
}
