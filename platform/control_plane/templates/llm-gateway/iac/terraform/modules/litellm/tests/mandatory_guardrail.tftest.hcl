# Secure T07: what the gateway config renders for the mandatory guardrail. Offline (mock
# providers, plan only): `terraform init -backend=false && terraform test` in modules/litellm.

mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-1", name = "us-east-1" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_vpc" {
    defaults = { cidr_block = "10.0.0.0/16" }
  }
  mock_data "aws_subnet" {
    defaults = { vpc_id = "vpc-0123456789abcdef0", map_public_ip_on_launch = false }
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

override_resource {
  target          = aws_ssm_parameter.config
  override_during = plan
  values          = { arn = "arn:aws:ssm:us-east-1:111122223333:parameter/gw/test/litellm/config.yaml" }
}
override_resource {
  target          = aws_cloudwatch_log_group.litellm
  override_during = plan
  values          = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/ecs/gw-test/litellm" }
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
  overlay_release = { repository = "ck-secure-litellm-overlay", source_tag = "v1.106.6-ck-98b7852ea200", digest = "sha256:1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a" }
}

run "synthetic_coding_demo_limits_the_task_to_its_local_upstream" {
  command = plan
  variables {
    environment           = "coding-demo"
    enabled_models        = []
    synthetic_coding_demo = true
    litellm_desired_count = 1
  }
  assert {
    condition = {
      for route in yamldecode(aws_ssm_parameter.config.value).model_list :
      route.model_name => route.litellm_params.api_base
      } == {
      pilot-claude = "http://127.0.0.1:9000"
      pilot-codex  = "http://127.0.0.1:9000/v1"
    }
    error_message = "The coding-demo routes must use the local responder."
  }
  assert {
    condition     = length(jsondecode(aws_ecs_task_definition.litellm.container_definitions)) == 2
    error_message = "The coding-demo responder must share the LiteLLM task."
  }
  assert {
    condition     = !strcontains(aws_iam_role_policy.ecs_task_bedrock.policy, "bedrock:")
    error_message = "The synthetic gateway must have no Bedrock permissions."
  }
}

run "synthetic_coding_demo_refuses_existing_environment_configuration" {
  command = plan
  variables {
    environment           = "prod"
    enabled_models        = []
    synthetic_coding_demo = true
    litellm_desired_count = 1
  }
  expect_failures = [aws_ssm_parameter.config]
}

run "synthetic_coding_demo_refuses_a_real_model_list" {
  command = plan
  variables {
    environment           = "coding-demo"
    synthetic_coding_demo = true
    litellm_desired_count = 1
  }
  expect_failures = [aws_ssm_parameter.config]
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
    overlay_release = { repository = "ck-secure-litellm-overlay", source_tag = "v1.106.6-ck-98b7852ea200", digest = "" }
  }
  expect_failures = [null_resource.released_image]
}

run "a_tag_instead_of_a_digest_is_refused" {
  command = plan
  variables {
    overlay_release = { repository = "ck-secure-litellm-overlay", source_tag = "v1.106.6-ck-98b7852ea200", digest = "v1.106.6-ck-98b7852ea200" }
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

run "public_gateway_keeps_cloudfront_origin_verification" {
  command = plan
  assert {
    condition = (
      length(aws_cloudfront_distribution.litellm) == 1 &&
      !aws_lb.litellm.internal &&
      length(aws_lb_listener.http) == 1 &&
      length(aws_lb_listener_rule.http_origin_verify) == 1 &&
      length(aws_route53_record.private_gateway) == 0
    )
    error_message = "The default public path still uses CloudFront and the verified HTTP origin."
  }
}

run "private_gateway_has_separate_ops_and_inference_rules" {
  command = plan
  variables {
    private_ingress = {
      subnet_ids       = ["subnet-1", "subnet-2"]
      hostname         = "gateway.pilot.example.test"
      hosted_zone_id   = "Z0123456789EXAMPLE"
      hosted_zone_name = "pilot.example.test"
      certificate_arn  = "arn:aws:acm:us-east-1:111122223333:certificate/00000000-0000-0000-0000-000000000001"
      inference_cidrs  = ["10.21.0.0/24"]
      admin_cidrs      = ["10.22.0.0/24"]
      models = {
        pilot-chat = {
          profile_arn = "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.amazon.nova-pro-v1:0"
          model_arns  = ["arn:aws:bedrock:us-west-2::foundation-model/amazon.nova-pro-v1:0"]
        }
      }
    }
    attach_guardrail_id         = "gr0abc123"
    attach_guardrail_version    = "3"
    require_mandatory_guardrail = true
  }
  override_data {
    target = data.aws_route53_zone.private_gateway
    values = { name = "pilot.example.test.", zone_id = "Z0123456789EXAMPLE" }
  }
  override_data {
    target = data.aws_bedrock_inference_profile.private_models["pilot-chat"]
    values = {
      status                = "ACTIVE"
      inference_profile_arn = "arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.amazon.nova-pro-v1:0"
      models                = [{ model_arn = "arn:aws:bedrock:us-west-2::foundation-model/amazon.nova-pro-v1:0" }]
    }
  }
  assert {
    condition = (
      aws_lb.litellm.internal &&
      length(aws_cloudfront_distribution.litellm) == 0 &&
      length(aws_cloudfront_function.auth) == 0 &&
      length(aws_lb_listener.http) == 0 &&
      aws_lb_listener.https[0].certificate_arn == var.private_ingress.certificate_arn &&
      aws_route53_record.private_gateway[0].name == var.private_ingress.hostname &&
      output.gateway_endpoint == "https://gateway.pilot.example.test"
    )
    error_message = "Private mode uses HTTPS with the approved certificate and DNS and provisions no public edge."
  }
  assert {
    condition = (
      one(aws_lb_listener.https[0].default_action).type == "fixed-response" &&
      one(one(aws_lb_listener.https[0].default_action).fixed_response).status_code == "403" &&
      one(one(aws_lb_listener_rule.private_admin[0].condition).source_ip).values == toset(["10.22.0.0/24"]) &&
      toset(flatten([for rule in aws_lb_listener_rule.private_inference : [
        for condition in rule.condition : flatten([for path in condition.path_pattern : tolist(path.values)])
      ]])) == toset(["/v1/models", "/v1/chat/completions", "/v1/messages", "/v1/responses"])
    )
    error_message = "The developer ingress exposes only the inference paths. Admin traffic requires the approved source network."
  }
  assert {
    condition     = yamldecode(aws_ssm_parameter.config.value).model_list[0].model_name == "pilot-chat"
    error_message = "The published alias comes from the bank-approved model map."
  }
  assert {
    condition = (
      strcontains(jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].command[0], "--num_workers 1 ") &&
      one([for entry in jsondecode(aws_ecs_task_definition.litellm.container_definitions)[0].environment :
      entry.value if entry.name == "LITELLM_WORKER_STARTUP_HOOKS"]) == "ck_protected_readiness:install"
    )
    error_message = "Protected private admission reads the loaded configuration of one serving worker per ECS task."
  }
  assert {
    condition = {
      for statement in jsondecode(aws_iam_role_policy.ecs_task_bedrock.policy).Statement : statement.Sid => toset(flatten([statement.Resource]))
      if startswith(statement.Sid, "Invoke") || startswith(statement.Sid, "Apply")
      } == {
      InvokeBedrockModelsAndProfiles    = toset([var.private_ingress.models["pilot-chat"].profile_arn])
      InvokeApprovedProfileDestinations = setunion(var.private_ingress.models["pilot-chat"].model_arns, ["arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-pro-v1:0"])
      ApplyBedrockGuardrails            = toset(["arn:aws:bedrock:us-east-1:111122223333:guardrail/gr0abc123"])
    }
    error_message = "The private task can invoke the approved profile, the source and approved destination models, and apply only its guardrail."
  }
  assert {
    condition = one([
      for statement in jsondecode(aws_iam_role_policy.ecs_task_bedrock.policy).Statement :
      toset(statement.Condition.StringEquals["bedrock:InferenceProfileArn"])
      if statement.Sid == "InvokeApprovedProfileDestinations"
    ]) == toset([var.private_ingress.models["pilot-chat"].profile_arn])
    error_message = "Foundation model permissions require invocation via the approved profile."
  }
}
