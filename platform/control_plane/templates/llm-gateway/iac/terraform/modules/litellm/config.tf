# LiteLLM proxy config rendered into SSM Parameter Store. The ECS task entrypoint
# (see ecs.tf) reads this parameter via boto3 on boot and writes it to
# /etc/litellm/config.yaml before launching the proxy; updating the parameter +
# restarting the service rolls out new configuration without rebuilding the image.

locals {
  model_targets = local.private_mode ? {
    for alias, profile in local.private_models : alias => split("/", profile.profile_arn)[1]
  } : { for model in distinct(var.enabled_models) : model => model }

  synthetic_routes = var.synthetic_coding_demo ? [
    { model_name = "pilot-claude", litellm_params = {
      model = "anthropic/claude-sonnet-4-5", api_base = "http://127.0.0.1:9000", api_key = "synthetic"
    } },
    { model_name = "pilot-codex", litellm_params = {
      model = "openai/gpt-5", api_base = "http://127.0.0.1:9000/v1", api_key = "synthetic"
    } },
  ] : []

  litellm_config = yamlencode({
    model_list = concat(local.synthetic_routes, [
      for alias in(local.private_mode ? keys(local.model_targets) : var.enabled_models) : {
        model_name = alias
        litellm_params = {
          model           = "bedrock/${local.model_targets[alias]}"
          aws_region_name = data.aws_region.current.region
          # Bedrock Converse rejects LangChain/OpenAI-family tool_choice values
          # ("any"). LangChain's create_tool_calling_agent and with_structured_output
          # both emit tool_choice="any" internally. drop_params below drops
          # tool_choice specifically before the call is proxied to Bedrock,
          # letting the model decide autonomously (equivalent to "auto").
          drop_params            = true
          additional_drop_params = ["tool_choice"]
        }
      } if !var.synthetic_coding_demo
    ])

    litellm_settings = {
      drop_params = true
      set_verbose = false
      json_logs   = true
      cache       = !var.synthetic_coding_demo
      cache_params = merge({
        type = "redis"
        host = aws_elasticache_replication_group.redis.primary_endpoint_address
        port = 6379
        # Response-cache partition per guardrail binding: a new version or binding revision
        # starts a new partition, a rollback returns to its own. The runtime hook also drops
        # any client-supplied namespace (runtime/ck_secure_guardrails.py).
      }, local.attach_gr ? { namespace = local.guardrail_cache_namespace } : {})
      request_timeout = 600
      # Langfuse v4 over OTel only. `callbacks` covers success and failure, so the legacy
      # `langfuse` success/failure callbacks are NOT set as well (that would trace every
      # request twice). Pinned v1.106.6 reads LANGFUSE_HOST + LANGFUSE_PUBLIC_KEY/SECRET_KEY.
      callbacks = compact([local.attach_lf ? "langfuse_otel" : ""])
      # Metadata-only telemetry, on every gateway whether or not Langfuse is attached:
      # the OTel exporter then captures no message content, and v1.106.6 strips the
      # client's `litellm-disable-message-redaction` header and body opt-outs.
      turn_off_message_logging = true
      # A client header (`x-litellm-disable-callbacks`) or key metadata must not switch
      # the mandatory callbacks off.
      allow_dynamic_callback_disabling = false
    }

    general_settings = {
      master_key                       = "os.environ/LITELLM_MASTER_KEY"
      database_url                     = "os.environ/DATABASE_URL"
      ui_username                      = "admin"
      disable_spend_logs               = false
      allow_requests_on_db_unavailable = false
      disable_admin_ui                 = var.disable_admin_ui
    }

    # Mandatory guardrail (Secure T07). Top-level `guardrails`, the shape v1.106.6 reads in
    # init_guardrails_v2. (The old block sat under litellm_settings, where v1.106.6 parses the
    # legacy v1 shape and crashes on boot with a TypeError.) The CK class subclasses the
    # native Bedrock hook so key/team metadata, request params and headers cannot skip it,
    # an ApplyGuardrail failure blocks the request, and streams are scanned before release.
    # The startup check refuses to launch the proxy if this block is missing or invalid.
    guardrails = [
      for _ in(local.attach_gr ? [1] : []) : {
        guardrail_name = "ck-mandatory"
        litellm_params = {
          guardrail           = "ck_secure_guardrails.CKSecureBedrockGuardrail"
          mode                = ["pre_call", "post_call"]
          default_on          = true
          guardrailIdentifier = var.attach_guardrail_id
          guardrailVersion    = var.attach_guardrail_version
          ck_binding_revision = var.guardrail_binding_revision
          ck_mode             = var.guardrail_mode
          aws_region_name     = data.aws_region.current.region
        }
      }
    ]

    router_settings = {
      routing_strategy = "least-busy"
      redis_host       = aws_elasticache_replication_group.redis.primary_endpoint_address
      redis_port       = 6379
    }
  })
}

locals {
  guardrail_cache_namespace = "ck-gr:${var.attach_guardrail_id}:v${var.attach_guardrail_version}:r${var.guardrail_binding_revision}"
}

resource "aws_ssm_parameter" "config" {
  name        = "/${var.project_name}/${var.environment}/litellm/config.yaml"
  description = "LiteLLM proxy config rendered by the LLM Gateway template"
  type        = "String"
  tier        = "Advanced"
  value       = local.litellm_config

  tags = merge(local.common_tags, { Name = "${local.tag_name} Config" })

  lifecycle {
    precondition {
      condition = var.synthetic_coding_demo == (var.environment == "coding-demo") && (!var.synthetic_coding_demo || (
        !local.private_mode && !local.attach_gr && !local.attach_lf && !var.require_mandatory_guardrail &&
        length(var.enabled_models) == 0 && var.litellm_desired_count == 1
      ))
      error_message = "The coding-demo environment requires an isolated synthetic gateway with one task, an empty Bedrock model list, and no guardrail or Langfuse attachment."
    }
    precondition {
      condition = !local.private_mode || (
        var.require_mandatory_guardrail && var.guardrail_mode == "enforce" &&
        can(regex("^[a-z0-9]+$", var.attach_guardrail_id)) && length(local.private_models) > 0 &&
        alltrue([
          for alias, profile in local.private_models : (
            can(regex("^[A-Za-z0-9][A-Za-z0-9._-]*$", alias)) &&
            startswith(profile.profile_arn, "${local.bedrock_arn_prefix}:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:inference-profile/") &&
            can(regex("/[a-z][a-z0-9-]*\\.[A-Za-z0-9.:-]+$", profile.profile_arn)) &&
            !can(regex("/global\\.", profile.profile_arn)) &&
            length(profile.model_arns) > 0 &&
            alltrue([for arn in profile.model_arns : can(regex("^${local.bedrock_arn_prefix}:[a-z0-9-]+::foundation-model/[A-Za-z0-9.:-]+$", arn))])
          )
        ])
      )
      error_message = "Private ingress requires a mandatory enforcing guardrail and exact regional Bedrock foundation-model ARNs for approved geographic inference profiles in the deployment account."
    }
    precondition {
      condition     = !var.require_mandatory_guardrail || local.attach_gr
      error_message = "require_mandatory_guardrail is true but attach_guardrail_id is empty: the gateway would serve requests without its mandatory guardrail."
    }
    precondition {
      condition     = !local.attach_gr || can(regex("^[1-9][0-9]{0,7}$", var.attach_guardrail_version))
      error_message = "attach_guardrail_version must be a published numeric version. DRAFT is mutable and is never bound to gateway traffic."
    }
    precondition {
      condition     = !local.attach_gr || can(regex("^[a-z0-9]{1,64}$", var.attach_guardrail_id))
      error_message = "attach_guardrail_id must be a Bedrock guardrail id (not an ARN or name)."
    }
  }
}
