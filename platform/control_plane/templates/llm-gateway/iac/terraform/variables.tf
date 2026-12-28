variable "litellm_desired_count" {
  description = "Gateway task count; one for a pilot, two for production availability"
  type        = number
  default     = 2
  validation {
    condition     = var.litellm_desired_count >= 1 && floor(var.litellm_desired_count) == var.litellm_desired_count
    error_message = "litellm_desired_count must be a positive integer."
  }
}

variable "postgres_instance_count" {
  description = "Aurora instance count; one for a pilot, two for production failover"
  type        = number
  default     = 2
  validation {
    condition     = contains([1, 2], var.postgres_instance_count)
    error_message = "postgres_instance_count must be one or two."
  }
}

variable "project_name" {
  description = "Project name used for resource tagging and naming"
  type        = string
  default     = "llm-gateway"
}

variable "aws_region" {
  description = "AWS region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "dev"
  validation {
    condition     = contains(["dev", "staging", "prod", "coding-demo"], var.environment)
    error_message = "environment must be one of: dev, staging, prod, coding-demo."
  }
}

variable "synthetic_coding_demo" {
  description = "Use the task-local synthetic Messages and Responses provider in a dedicated coding-demo deployment."
  type        = bool
  default     = false
}

variable "vpc_cidr" {
  description = "VPC CIDR block (used only when existing_vpc_id is empty)"
  type        = string
  default     = "10.20.0.0/16"
}

variable "existing_vpc_id" {
  description = "Existing VPC ID to reuse (leave empty to create new)"
  type        = string
  default     = ""
}

variable "master_key" {
  description = "LEGACY raw LiteLLM master key. New deployments pass master_key_secret_arn instead; set exactly one."
  type        = string
  sensitive   = true
  default     = ""
}

variable "master_key_secret_arn" {
  description = "Backend-created Secrets Manager reference (JSON field master_key). ECS reads it at runtime; Terraform never reads the value."
  type        = string
  default     = ""
}

variable "enabled_models" {
  description = "List of Bedrock cross-region inference profile IDs (preferred over bare model IDs — they auto-route across us-east-1/us-east-2/us-west-2 for higher throughput and automatic failover)"
  type        = list(string)
  default = [
    # Claude 4.x and newer only — Claude 3.5 and older (3.5 Sonnet/Haiku,
    # 3 Opus) are intentionally excluded.
    "us.anthropic.claude-haiku-4-5-20251001-v1:0",
    "us.anthropic.claude-sonnet-5",
    # Amazon Nova — Nova 2 Lite supersedes Nova Lite v1
    "us.amazon.nova-pro-v1:0",
    "us.amazon.nova-2-lite-v1:0",
  ]
}

variable "attach_guardrail_id" {
  description = "Optional Bedrock Guardrail ID to attach to all gateway requests (leave empty to skip)"
  type        = string
  default     = ""
}

variable "attach_guardrail_version" {
  description = "Published numeric Bedrock Guardrail version (DRAFT is never bound to gateway traffic)"
  type        = string
  default     = ""
  validation {
    condition     = var.attach_guardrail_version == "" || can(regex("^[1-9][0-9]{0,7}$", var.attach_guardrail_version))
    error_message = "attach_guardrail_version must be a published numeric version such as 3. DRAFT is mutable and is not accepted."
  }
}

variable "guardrail_binding_revision" {
  description = "CK Secure binding revision for the attached guardrail"
  type        = number
  default     = 1
  validation {
    condition     = var.guardrail_binding_revision >= 1 && floor(var.guardrail_binding_revision) == var.guardrail_binding_revision
    error_message = "guardrail_binding_revision must be a positive integer."
  }
}

variable "guardrail_mode" {
  description = "enforce (block/anonymize) or observe (record would-block only, not enforced)"
  type        = string
  default     = "enforce"
  validation {
    condition     = contains(["enforce", "observe"], var.guardrail_mode)
    error_message = "guardrail_mode must be enforce or observe."
  }
}

variable "require_mandatory_guardrail" {
  description = "Fail the plan when no guardrail is attached (Secure protected gateways set this)"
  type        = bool
  default     = false
}

variable "langfuse_host" {
  description = "Optional Langfuse host URL — when set the gateway emits traces to Langfuse"
  type        = string
  default     = ""
}

variable "langfuse_public_key_secret_arn" {
  description = "Optional Secrets Manager ARN containing langfuse_public_key (key inside the JSON)"
  type        = string
  default     = ""
}

variable "langfuse_secret_key_secret_arn" {
  description = "Optional Secrets Manager ARN containing langfuse_secret_key (key inside the JSON)"
  type        = string
  default     = ""
}

variable "cognito_user_pool_id" {
  description = "Optional Control Plane Cognito User Pool ID for admin UI SSO (leave empty to skip)"
  type        = string
  default     = ""
}

variable "cognito_region" {
  description = "AWS region of the Cognito User Pool"
  type        = string
  default     = ""
}

variable "litellm_version" {
  # v1.106.6 includes the fixes for CVE-2026-114612 (GHSA-7hp6-4w63-5g45),
  # GHSA-g5ff-637f-6q2m and GHSA-hhww-mrg2-969h. Bump deliberately, never float.
  description = "LiteLLM container image tag to deploy"
  type        = string
  default     = "v1.106.6"
  validation {
    condition     = can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+$", var.litellm_version))
    error_message = "litellm_version must be an exact release tag such as v1.106.6. Floating tags (main-latest, main-stable) are rejected so the deployed version is known and auditable."
  }
}

variable "additional_ingress_cidrs" {
  description = "Extra CIDR blocks allowed to reach the ALB on 80/443 in addition to the CloudFront-managed prefix list. Callers should normally reach the gateway via the CloudFront distribution (see cloudfront.tf) which handles all cross-VPC/internet clients — leave empty for that path. Only populate for exceptional cases (e.g. debugging from a bastion in the same VPC)."
  type        = list(string)
  default     = []
}

variable "fsi_app_signing_secret" {
  description = "Key with which the AVA backend signs tokens for the LiteLLM console, and no other; the CloudFront Function on the gateway distribution verifies them. Leave empty to disable the gate."
  type        = string
  default     = ""
  sensitive   = true
}

variable "ava_ui_login_url" {
  description = "Absolute URL of the AVA UI login page — unauthenticated LLM Gateway requests 302 here."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common tags applied to all resources"
  type        = map(string)
  default     = {}
}
variable "private_ingress" {
  description = "Optional bank-approved private gateway network, PKI and Bedrock profiles. Null uses public CloudFront."
  type = object({
    subnet_ids               = set(string)
    hostname                 = string
    hosted_zone_id           = string
    hosted_zone_name         = string
    certificate_arn          = string
    inference_cidrs          = set(string)
    admin_cidrs              = set(string)
    create_bedrock_endpoints = optional(bool, true)
    models = map(object({
      profile_arn = string
      model_arns  = set(string)
    }))
  })
  default = null
}
