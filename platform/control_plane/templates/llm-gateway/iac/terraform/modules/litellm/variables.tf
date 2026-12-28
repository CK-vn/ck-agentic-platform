variable "name" {
  description = "Name prefix for resources"
  type        = string
}

variable "project_name" {
  description = "Project name"
  type        = string
}

variable "environment" {
  description = "Deployment environment"
  type        = string
}

variable "vpc_id" {
  description = "VPC ID"
  type        = string
}

variable "private_subnet_ids" {
  description = "Private subnets for ECS tasks + RDS + ElastiCache"
  type        = list(string)
}

variable "public_subnet_ids" {
  description = "Public subnets for the ALB"
  type        = list(string)
}

variable "master_key" {
  description = "LEGACY raw LiteLLM master/admin key. Empty when master_key_secret_arn is set."
  type        = string
  sensitive   = true
  default     = ""
}

variable "master_key_secret_arn" {
  description = "Secrets Manager ARN holding {\"master_key\": ...}. Takes the place of master_key."
  type        = string
  default     = ""
}

variable "enabled_models" {
  description = "Bedrock model ids exposed by the gateway"
  type        = list(string)
}

variable "synthetic_coding_demo" {
  description = "Use the task-local synthetic Messages and Responses provider in a dedicated coding-demo deployment."
  type        = bool
  default     = false
}

variable "litellm_version" {
  description = "LiteLLM container image tag"
  type        = string
}

variable "overlay_release" {
  description = "Only for this module's own tests. The root module does not set it, so a deployment always uses the reviewed litellm-overlay-release.json"
  type        = object({ repository = string, source_tag = string, digest = string })
  default     = null
}

variable "attach_guardrail_id" {
  description = "Bedrock Guardrail id (optional)"
  type        = string
  default     = ""
}

variable "attach_guardrail_version" {
  description = "Published numeric Bedrock Guardrail version bound to every request"
  type        = string
  default     = ""
}

variable "guardrail_binding_revision" {
  description = "CK binding revision for the attached guardrail (partitions the response cache, checked by readiness)"
  type        = number
  default     = 1
}

variable "guardrail_mode" {
  description = "enforce blocks/anonymizes; observe records would-block and does not enforce"
  type        = string
  default     = "enforce"
}

variable "require_mandatory_guardrail" {
  description = "Refuse to render a gateway config without a mandatory guardrail"
  type        = bool
  default     = false
}

variable "langfuse_host" {
  description = "Langfuse host URL (optional)"
  type        = string
  default     = ""
}

variable "langfuse_public_key_secret_arn" {
  description = "Secrets Manager ARN containing langfuse_public_key"
  type        = string
  default     = ""
}

variable "langfuse_secret_key_secret_arn" {
  description = "Secrets Manager ARN containing langfuse_secret_key"
  type        = string
  default     = ""
}

variable "cognito_user_pool_id" {
  description = "Optional Cognito user pool for admin UI SSO"
  type        = string
  default     = ""
}

variable "cognito_region" {
  description = "Cognito region"
  type        = string
  default     = "us-east-1"
}

variable "litellm_cpu" {
  description = "CPU units for LiteLLM tasks"
  type        = number
  default     = 1024
}

variable "litellm_memory" {
  # LiteLLM runs the proxy with --num_workers 2; each uvicorn worker loads the
  # full litellm app and, together with the Prisma engine, the pair exceeds
  # 2048 MiB and the kernel OOM-kills a worker (container exit 137). 4096 MiB
  # gives the two workers + Prisma enough headroom to stay up.
  description = "Memory MB for LiteLLM tasks"
  type        = number
  default     = 4096
}

variable "litellm_desired_count" {
  description = "Desired LiteLLM task count"
  type        = number
  default     = 2
}

variable "postgres_instance_count" {
  description = "Aurora instance count; use one for a pilot and two for production failover"
  type        = number
  default     = 2
  validation {
    condition     = contains([1, 2], var.postgres_instance_count)
    error_message = "postgres_instance_count must be one or two."
  }
}

variable "postgres_min_capacity" {
  description = "Aurora Serverless v2 min ACU"
  type        = number
  default     = 0.5
}

variable "postgres_max_capacity" {
  description = "Aurora Serverless v2 max ACU"
  type        = number
  default     = 2.0
}

variable "postgres_version" {
  description = "Aurora PostgreSQL engine version"
  type        = string
  default     = "15.12"
}

variable "cache_node_type" {
  description = "ElastiCache node type"
  type        = string
  default     = "cache.t4g.small"
}

variable "tags" {
  description = "Tags applied to all resources"
  type        = map(string)
  default     = {}
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN for the HTTPS listener (optional — when empty, ALB uses HTTP:80 with origin-verify only)"
  type        = string
  default     = ""
}

variable "disable_admin_ui" {
  description = "Disable LiteLLM admin UI and docs endpoints to reduce probe surface"
  type        = bool
  default     = true
}

variable "additional_ingress_cidrs" {
  description = "Extra CIDR blocks allowed to reach the ALB on 80/443 in addition to the CloudFront-managed prefix list. Use for in-VPC callers like AgentCore runtimes that egress from the VPC CIDR, not CloudFront edge IPs. Leave empty to keep ALB reachable only via CloudFront."
  type        = list(string)
  default     = []
}

variable "fsi_app_signing_secret" {
  description = "Shared HMAC secret used to verify AVA handoff tokens at the CloudFront edge. Same secret the AVA backend uses to sign ava_token on POST /api/v1/fsi/sign-app-token. Leave empty to disable the SSO gate."
  type        = string
  default     = ""
  sensitive   = true
}

variable "ava_ui_login_url" {
  description = "Absolute URL of the AVA UI login page. The CloudFront Function 302s here when a request lacks a valid ava_session cookie."
  type        = string
  default     = ""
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
