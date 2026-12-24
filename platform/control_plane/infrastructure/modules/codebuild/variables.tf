variable "name_prefix" {
  description = "Prefix for resource names"
  type        = string
}

variable "account_id" {
  description = "Account the builds run in."
  type        = string
}

variable "control" {
  description = "Control-plane resources whose ARN does not carry name_prefix. See modules/build_authority."
  type        = any
  default     = {}
}

variable "extra_protected_name_prefixes" {
  description = "Further name prefixes no build may touch. See modules/build_authority."
  type        = list(string)
  default     = ["ck-agentic-platform"]
}

variable "peer_networks" {
  description = "Network of every deployed LLM gateway and foundation, by deployment id. See modules/build_authority."
  type = map(object({
    authority          = string
    vpc_id             = string
    subnet_ids         = list(string)
    security_group_ids = list(string)
  }))
  default = {}
}

variable "gateway_distribution_arns" {
  description = "CloudFront distributions of deployed LLM gateways, which the shared build may not change."
  type        = list(string)
  default     = []
}

variable "foundation_distribution_arns" {
  description = "CloudFront distributions of deployed foundations, which only the foundation build may change."
  type        = list(string)
  default     = []
}

variable "isolated_deployment_ids" {
  description = "Gateway and foundation deployments whose state was, or still is, at the old location, closed to every build."
  type        = list(string)
  default     = []
}

variable "own_guardrail_arns" {
  description = "Bedrock guardrails made by templates of the shared build, the only ones it may change or delete."
  type        = list(string)
  default     = []
}

variable "legacy_iam_arns" {
  description = "Exact roles, policies and instance profiles of deployments made before builds had a boundary. Builds may only delete them."
  type        = list(string)
  default     = []
}

variable "environment" {
  description = "Environment name"
  type        = string
}

variable "compute_type" {
  description = "CodeBuild compute type (BUILD_GENERAL1_SMALL, BUILD_GENERAL1_MEDIUM, BUILD_GENERAL1_LARGE)"
  type        = string
  default     = "BUILD_GENERAL1_SMALL"
}

variable "image" {
  description = "Docker image URI for CodeBuild environment"
  type        = string
}

variable "project_archives_bucket_arn" {
  description = "S3 bucket ARN for project archives (read access)"
  type        = string
}

variable "state_backend_bucket_arn" {
  description = "S3 bucket ARN for Terraform state backend (read/write)"
  type        = string
}

variable "lock_table_arn" {
  description = "DynamoDB lock table ARN for Terraform state locking"
  type        = string
}

variable "agent_registry_arn" {
  description = "ARN of the shared AWS Agent Registry. Passed to the app-factory build so it can publish records per generated agent."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common tags"
  type        = map(string)
  default     = {}
}

# =============================================================================
# Edge sign-in (docs/secure-build-boundary.md, section 9)
# =============================================================================
# Each template puts an edge function in front of what it deploys, which accepts the backend's
# signed tokens for its own audience. With an empty key the templates leave that function out.

variable "signing_secrets" {
  description = "Secrets Manager name or ARN of the signing key each build gets: the key of the gate its own template deploys. Three different secrets. Never a value."
  type = object({
    shared     = string
    gateway    = string
    foundation = string
  })

  validation {
    condition     = alltrue([for s in values(var.signing_secrets) : can(regex("^(ck-edge-signing/|arn:aws:secretsmanager:)[^ ]+$", s))])
    error_message = "Every build needs its signing secret, by name (ck-edge-signing/...) or ARN. Without one the edge gate would be left out."
  }

  validation {
    condition     = length(distinct(values(var.signing_secrets))) == 3
    error_message = "Two builds must not share a signing secret: the one could sign tokens for the other's console."
  }
}

variable "ava_ui_login_url" {
  description = "AVA UI login URL. Users without a valid token are redirected here."
  type        = string
  default     = ""
}
