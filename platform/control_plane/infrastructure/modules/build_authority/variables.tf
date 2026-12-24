variable "name_prefix" {
  description = "Prefix every control-plane resource carries. Everything named <prefix>* is out of reach of a build."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{4,40}$", var.name_prefix))
    error_message = "name_prefix must be a literal of 5 to 41 lower-case letters, digits and hyphens: a wildcard or a short value would change what the guard protects."
  }
}

variable "account_id" {
  description = "Account the build runs in."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be 12 digits."
  }
}

variable "authority" {
  description = "Which build this is: shared (catalog and customer templates), gateway (llm-gateway), foundation (foundation-stack) or frontier (Frontier Agents, Terraform only)."
  type        = string

  validation {
    condition     = contains(["shared", "gateway", "foundation", "frontier"], var.authority)
    error_message = "authority must be shared, gateway, foundation or frontier."
  }
}

variable "role_name" {
  description = "Name of the CodeBuild service role these policies are attached to."
  type        = string
}

variable "log_group_arn" {
  description = "The build's own log group."
  type        = string
}

variable "buildspec_object_arn" {
  description = "ARN of the buildspec object CodeBuild reads with this role. Empty when the buildspec is inline."
  type        = string
  default     = ""
}

variable "project_archives_bucket_arn" {
  description = "Project archives bucket, read only."
  type        = string
}

variable "state_backend_bucket_arn" {
  description = "Terraform state bucket."
  type        = string
}

variable "lock_table_arn" {
  description = "Terraform lock table."
  type        = string
}

variable "control" {
  description = "Control-plane resources the guard protects by identifier, because their ARN does not carry name_prefix."
  type = object({
    cognito_user_pool_arns       = optional(list(string), [])
    cloudfront_distribution_arns = optional(list(string), [])
    api_gateway_ids              = optional(list(string), [])
    vpc_link_ids                 = optional(list(string), [])
    agentcore_arns               = optional(list(string), [])
    dns_names                    = optional(list(string), [])
    vpc_ids                      = optional(list(string), [])
    subnet_ids                   = optional(list(string), [])
    security_group_ids           = optional(list(string), [])
    other_arns                   = optional(list(string), [])
    release_repository           = optional(string, "ck-secure-litellm-overlay")
  })
  default = {}
}

variable "extra_protected_name_prefixes" {
  description = "Further resource-name prefixes that no build may touch, for example another control plane or a privileged workload in the same account."
  type        = list(string)
  default     = ["ck-agentic-platform"]

  validation {
    condition     = length(var.extra_protected_name_prefixes) <= 2 && alltrue([for p in var.extra_protected_name_prefixes : can(regex("^[A-Za-z0-9][A-Za-z0-9-]{4,40}$", p))])
    error_message = "At most two literal prefixes of 5 to 41 letters, digits and hyphens: more would not fit the IAM policy size limit."
  }
}

variable "peer_networks" {
  description = "Network of every deployed LLM gateway and foundation, by deployment id. Other builds put nothing into it. A foundation in the control plane's VPC is listed too, with that VPC and those subnets. While this is empty, the shared build puts nothing into any network."
  type = map(object({
    authority          = string
    vpc_id             = string
    subnet_ids         = list(string)
    security_group_ids = list(string)
  }))
  default = {}

  validation {
    condition = alltrue([for n in values(var.peer_networks) :
      contains(["gateway", "foundation"], n.authority) && can(regex("^vpc-[0-9a-z]+$", n.vpc_id)) &&
      length(n.subnet_ids) > 0 && alltrue([for id in n.subnet_ids : can(regex("^subnet-[0-9a-z]+$", id))]) &&
      length(n.security_group_ids) > 0 && alltrue([for id in n.security_group_ids : can(regex("^sg-[0-9a-z]+$", id))])
    ])
    error_message = "Every peer network needs the authority gateway or foundation, its VPC id, and all its subnet and security group ids. An empty list would protect nothing."
  }
}

variable "gateway_distribution_arns" {
  description = "CloudFront distributions of deployed LLM gateways. CloudFront ARNs carry no name, so an administrator lists them after each gateway deployment."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.gateway_distribution_arns : can(regex("^arn:aws:cloudfront::[0-9]{12}:distribution/[A-Z0-9]+$", a))])
    error_message = "gateway_distribution_arns must be exact CloudFront distribution ARNs."
  }
}

variable "foundation_distribution_arns" {
  description = "CloudFront distributions of deployed foundations (Langfuse), listed like gateway_distribution_arns."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.foundation_distribution_arns : can(regex("^arn:aws:cloudfront::[0-9]{12}:distribution/[A-Z0-9]+$", a))])
    error_message = "foundation_distribution_arns must be exact CloudFront distribution ARNs."
  }
}

variable "isolated_deployment_ids" {
  description = "Gateway and foundation deployments made before they had a build of their own. Their state, checksum row and outputs at the old location are closed to every build. `python -m cli.migrate_state list` prints them. An entry may go once its old copies are purged."
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.isolated_deployment_ids) <= 15 && alltrue([for i in var.isolated_deployment_ids : can(regex("^[A-Za-z0-9][A-Za-z0-9-]{4,63}$", i))])
    error_message = "At most 15 literal deployment ids: more would not fit the IAM policy size limit."
  }
}

variable "own_guardrail_arns" {
  description = "Bedrock guardrails that templates of the shared build made. It may change and delete these and no other: a guardrail's ARN says nothing about whose it is."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.own_guardrail_arns : can(regex("^arn:aws:bedrock:[a-z0-9-]+:[0-9]{12}:guardrail/[a-z0-9]+$", a))])
    error_message = "own_guardrail_arns must be exact guardrail ARNs."
  }
}

variable "signing_secret_arn" {
  description = "This build's edge signing key, when its name does not follow ck-edge-signing/<name_prefix>/<audience>."
  type        = string
  default     = ""
}

variable "legacy_iam_arns" {
  description = "Exact roles, policies and instance profiles created before builds had an IAM path and a permissions boundary. A build may only DELETE these."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.legacy_iam_arns : can(regex("^arn:aws:iam::[0-9]{12}:(role|policy|instance-profile)/[A-Za-z0-9+=,.@_-]+$", a))])
    error_message = "legacy_iam_arns must be exact ARNs without a path or a wildcard."
  }
}

variable "tags" {
  description = "Common tags."
  type        = map(string)
  default     = {}
}
