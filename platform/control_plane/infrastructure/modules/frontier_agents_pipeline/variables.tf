variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
}

variable "environment" {
  description = "Environment name (dev / staging / prod)."
  type        = string
}

variable "compute_type" {
  description = "CodeBuild compute type."
  type        = string
  default     = "BUILD_GENERAL1_SMALL"
}

variable "project_archives_bucket_arn" {
  description = "S3 bucket ARN holding the packaged IaC zips (read-only)."
  type        = string
}

variable "state_backend_bucket_arn" {
  description = "S3 bucket ARN used as the Terraform state backend."
  type        = string
}

variable "state_backend_bucket_name" {
  description = "S3 bucket name used as the Terraform state backend."
  type        = string
}

variable "deployments_table_arn" {
  description = "DynamoDB deployments table ARN."
  type        = string
}

variable "deployments_table_name" {
  description = "DynamoDB deployments table name."
  type        = string
}

variable "lock_table_arn" {
  description = "DynamoDB lock table ARN for Terraform state locking."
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

variable "legacy_iam_arns" {
  description = "Exact roles, policies and instance profiles of deployments made before builds had a boundary. Builds may only delete them."
  type        = list(string)
  default     = []
}

variable "tags" {
  description = "Common tags."
  type        = map(string)
  default     = {}
}
