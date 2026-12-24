variable "project_name" {
  description = "Project name"
  type        = string
  default     = "foundation"
}

variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "vpc_cidr" {
  description = "VPC CIDR block"
  type        = string
  default     = "10.0.0.0/16"
}

variable "environment" {
  description = "Environment"
  type        = string
  default     = "dev"
}

variable "langfuse_admin_email" {
  description = "Email for the initial Langfuse admin user"
  type        = string
}

variable "langfuse_admin_password" {
  description = "LEGACY raw password for the initial Langfuse admin user. New deployments pass langfuse_admin_password_secret_arn; set exactly one."
  type        = string
  sensitive   = true
  default     = ""
}

variable "langfuse_admin_password_secret_arn" {
  description = "Backend-created Secrets Manager reference (JSON field langfuse_admin_password) for the initial Langfuse admin user."
  type        = string
  default     = ""

  validation {
    condition     = var.langfuse_admin_password_secret_arn == "" || can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:ck-secure-input/", var.langfuse_admin_password_secret_arn))
    error_message = "langfuse_admin_password_secret_arn must be a ck-secure-input/ Secrets Manager ARN."
  }
}

variable "existing_vpc_id" {
  description = "Existing VPC ID to reuse (leave empty to create a new VPC)"
  type        = string
  default     = ""
}

variable "cognito_user_pool_id" {
  description = "Control plane Cognito User Pool ID for Langfuse SSO (leave empty to skip SSO setup)"
  type        = string
  default     = ""
}

variable "cognito_region" {
  description = "AWS region of the Cognito User Pool"
  type        = string
  default     = ""
}

variable "tags" {
  description = "Common tags"
  type        = map(string)
  default     = {}
}

# =============================================================================
# AVA FSI SSO edge auth (opt-in; both defaults empty → gate disabled)
# =============================================================================
# CodeBuild exports these as TF_VAR_fsi_app_signing_secret and
# TF_VAR_ava_ui_login_url at the top of the terraform stage, sourced from
# the platform's signing key for this console alone (edge_signing.tf) + module.cloudfront.frontend_url.
# See platform/control_plane/infrastructure/modules/codebuild/buildspec.yml.

variable "fsi_app_signing_secret" {
  description = "Key with which the AVA backend signs tokens for the Langfuse console, and no other. Empty disables SSO gating on Langfuse."
  type        = string
  default     = ""
  sensitive   = true
}

variable "ava_ui_login_url" {
  description = "AVA UI login URL. Browsers without a valid AVA session are 302'd here."
  type        = string
  default     = ""
}

# =============================================================================
# Container image refresh
# =============================================================================
# The Langfuse and ClickHouse images are mirrored into ECR with a thin layer of
# OS security updates on top (see modules/langfuse/ecr.tf). Because the image
# tag does not change when only the base layers are patched, picking up newly
# published advisories needs an explicit nudge:
#
#   terraform apply -var force_image_rebuild=true
#
# Run that periodically, or from the scheduled rebuild, to keep the mirrored
# images current. Deployments created before the patch layer existed also need
# one such run to replace their unpatched images.

variable "force_image_rebuild" {
  description = "Re-pull, re-patch and re-push the container images even if the tag already exists in ECR."
  type        = bool
  default     = false
}
