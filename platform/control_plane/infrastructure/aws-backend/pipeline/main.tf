terraform {
  required_version = ">= 1.10"
  backend "s3" {}
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}
provider "aws" {
  region  = "us-east-1"
  profile = "default"
}
variable "frontend_url" {
  description = "HTTPS frontend URL used for deployment SSO redirects"
  type        = string
  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$", var.frontend_url))
    error_message = "frontend_url must be an HTTPS origin."
  }
}
# What the CloudFormation stack does not export and no name protects. Give every value that exists:
# the rollout checklist is in docs/secure-build-boundary.md.
variable "protected_identifiers" {
  description = "Control-plane resources whose ARN holds only an identifier: API Gateway API and VPC link ids, CloudFront distribution ARNs, AgentCore ARNs, DNS names, and any other exact ARN (other_arns: also the origin access control of the console's distribution)."
  type = object({
    api_gateway_ids              = list(string)
    vpc_link_ids                 = list(string)
    cloudfront_distribution_arns = list(string)
    agentcore_arns               = list(string)
    dns_names                    = list(string)
    other_arns                   = list(string)
  })
}
variable "build_peer_networks" {
  description = "Network of every deployed LLM gateway and foundation, by deployment id. No other build puts anything into it. Add each one after its deployment: until then the platform starts no build of a catalog or customer template. Commands: docs/secure-build-boundary.md, section 6."
  type = map(object({
    authority          = string
    vpc_id             = string
    subnet_ids         = list(string)
    security_group_ids = list(string)
  }))
  default = {}
}
variable "build_gateway_distribution_arns" {
  description = "CloudFront distributions of deployed LLM gateways."
  type        = list(string)
  default     = []
}
variable "build_foundation_distribution_arns" {
  description = "CloudFront distributions of deployed foundations (Langfuse). Add each one after its deployment, like the gateways'."
  type        = list(string)
  default     = []
}
variable "build_isolated_deployment_ids" {
  description = "Gateway and foundation deployments whose state was, or still is, at the old location. `python -m cli.migrate_state list` prints them. Fill this in BEFORE any state is moved: until then a shared build can replace that state."
  type        = list(string)
  default     = []
}
variable "build_shared_guardrail_arns" {
  description = "Bedrock guardrails made by market-surveillance deployments. The shared build may change or delete these and no other, so list one before its redeploy or destroy."
  type        = list(string)
  default     = []
}
variable "build_legacy_iam_arns" {
  description = "Exact roles, policies and instance profiles of deployments made before builds had a boundary. Builds may only delete them."
  type        = list(string)
  default     = []
}
data "aws_caller_identity" "current" {}
data "aws_cloudformation_stack" "core" { name = "ck-agentic-platform-backend-core" }
data "aws_ecs_task_definition" "backend" { task_definition = "ck-agentic-platform" }
# The control plane's network, with the groups the stack does not export (the database's, the VPC's default one).
data "aws_subnets" "control" {
  filter {
    name   = "vpc-id"
    values = [local.outputs.VpcId]
  }
}
data "aws_security_groups" "control" {
  filter {
    name   = "vpc-id"
    values = [local.outputs.VpcId]
  }
}
locals {
  name         = "ck-agentic-platform"
  account      = data.aws_caller_identity.current.account_id
  outputs      = data.aws_cloudformation_stack.core.outputs
  archive_arn  = "arn:aws:s3:::${local.outputs.ArtifactsBucket}"
  table_prefix = "arn:aws:dynamodb:us-east-1:${local.account}:table/${local.name}"
  tags         = { Project = local.name, Environment = "production", ManagedBy = "terraform" }
}
module "state_backend" {
  source             = "../../modules/state_backend"
  name_prefix        = local.name
  bucket_name_prefix = "${local.name}-tf-state-${local.account}"
  environment        = "production"
  tags               = local.tags
}
module "codebuild" {
  source                      = "../../modules/codebuild"
  name_prefix                 = local.name
  environment                 = "production"
  image                       = "aws/codebuild/amazonlinux2-aarch64-standard:3.0"
  compute_type                = "BUILD_GENERAL1_MEDIUM"
  project_archives_bucket_arn = local.archive_arn
  state_backend_bucket_arn    = module.state_backend.bucket_arn
  account_id                  = local.account
  control = merge(var.protected_identifiers, {
    cognito_user_pool_arns = ["arn:aws:cognito-idp:us-east-1:${local.account}:userpool/${local.outputs.UserPoolId}"]
    vpc_ids                = [local.outputs.VpcId]
    subnet_ids             = data.aws_subnets.control.ids
    # A foundation placed in this network by hand keeps the use of its own groups.
    security_group_ids = setsubtract(data.aws_security_groups.control.ids, flatten(values(var.build_peer_networks)[*].security_group_ids))
  })
  extra_protected_name_prefixes = []
  peer_networks                 = var.build_peer_networks
  gateway_distribution_arns     = var.build_gateway_distribution_arns
  foundation_distribution_arns  = var.build_foundation_distribution_arns
  isolated_deployment_ids       = var.build_isolated_deployment_ids
  own_guardrail_arns            = var.build_shared_guardrail_arns
  legacy_iam_arns               = var.build_legacy_iam_arns
  lock_table_arn                = module.state_backend.lock_table_arn
  signing_secrets = {
    shared     = local.outputs.SigningSecretArn
    gateway    = local.outputs.LitellmSigningSecretArn
    foundation = local.outputs.LangfuseSigningSecretArn
  }
  ava_ui_login_url = "${trimsuffix(var.frontend_url, "/")}/"
  tags             = local.tags
}
module "pipeline" {
  source                         = "../../modules/step_functions"
  name_prefix                    = local.name
  environment                    = "production"
  application_catalog_table_name = "${local.name}-application-catalog"
  application_catalog_table_arn  = "${local.table_prefix}-application-catalog"
  deployment_metadata_table_name = "${local.name}-deployment-metadata"
  deployment_metadata_table_arn  = "${local.table_prefix}-deployment-metadata"
  deployments_table_name         = "${local.name}-deployments"
  deployments_table_arn          = "${local.table_prefix}-deployments"
  project_archives_bucket_name   = local.outputs.ArtifactsBucket
  project_archives_bucket_arn    = local.archive_arn
  ecs_cluster_arn                = "arn:aws:ecs:us-east-1:${local.account}:cluster/${local.name}"
  ecs_task_definition_arn        = data.aws_ecs_task_definition.backend.arn
  ecs_subnet_ids                 = split(",", local.outputs.PublicSubnets)
  ecs_security_group_id          = local.outputs.TaskSecurityGroup
  enable_pipeline                = true
  build_projects                 = module.codebuild.projects
  eventbridge_bus_arn            = module.events.event_bus_arn
  eventbridge_bus_name           = module.events.event_bus_name
  state_backend_bucket_arn       = module.state_backend.bucket_arn
  state_backend_bucket_name      = module.state_backend.bucket_name
  tags                           = local.tags
}
module "events" {
  source             = "../../modules/eventbridge"
  name_prefix        = local.name
  step_functions_arn = module.pipeline.state_machine_arn
  tags               = local.tags
}
output "state_machine_arn" { value = module.pipeline.state_machine_arn }
output "state_bucket" { value = module.state_backend.bucket_name }
# For the service stack's BuildPeerDeploymentIds, after this has been applied.
output "build_peer_deployment_ids" { value = join(",", keys(var.build_peer_networks)) }
output "codebuild_project" { value = module.codebuild.project_name }
