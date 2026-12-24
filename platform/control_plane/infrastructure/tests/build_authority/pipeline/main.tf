# Plans the real build projects and state machines offline: made-up credentials, and a local server
# (the test starts it) for the two calls a plan makes, STS GetCallerIdentity and Step Functions
# ValidateStateMachineDefinition. The test also sets a dead proxy, so no other call can leave.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "fake_aws" {
  type = string
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "offline"
  secret_key                  = "offline"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true

  endpoints {
    sts = var.fake_aws
    sfn = var.fake_aws
  }
}

locals {
  prefix  = "ava-cp-dev-223333"
  account = "111122223333"
  table   = "arn:aws:dynamodb:us-east-1:${local.account}:table/${local.prefix}"
}

module "codebuild" {
  source = "../../../modules/codebuild"

  name_prefix                 = local.prefix
  environment                 = "dev"
  account_id                  = local.account
  image                       = "aws/codebuild/amazonlinux2-aarch64-standard:3.0"
  project_archives_bucket_arn = "arn:aws:s3:::${local.prefix}-project-archives"
  state_backend_bucket_arn    = "arn:aws:s3:::${local.prefix}-tf-state"
  lock_table_arn              = "${local.table}-tf-lock"
  isolated_deployment_ids     = ["gateway-made-before-the-split"]
  control = {
    vpc_ids            = ["vpc-0c0"]
    subnet_ids         = ["subnet-0c1", "subnet-0c2"]
    security_group_ids = ["sg-0c1"]
  }
  peer_networks = { gateway-1 = { authority = "gateway", vpc_id = "vpc-0a0", subnet_ids = ["subnet-0a1"], security_group_ids = ["sg-0a1"] } }
  signing_secrets = {
    shared     = "ck-edge-signing/${local.prefix}/fsi-app"
    gateway    = "ck-edge-signing/${local.prefix}/litellm-admin"
    foundation = "ck-edge-signing/${local.prefix}/langfuse-admin"
  }
}

module "step_functions" {
  source = "../../../modules/step_functions"

  name_prefix                    = local.prefix
  environment                    = "dev"
  application_catalog_table_name = "${local.prefix}-application-catalog"
  application_catalog_table_arn  = "${local.table}-application-catalog"
  deployment_metadata_table_name = "${local.prefix}-deployment-metadata"
  deployment_metadata_table_arn  = "${local.table}-deployment-metadata"
  deployments_table_name         = "${local.prefix}-deployments"
  deployments_table_arn          = "${local.table}-deployments"
  project_archives_bucket_name   = "${local.prefix}-project-archives"
  project_archives_bucket_arn    = "arn:aws:s3:::${local.prefix}-project-archives"
  ecs_cluster_arn                = "arn:aws:ecs:us-east-1:${local.account}:cluster/${local.prefix}"
  ecs_task_definition_arn        = "arn:aws:ecs:us-east-1:${local.account}:task-definition/${local.prefix}:1"
  ecs_subnet_ids                 = ["subnet-1"]
  ecs_security_group_id          = "sg-1"
  enable_pipeline                = true
  build_projects = { for k in ["shared", "gateway", "foundation"] : k => {
    name = module.codebuild.projects[k].name
    arn  = "arn:aws:codebuild:us-east-1:${local.account}:project/${module.codebuild.projects[k].name}"
  } }
  eventbridge_bus_arn       = "arn:aws:events:us-east-1:${local.account}:event-bus/x"
  eventbridge_bus_name      = "x"
  state_backend_bucket_arn  = "arn:aws:s3:::${local.prefix}-tf-state"
  state_backend_bucket_name = "${local.prefix}-tf-state"
}

module "frontier" {
  source = "../../../modules/frontier_agents_pipeline"

  name_prefix                 = local.prefix
  environment                 = "dev"
  project_archives_bucket_arn = "arn:aws:s3:::${local.prefix}-project-archives"
  state_backend_bucket_arn    = "arn:aws:s3:::${local.prefix}-tf-state"
  state_backend_bucket_name   = "${local.prefix}-tf-state"
  deployments_table_arn       = "${local.table}-deployments"
  deployments_table_name      = "${local.prefix}-deployments"
  lock_table_arn              = "${local.table}-tf-lock"
  isolated_deployment_ids     = ["gateway-made-before-the-split"]
  control = {
    vpc_ids            = ["vpc-0c0"]
    subnet_ids         = ["subnet-0c1", "subnet-0c2"]
    security_group_ids = ["sg-0c1"]
  }
  peer_networks = { gateway-1 = { authority = "gateway", vpc_id = "vpc-0a0", subnet_ids = ["subnet-0a1"], security_group_ids = ["sg-0a1"] } }
}
