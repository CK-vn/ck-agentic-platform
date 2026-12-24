# Renders the real policy documents offline: made-up credentials, no data source, no API call.
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "offline"
  secret_key                  = "offline"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variable "extra_protected_name_prefixes" {
  type    = list(string)
  default = ["ck-agentic-platform"]
}

variable "own_guardrail_arns" {
  type    = list(string)
  default = []
}

variable "isolated_deployment_ids" {
  type    = list(string)
  default = ["3f0c8a52-6f0e-4b53-9c55-0d6f6c1f7a10"]
}

variable "legacy_iam_arns" {
  type    = list(string)
  default = []
}

locals {
  prefix  = "ava-cp-dev-223333"
  account = "111122223333"
}

module "authority" {
  for_each = toset(["shared", "gateway", "foundation", "frontier"])
  source   = "../../../modules/build_authority"

  authority                     = each.key
  name_prefix                   = local.prefix
  account_id                    = local.account
  role_name                     = "${local.prefix}-${each.key}"
  log_group_arn                 = "arn:aws:logs:us-east-1:${local.account}:log-group:/aws/codebuild/${local.prefix}-deployment"
  buildspec_object_arn          = "arn:aws:s3:::${local.prefix}-buildspec/deployment.yml"
  project_archives_bucket_arn   = "arn:aws:s3:::${local.prefix}-project-archives"
  state_backend_bucket_arn      = "arn:aws:s3:::${local.prefix}-tf-state"
  lock_table_arn                = "arn:aws:dynamodb:us-east-1:${local.account}:table/${local.prefix}-tf-lock"
  extra_protected_name_prefixes = var.extra_protected_name_prefixes
  legacy_iam_arns               = var.legacy_iam_arns
  own_guardrail_arns            = var.own_guardrail_arns
  isolated_deployment_ids       = var.isolated_deployment_ids
  foundation_distribution_arns  = ["arn:aws:cloudfront::${local.account}:distribution/EFOUNDATION001"]
  gateway_distribution_arns     = ["arn:aws:cloudfront::${local.account}:distribution/EGATEWAY000001"]

  control = {
    cognito_user_pool_arns       = ["arn:aws:cognito-idp:us-east-1:${local.account}:userpool/us-east-1_CONTROL01"]
    cloudfront_distribution_arns = ["arn:aws:cloudfront::${local.account}:distribution/ECONTROL000001"]
    api_gateway_ids              = ["ctlapi0001"]
    vpc_link_ids                 = ["ctllink001"]
    agentcore_arns               = ["arn:aws:bedrock-agentcore:us-east-1:${local.account}:registry/ctlregistry"]
    other_arns                   = ["arn:aws:cloudfront::${local.account}:origin-access-control/ECONTROLOAC001"]
    vpc_ids                      = ["vpc-0control"]
    dns_names                    = ["console.example.com", "api.console.example.com"]
  }
}

output "policies" {
  value = { for name, m in module.authority : name => m.policies }
}
