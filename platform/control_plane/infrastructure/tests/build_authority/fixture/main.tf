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

# The control plane's network, one gateway in a network of its own and one foundation in the control
# plane's, which is where the platform puts it.
variable "control_network" {
  type = any
  default = {
    vpc_ids            = ["vpc-0control"]
    subnet_ids         = ["subnet-0control1", "subnet-0control2"]
    security_group_ids = ["sg-0controltasks", "sg-0controlalb"]
  }
}

variable "peer_networks" {
  type = any
  default = {
    "gateway-1" = {
      authority          = "gateway"
      vpc_id             = "vpc-0gateway"
      subnet_ids         = ["subnet-0gateway1", "subnet-0gateway2"]
      security_group_ids = ["sg-0gatewaytasks", "sg-0gatewaydb"]
    }
    "foundation-1" = {
      authority          = "foundation"
      vpc_id             = "vpc-0control"
      subnet_ids         = ["subnet-0control1", "subnet-0control2"]
      security_group_ids = ["sg-0foundationtasks"]
    }
    "foundation-2" = {
      authority          = "foundation"
      vpc_id             = "vpc-0foundation"
      subnet_ids         = ["subnet-0foundation1"]
      security_group_ids = ["sg-0foundationdb"]
    }
  }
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
  peer_networks                 = var.peer_networks
  gateway_distribution_arns     = ["arn:aws:cloudfront::${local.account}:distribution/EGATEWAY000001"]

  control = merge(var.control_network, {
    cognito_user_pool_arns       = ["arn:aws:cognito-idp:us-east-1:${local.account}:userpool/us-east-1_CONTROL01"]
    cloudfront_distribution_arns = ["arn:aws:cloudfront::${local.account}:distribution/ECONTROL000001"]
    api_gateway_ids              = ["ctlapi0001"]
    vpc_link_ids                 = ["ctllink001"]
    agentcore_arns               = ["arn:aws:bedrock-agentcore:us-east-1:${local.account}:registry/ctlregistry"]
    other_arns                   = ["arn:aws:cloudfront::${local.account}:origin-access-control/ECONTROLOAC001"]
    dns_names                    = ["console.example.com", "api.console.example.com"]
  })
}

output "policies" {
  value = { for name, m in module.authority : name => m.policies }
}
