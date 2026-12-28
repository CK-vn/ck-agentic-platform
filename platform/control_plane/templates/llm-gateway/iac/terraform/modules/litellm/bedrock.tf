data "aws_partition" "current" {}

locals {
  private_models           = local.private_mode ? var.private_ingress.models : {}
  create_bedrock_endpoints = local.private_mode ? var.private_ingress.create_bedrock_endpoints : true
  bedrock_arn_prefix       = "arn:${data.aws_partition.current.partition}:bedrock"
  private_guardrail_arn    = "${local.bedrock_arn_prefix}:${data.aws_region.current.region}:${data.aws_caller_identity.current.account_id}:guardrail/${var.attach_guardrail_id}"

  destination_models = toset(flatten([for profile in data.aws_bedrock_inference_profile.private_models : profile.models[*].model_arn]))
  # Bedrock authorizes the source-region model even when the profile cannot route there.
  source_models = toset([
    for arn in local.destination_models :
    "${local.bedrock_arn_prefix}:${data.aws_region.current.region}::${split("::", arn)[1]}"
  ])
}

data "aws_bedrock_inference_profile" "private_models" {
  for_each             = local.private_models
  inference_profile_id = each.value.profile_arn

  lifecycle {
    postcondition {
      condition = (
        self.status == "ACTIVE" && self.inference_profile_arn == each.value.profile_arn &&
        toset([for model in self.models : model.model_arn]) == each.value.model_arns
      )
      error_message = "The active Bedrock inference profile and all its destination model ARNs must match the approved list."
    }
  }
}

# -----------------------------------------------------------------------------
# Bedrock private connectivity
#
# Two AWS PrivateLink interface endpoints so every LiteLLM -> Bedrock call
# stays on the AWS backbone instead of going out via NAT Gateway to the
# public bedrock-runtime API:
#
#   * com.amazonaws.<region>.bedrock-runtime  — InvokeModel*, Converse*
#   * com.amazonaws.<region>.bedrock          — listFoundationModels, getModel,
#                                               ApplyGuardrail
#
# Benefits over public path:
#   * Tokens never traverse the public internet
#   * Lower latency (single AWS hop)
#   * Zero NAT egress charges on Bedrock traffic — the dominant gateway cost
#   * Route 53 private DNS resolves bedrock-runtime.<region>.amazonaws.com to
#     the endpoint ENIs automatically (no SDK changes needed in LiteLLM)
# -----------------------------------------------------------------------------

resource "aws_security_group" "bedrock_endpoint" {
  count = local.create_bedrock_endpoints ? 1 : 0
  name  = "${var.name}-bedrock-endpoint"
  # AWS SG description allowlist excludes > and a few other characters.
  # Keep this string ASCII and inside: a-zA-Z0-9. _-:/()#,@[]+=&;{}!$*
  description = "LiteLLM ECS tasks to Bedrock VPC endpoints"
  vpc_id      = var.vpc_id

  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.ecs_tasks.id]
    description     = "HTTPS from LiteLLM ECS tasks"
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(local.common_tags, { Name = "${local.tag_name} Bedrock Endpoint" })
}

resource "aws_vpc_endpoint" "bedrock_runtime" {
  count               = local.create_bedrock_endpoints ? 1 : 0
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.bedrock-runtime"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.private_subnet_ids
  security_group_ids  = [aws_security_group.bedrock_endpoint[0].id]
  private_dns_enabled = true

  tags = merge(local.common_tags, { Name = "${local.tag_name} bedrock-runtime" })
}

resource "aws_vpc_endpoint" "bedrock" {
  count               = local.create_bedrock_endpoints ? 1 : 0
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.bedrock"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.private_subnet_ids
  security_group_ids  = [aws_security_group.bedrock_endpoint[0].id]
  private_dns_enabled = true

  tags = merge(local.common_tags, { Name = "${local.tag_name} bedrock" })
}

moved {
  from = aws_security_group.bedrock_endpoint
  to   = aws_security_group.bedrock_endpoint[0]
}

moved {
  from = aws_vpc_endpoint.bedrock_runtime
  to   = aws_vpc_endpoint.bedrock_runtime[0]
}

moved {
  from = aws_vpc_endpoint.bedrock
  to   = aws_vpc_endpoint.bedrock[0]
}
