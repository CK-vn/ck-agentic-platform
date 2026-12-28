locals {
  inference_cidrs = local.private_mode ? var.private_ingress.inference_cidrs : toset([])
  admin_cidrs     = local.private_mode ? sort(tolist(var.private_ingress.admin_cidrs)) : []
  # Two CIDRs overlap when they share a network at the length of the wider prefix.
  private_cidrs_disjoint = length(local.inference_cidrs) > 0 && length(local.admin_cidrs) > 0 && alltrue(flatten([
    for developer in local.inference_cidrs : [
      for admin in local.admin_cidrs : try(
        cidrhost("${split("/", developer)[0]}/${min(split("/", developer)[1], split("/", admin)[1])}", 0) !=
        cidrhost("${split("/", admin)[0]}/${min(split("/", developer)[1], split("/", admin)[1])}", 0) &&
        can(cidrnetmask(developer)) && can(cidrnetmask(admin)), false,
      )
    ]
  ]))
}

data "aws_subnet" "private_gateway" {
  for_each = local.private_mode ? var.private_ingress.subnet_ids : toset([])
  id       = each.value
}

data "aws_route53_zone" "private_gateway" {
  count        = local.private_mode ? 1 : 0
  name         = var.private_ingress.hosted_zone_name
  private_zone = true
  vpc_id       = var.vpc_id
}

resource "aws_route53_record" "private_gateway" {
  count   = local.private_mode ? 1 : 0
  zone_id = data.aws_route53_zone.private_gateway[0].zone_id
  name    = var.private_ingress.hostname
  type    = "A"

  alias {
    name                   = aws_lb.litellm.dns_name
    zone_id                = aws_lb.litellm.zone_id
    evaluate_target_health = true
  }

  lifecycle {
    precondition {
      condition = (
        data.aws_route53_zone.private_gateway[0].zone_id == var.private_ingress.hosted_zone_id &&
        endswith(var.private_ingress.hostname, ".${trimsuffix(data.aws_route53_zone.private_gateway[0].name, ".")}") &&
        can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.private_ingress.hostname))
      )
      error_message = "Private gateway requires a lowercase hostname beneath the approved private zone in the gateway VPC."
    }
  }
}

# Use the connection source address for management access. The gateway still
# authenticates the operator on its admin routes.
resource "aws_lb_listener_rule" "private_admin" {
  count        = length(local.admin_cidrs)
  listener_arn = aws_lb_listener.https[0].arn
  priority     = 100 + count.index

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.litellm.arn
  }

  condition {
    source_ip {
      values = [local.admin_cidrs[count.index]]
    }
  }
}

# Exact method and path allowlists for coding clients and OpenAI-compatible agents.
# Everything else reaches the listener's fixed 403 for inference-only networks.
resource "aws_lb_listener_rule" "private_inference" {
  for_each = local.private_mode ? {
    GET  = ["/v1/models"]
    POST = ["/v1/chat/completions", "/v1/messages", "/v1/responses"]
  } : {}
  listener_arn = aws_lb_listener.https[0].arn
  priority     = each.key == "GET" ? 10 : 11

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.litellm.arn
  }

  condition {
    http_request_method {
      values = [each.key]
    }
  }

  condition {
    path_pattern {
      values = each.value
    }
  }
}
