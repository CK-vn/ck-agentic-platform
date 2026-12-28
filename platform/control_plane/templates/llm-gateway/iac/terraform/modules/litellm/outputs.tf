output "gateway_endpoint" {
  description = "Gateway HTTPS origin for inference and authorized control-plane callers."
  value       = local.private_mode ? "https://${aws_route53_record.private_gateway[0].name}" : "https://${aws_cloudfront_distribution.litellm[0].domain_name}"
}

output "admin_ui_url" {
  description = "LiteLLM admin UI URL via CloudFront"
  value       = local.private_mode ? null : "https://${aws_cloudfront_distribution.litellm[0].domain_name}/ui"
}

output "cloudfront_distribution_id" {
  description = "CloudFront distribution ID (for invalidations)"
  value       = one(aws_cloudfront_distribution.litellm[*].id)
}

output "cloudfront_domain_name" {
  description = "CloudFront distribution domain name"
  value       = one(aws_cloudfront_distribution.litellm[*].domain_name)
}

output "alb_dns_name" {
  description = "AWS ALB DNS name used to verify the ingress chain."
  value       = aws_lb.litellm.dns_name
}

output "origin_verify_secret" {
  description = "Shared secret for x-origin-verify header (used by CloudFront origin config)"
  value       = one(random_password.origin_verify[*].result)
  sensitive   = true
}

output "master_key_secret_arn" {
  description = "Secrets Manager ARN holding the LiteLLM master key"
  value       = local.master_key_secret_arn
}

output "config_parameter_name" {
  description = "SSM parameter holding the rendered LiteLLM config.yaml"
  value       = aws_ssm_parameter.config.name
}

output "audit_log_group_name" {
  description = "CloudWatch log group for LiteLLM request + audit logs"
  value       = aws_cloudwatch_log_group.litellm.name
}

output "cluster_name" {
  description = "ECS cluster name (used by the backend to trigger redeploys)"
  value       = aws_ecs_cluster.litellm.name
}

output "service_name" {
  description = "ECS service name"
  value       = aws_ecs_service.litellm.name
}

output "cluster_arn" {
  description = "ECS cluster ARN (exact-scope IAM and registry binding for the CK control plane)"
  value       = aws_ecs_cluster.litellm.arn
}

output "service_arn" {
  description = "ECS service ARN (the service resource id is its ARN)"
  value       = aws_ecs_service.litellm.id
}

output "config_parameter_arn" {
  description = "SSM parameter ARN holding the rendered LiteLLM config.yaml"
  value       = aws_ssm_parameter.config.arn
}

output "ingress_mode" {
  description = "Ingress convention used by Secure discovery."
  value       = local.private_mode ? "private_alb" : "cloudfront"
}

output "alb_arn" {
  description = "Private gateway ALB ARN used by Secure discovery."
  value       = local.private_mode ? aws_lb.litellm.arn : null
}

output "private_dns_zone_id" {
  description = "Private hosted zone ID used by Secure discovery."
  value       = one(aws_route53_record.private_gateway[*].zone_id)
}

output "private_certificate_arn" {
  description = "Private gateway's configured TLS certificate ARN."
  value       = local.private_mode ? aws_lb_listener.https[0].certificate_arn : null
}
