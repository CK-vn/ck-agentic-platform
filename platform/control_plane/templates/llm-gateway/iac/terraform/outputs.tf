output "gateway_endpoint" {
  description = "Gateway HTTPS origin. Use as LLM_GATEWAY_BASE_URL for agents."
  value       = module.litellm.gateway_endpoint
}

output "cluster_name" {
  description = "ECS cluster used for gateway operations"
  value       = module.litellm.cluster_name
}

output "service_name" {
  description = "ECS service used for gateway operations"
  value       = module.litellm.service_name
}

output "admin_ui_url" {
  description = "LiteLLM admin UI URL via CloudFront (Cognito-protected when SSO enabled)"
  value       = module.litellm.admin_ui_url
}

output "cloudfront_distribution_id" {
  description = "CloudFront distribution ID fronting the gateway"
  value       = module.litellm.cloudfront_distribution_id
}

output "alb_dns_name" {
  description = "AWS ALB DNS name used to verify the ingress chain."
  value       = module.litellm.alb_dns_name
}

output "master_key_secret_arn" {
  description = "Secrets Manager ARN holding the LiteLLM master key"
  value       = module.litellm.master_key_secret_arn
}

output "config_parameter_name" {
  description = "SSM Parameter holding the rendered LiteLLM config.yaml"
  value       = module.litellm.config_parameter_name
}

output "vpc_id" {
  description = "VPC ID the gateway runs in"
  value       = local.vpc_id
}

output "private_subnet_ids" {
  description = "Private subnet IDs the gateway tasks attach to"
  value       = local.private_subnet_ids
}

output "model_list_endpoint" {
  description = "OpenAI-compatible /v1/models endpoint for discovery"
  value       = "${module.litellm.gateway_endpoint}/v1/models"
}

output "audit_log_group_name" {
  description = "CloudWatch log group for LiteLLM audit / request logs"
  value       = module.litellm.audit_log_group_name
}

output "cluster_arn" {
  description = "ECS cluster ARN. Lets the CK integration registry bind this gateway without guessing names."
  value       = module.litellm.cluster_arn
}

output "service_arn" {
  description = "ECS service ARN for the gateway service"
  value       = module.litellm.service_arn
}

output "config_parameter_arn" {
  description = "SSM parameter ARN holding the rendered LiteLLM config.yaml"
  value       = module.litellm.config_parameter_arn
}

output "ingress_mode" {
  description = "Ingress convention used by Secure discovery."
  value       = module.litellm.ingress_mode
}

output "alb_arn" {
  description = "Private gateway ALB ARN used by Secure discovery."
  value       = module.litellm.alb_arn
}

output "private_dns_zone_id" {
  description = "Private hosted zone ID used by Secure discovery."
  value       = module.litellm.private_dns_zone_id
}

output "private_certificate_arn" {
  description = "Private gateway TLS certificate ARN used by Secure discovery."
  value       = module.litellm.private_certificate_arn
}
