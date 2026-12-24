resource "aws_secretsmanager_secret" "litellm" {
  name                    = "${var.name}-secrets"
  recovery_window_in_days = 0
  tags                    = merge(local.common_tags, { Name = "${local.tag_name} Secrets" })
}

locals {
  # Runtime reference wins. When it is set the module secret carries no master key, so
  # no plaintext master key is written to Terraform state by THIS stack. Legacy stacks
  # that still pass master_key keep it in state (sensitive) until they are migrated.
  master_key_value_from = var.master_key_secret_arn != "" ? "${var.master_key_secret_arn}:master_key::" : "${aws_secretsmanager_secret.litellm.arn}:master_key::"
  master_key_secret_arn = var.master_key_secret_arn != "" ? var.master_key_secret_arn : aws_secretsmanager_secret.litellm.arn
}

resource "aws_secretsmanager_secret_version" "litellm" {
  secret_id = aws_secretsmanager_secret.litellm.id

  lifecycle {
    precondition {
      condition     = (var.master_key == "") != (var.master_key_secret_arn == "")
      error_message = "Set exactly one of master_key (legacy) or master_key_secret_arn."
    }
  }

  secret_string = jsonencode({
    master_key        = var.master_key
    postgres_password = random_password.postgres_password.result
    redis_password    = random_password.redis_password.result
    salt              = random_bytes.salt.base64
    # The whole URL, because LiteLLM takes no separate password. It used to be a plain variable of the
    # task definition, which every principal with ecs:DescribeTaskDefinition can read.
    database_url = "postgresql://litellm:${random_password.postgres_password.result}@${aws_rds_cluster.postgres.endpoint}:5432/litellm"
  })
}

# Optional Cognito SSO client (admin UI)
resource "aws_cognito_user_pool_client" "litellm" {
  count           = local.enable_sso ? 1 : 0
  name            = "${var.name}-litellm-sso"
  user_pool_id    = var.cognito_user_pool_id
  generate_secret = true

  allowed_oauth_flows                  = ["code"]
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_scopes                 = ["openid", "email", "profile"]
  supported_identity_providers         = ["COGNITO"]

  callback_urls = ["https://${aws_lb.litellm.dns_name}/sso/callback"]
  logout_urls   = ["https://${aws_lb.litellm.dns_name}"]

  explicit_auth_flows = [
    "ALLOW_REFRESH_TOKEN_AUTH",
    "ALLOW_USER_SRP_AUTH",
  ]
}
