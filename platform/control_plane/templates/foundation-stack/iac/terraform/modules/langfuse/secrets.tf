# Generate random keys for Langfuse project initialization
resource "random_string" "langfuse_public_key_suffix" {
  length  = 32
  special = false
  upper   = false
}

resource "random_string" "langfuse_secret_key_suffix" {
  length  = 32
  special = false
  upper   = false
}

# Create the formatted keys with prefixes
locals {
  langfuse_public_key = "pk-lf-${random_string.langfuse_public_key_suffix.result}"
  langfuse_secret_key = "sk-lf-${random_string.langfuse_secret_key_suffix.result}"
}

# What the container needs once, to create the first user and project, and for single sign-on. By
# reference: whoever may call ecs:DescribeTaskDefinition reads a task's environment, and IAM cannot
# limit that call to some task definitions. A secret of its own, because langfuse_generated_keys
# below ignores changes: a new version of that secret would lose its keys.
resource "aws_secretsmanager_secret" "langfuse_init" {
  name                    = "${var.name}-init"
  recovery_window_in_days = 0
  tags = {
    Name = "${local.tag_name} Init"
  }
}

resource "aws_secretsmanager_secret_version" "langfuse_init" {
  secret_id = aws_secretsmanager_secret.langfuse_init.id
  secret_string = jsonencode({
    user_password      = var.langfuse_init_user_password
    project_secret_key = local.langfuse_secret_key
    auth_client_secret = local.enable_sso ? aws_cognito_user_pool_client.langfuse[0].client_secret : ""
  })
}

locals {
  init_secrets = [
    { name = "LANGFUSE_INIT_USER_PASSWORD", valueFrom = "${aws_secretsmanager_secret_version.langfuse_init.secret_id}:user_password::" },
    { name = "LANGFUSE_INIT_PROJECT_SECRET_KEY", valueFrom = "${aws_secretsmanager_secret_version.langfuse_init.secret_id}:project_secret_key::" },
  ]
  sso_secrets     = local.enable_sso ? [{ name = "AUTH_CUSTOM_CLIENT_SECRET", valueFrom = "${aws_secretsmanager_secret_version.langfuse_init.secret_id}:auth_client_secret::" }] : []
  sso_environment = local.enable_sso ? [] : [{ name = "AUTH_CUSTOM_CLIENT_SECRET", value = "" }]
}

# Add the generated keys to the existing secrets manager secret
resource "aws_secretsmanager_secret_version" "langfuse_generated_keys" {
  secret_id = aws_secretsmanager_secret.langfuse.id
  secret_string = jsonencode(merge(
    jsondecode(aws_secretsmanager_secret_version.langfuse.secret_string),
    {
      langfuse_public_key = local.langfuse_public_key
      langfuse_secret_key = local.langfuse_secret_key
    }
  ))

  depends_on = [aws_secretsmanager_secret_version.langfuse]

  lifecycle {
    ignore_changes = [secret_string]
  }
}
