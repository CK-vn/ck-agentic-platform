# =============================================================================
# Edge signing keys, one per audience (review finding L6)
# =============================================================================
# The backend verifies the caller's Cognito id_token (RS256) and then signs a short-lived token for
# one edge gate. Each gate has a key of its own, because the build that deploys a gate holds its
# key: with one key for all, a template of the shared build could sign itself into the consoles of
# Langfuse and LiteLLM.
#
#   fsi-app         every FSI app's CloudFront Function      shared build
#   langfuse-admin  the Langfuse edge function               foundation build
#   litellm-admin   the gateway console's edge function      gateway build
#
# The names are what modules/build_authority grants and denies by; they do not carry name_prefix
# because a build has to read its own. The values are only in Secrets Manager and in the Terraform
# state: ecs:DescribeTaskDefinition has no resource to limit it to, so a value in the backend's
# environment would be readable by every build.
#
# Rotation: replace the random_password, apply, then redeploy what uses that key.

resource "random_password" "fsi_app_signing_secret" {
  length  = 64
  special = false
}

resource "random_password" "edge_signing" {
  for_each = toset(["langfuse-admin", "litellm-admin"])

  length  = 64
  special = false
}

locals {
  edge_signing_values = merge(
    { fsi-app = random_password.fsi_app_signing_secret.result },
    { for audience, p in random_password.edge_signing : audience => p.result },
  )
}

resource "aws_secretsmanager_secret" "edge_signing" {
  for_each = toset(["fsi-app", "langfuse-admin", "litellm-admin"])

  name                    = "ck-edge-signing/${local.name_prefix}/${each.key}"
  description             = "Signs the backend's tokens for the ${each.key} edge gate"
  recovery_window_in_days = 0 # generated here, so nothing is lost with it

  tags = var.tags
}

resource "aws_secretsmanager_secret_version" "edge_signing" {
  for_each = aws_secretsmanager_secret.edge_signing

  secret_id     = each.value.id
  secret_string = local.edge_signing_values[each.key]
}
