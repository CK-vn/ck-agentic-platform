# ============================================================================
# Three builds, three authorities (review finding N8)
# ============================================================================
# Template code runs with the project's service role, so each project's role is what its
# templates may do. `modules/build_authority` writes the policies; docs/secure-build-boundary.md
# explains them.
#
#   shared      catalog and customer templates: untrusted code
#   gateway     only the platform's llm-gateway bundle
#   foundation  only the platform's foundation-stack bundle; it reads the staged Langfuse
#               password and the Docker Hub credentials, which no other template may
#
# The state machine picks the project from the template id, and the buildspec checks it again.

locals {
  builds = {
    shared     = { project = "${var.name_prefix}-deployment", role = "${var.name_prefix}-codebuild-role", template_id = "" }
    gateway    = { project = "${var.name_prefix}-gateway-deployment", role = "${var.name_prefix}-gateway-codebuild-role", template_id = "llm-gateway" }
    foundation = { project = "${var.name_prefix}-foundation-deployment", role = "${var.name_prefix}-foundation-codebuild-role", template_id = "foundation-stack" }
  }
}

moved {
  from = aws_cloudwatch_log_group.codebuild
  to   = aws_cloudwatch_log_group.codebuild["shared"]
}

moved {
  from = aws_iam_role.codebuild
  to   = aws_iam_role.codebuild["shared"]
}

moved {
  from = aws_codebuild_project.deployment
  to   = aws_codebuild_project.deployment["shared"]
}

resource "aws_cloudwatch_log_group" "codebuild" {
  for_each = local.builds

  name              = "/aws/codebuild/${each.value.project}"
  retention_in_days = 14

  tags = merge(var.tags, {
    Name = "${each.value.project}-logs"
  })
}

resource "aws_iam_role" "codebuild" {
  for_each = local.builds

  name = each.value.role

  # Only this account's CodeBuild, and only for this role's own project.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "codebuild.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:aws:codebuild:*:${var.account_id}:project/${each.value.project}" }
        }
      }
    ]
  })

  tags = var.tags
}

# An empty list protects nothing, so say it at every plan.
check "peer_lists" {
  assert {
    condition     = length(var.peer_networks) > 0
    error_message = "peer_networks is empty: the shared build places nothing in any network, and the backend starts none of its builds. List every deployed gateway and foundation."
  }
  assert {
    condition     = length(var.gateway_distribution_arns) >= length([for n in values(var.peer_networks) : n if n.authority == "gateway"])
    error_message = "Fewer gateway_distribution_arns than gateways in peer_networks: a missing distribution is closed to the shared build only if it carries the Module tag."
  }
  assert {
    condition     = length(var.foundation_distribution_arns) >= length([for n in values(var.peer_networks) : n if n.authority == "foundation"])
    error_message = "Fewer foundation_distribution_arns than foundations in peer_networks: a missing distribution is closed to other builds only if it carries the Module tag."
  }
}

module "authority" {
  source   = "../build_authority"
  for_each = local.builds

  authority                     = each.key
  name_prefix                   = var.name_prefix
  account_id                    = var.account_id
  role_name                     = aws_iam_role.codebuild[each.key].name
  log_group_arn                 = "arn:aws:logs:${data.aws_region.current.name}:${var.account_id}:log-group:/aws/codebuild/${each.value.project}"
  buildspec_object_arn          = "arn:aws:s3:::${local.buildspec_bucket}/${local.buildspec_key}"
  project_archives_bucket_arn   = var.project_archives_bucket_arn
  state_backend_bucket_arn      = var.state_backend_bucket_arn
  lock_table_arn                = var.lock_table_arn
  control                       = var.control
  extra_protected_name_prefixes = var.extra_protected_name_prefixes
  peer_networks                 = var.peer_networks
  gateway_distribution_arns     = var.gateway_distribution_arns
  foundation_distribution_arns  = var.foundation_distribution_arns
  isolated_deployment_ids       = var.isolated_deployment_ids
  own_guardrail_arns            = var.own_guardrail_arns
  signing_secret_arn            = startswith(var.signing_secrets[each.key], "arn:") ? var.signing_secrets[each.key] : ""
  legacy_iam_arns               = var.legacy_iam_arns
  tags                          = var.tags
}

# ============================================================================
# Buildspec on S3 — escape hatch for the 25.6 KB inline buildspec limit
# ============================================================================
# CodeBuild inline buildspecs (source.buildspec = "<yaml>") are capped at
# 25,600 bytes by the UpdateProject API. Sourcing from S3 raises the ceiling
# to 1 MB. Terraform re-uploads on any content change (via filemd5), and
# CodeBuild reads the current object version at build start — no manual
# sync needed. This object is what checks the approved digest, so no build may write it:
# the build roles are denied by their own policy and again by the bucket policy below.

locals {
  buildspec_bucket = "${var.name_prefix}-buildspec"
  buildspec_key    = "deployment.yml"
}

resource "aws_s3_bucket" "buildspec" {
  bucket        = local.buildspec_bucket
  force_destroy = true
  tags          = var.tags
}

resource "aws_s3_bucket_versioning" "buildspec" {
  bucket = aws_s3_bucket.buildspec.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "buildspec" {
  bucket                  = aws_s3_bucket.buildspec.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "buildspec" {
  bucket = aws_s3_bucket.buildspec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Reading is left alone: CodeBuild fetches the buildspec with these roles.
        Sid       = "NoBuildWritesTheBuildspec"
        Effect    = "Deny"
        Principal = "*"
        NotAction = ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketLocation"]
        Resource  = ["arn:aws:s3:::${local.buildspec_bucket}", "arn:aws:s3:::${local.buildspec_bucket}/*"]
        Condition = {
          ArnLike = {
            "aws:PrincipalArn" = concat(
              [for b in local.builds : "arn:aws:iam::${var.account_id}:role/${b.role}"],
              ["arn:aws:iam::${var.account_id}:role/ck-build/*"],
            )
          }
        }
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.buildspec]
}

resource "aws_s3_object" "buildspec" {
  bucket       = aws_s3_bucket.buildspec.id
  key          = local.buildspec_key
  content      = file("${path.module}/buildspec.yml")
  content_type = "application/x-yaml"
  etag         = filemd5("${path.module}/buildspec.yml")
}

# ============================================================================
# CodeBuild Project
# ============================================================================

resource "aws_codebuild_project" "deployment" {
  for_each = local.builds

  name                   = each.value.project
  description            = each.value.template_id == "" ? "Executes IaC commands for AVA deployments" : "Deploys the platform's ${each.value.template_id} bundle and nothing else"
  service_role           = aws_iam_role.codebuild[each.key].arn
  build_timeout          = 60
  concurrent_build_limit = 10

  artifacts {
    type = "NO_ARTIFACTS"
  }

  environment {
    compute_type                = var.compute_type
    image                       = "aws/codebuild/amazonlinux2-aarch64-standard:3.0"
    type                        = "ARM_CONTAINER"
    image_pull_credentials_type = "CODEBUILD"
    privileged_mode             = each.key != "gateway" # it builds no image

    # What the buildspec checks the request against. The state machine does not override these,
    # and nobody else may start this project.
    environment_variable {
      name  = "BUILD_AUTHORITY"
      value = each.key
    }

    environment_variable {
      name  = "BUILD_TEMPLATE_ID"
      value = each.value.template_id
    }

    environment_variable {
      name  = "BUILD_IAM_PATH"
      value = module.authority[each.key].iam_path
    }

    environment_variable {
      name  = "BUILD_PERMISSIONS_BOUNDARY"
      value = module.authority[each.key].permissions_boundary_arn
    }

    environment_variable {
      name  = "CONTROL_PLANE_REGION"
      value = data.aws_region.current.name
    }

    environment_variable {
      name  = "ENVIRONMENT"
      value = var.environment
    }

    environment_variable {
      name  = "LOCK_TABLE"
      value = "${var.name_prefix}-tf-lock"
    }

    environment_variable {
      name  = "AGENT_REGISTRY_ARN"
      value = var.agent_registry_arn
    }

    # The key of the edge gate this build's template deploys. The shared build gets the key of the
    # FSI apps under its old name; it cannot read the other two.
    environment_variable {
      name  = each.key == "shared" ? "AVA_FSI_APP_SIGNING_SECRET" : "AVA_EDGE_SIGNING_SECRET"
      value = var.signing_secrets[each.key]
      type  = "SECRETS_MANAGER"
    }

    environment_variable {
      name  = "AVA_UI_LOGIN_URL"
      value = var.ava_ui_login_url
    }
  }

  source {
    type      = "NO_SOURCE"
    buildspec = "arn:aws:s3:::${aws_s3_bucket.buildspec.bucket}/${aws_s3_object.buildspec.key}"
  }


  logs_config {
    cloudwatch_logs {
      group_name = aws_cloudwatch_log_group.codebuild[each.key].name
      status     = "ENABLED"
    }
  }

  tags = merge(var.tags, {
    Name = each.value.project
  })

  # A build must never start with a role that has rights and no guard.
  depends_on = [module.authority]
}

data "aws_region" "current" {}
