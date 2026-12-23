# Private ECR mirror of ghcr.io/berriai/litellm-database — keeps the image inside
# the account and avoids GHCR rate limits.
resource "aws_ecr_repository" "litellm" {
  name                 = "${var.name}-litellm"
  image_tag_mutability = "MUTABLE"

  # Terraform destroy has repeatedly failed on this repo because it still
  # contains the mirrored litellm-database image at teardown time. force_delete
  # lets terraform delete the repo (and its images) as part of the destroy
  # plan, avoiding manual `aws ecr delete-repository --force` cleanup.
  force_delete = true

  encryption_configuration {
    encryption_type = "AES256"
  }

  image_scanning_configuration {
    scan_on_push = true
  }

  tags = merge(local.common_tags, { Name = "${local.tag_name} ECR" })
}

locals {
  runtime_dir = "${path.module}/../../../../runtime"
  # The pinned upstream release plus the CK mandatory-guardrail module. The tag changes when
  # either changes, so a task definition always names the exact overlay it runs.
  runtime_sha = substr(sha256(join("", [
    filesha256("${local.runtime_dir}/Dockerfile"),
    filesha256("${local.runtime_dir}/ck_secure_guardrails.py"),
  ])), 0, 12)
  image_tag = "${var.litellm_version}-ck-${local.runtime_sha}"
}

resource "null_resource" "push_image" {
  triggers = {
    repo_url  = aws_ecr_repository.litellm.repository_url
    version   = var.litellm_version
    image_tag = local.image_tag
  }

  provisioner "local-exec" {
    command = <<-EOT
      set -e
      AWS_REGION="${data.aws_region.current.region}"
      ACCOUNT_ID="${data.aws_caller_identity.current.account_id}"
      REPO_URL="${aws_ecr_repository.litellm.repository_url}"
      VERSION="${var.litellm_version}"
      TAG="${local.image_tag}"

      aws ecr get-login-password --region "$AWS_REGION" | \
        docker login --username AWS --password-stdin "$ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com"

      # Force linux/amd64 — the ECS task definition pins
      # runtime_platform.cpu_architecture = "X86_64", so the image must match. Without
      # --platform, docker uses whichever variant matches the CodeBuild host (often ARM64
      # on Graviton runners) and the Fargate container fails with "exec format error".
      # The overlay only adds runtime/ck_secure_guardrails.py on top of the pinned release.
      docker build --platform linux/amd64 --pull \
        --build-arg LITELLM_VERSION="$VERSION" \
        -t "$REPO_URL:$TAG" "${local.runtime_dir}"
      docker push "$REPO_URL:$TAG"
    EOT
  }

  depends_on = [aws_ecr_repository.litellm]
}
