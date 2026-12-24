# Private ECR mirror of ghcr.io/berriai/litellm-database — keeps the image inside
# the account and avoids GHCR rate limits.
resource "aws_ecr_repository" "litellm" {
  name = "${var.name}-litellm"
  # IMMUTABLE (Secure review R3): a tag names the reviewed overlay of the pinned upstream
  # digest, and a later push can never replace what a task definition already runs.
  image_tag_mutability = "IMMUTABLE"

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
  # The one pin (runtime/litellm-upstream.json): exact upstream image digest + reviewed SDK
  # bytes. The Dockerfile, this build, the image tag, secure.guardrails.expected_image_tag
  # and backend/scripts/verify-litellm-overlay-image.sh all read this file.
  upstream = jsondecode(file("${local.runtime_dir}/litellm-upstream.json"))
  # The tag hashes the Dockerfile, the module AND the pin, so a new upstream digest is a new
  # tag (and a new rollout revision), never the same tag over different bytes.
  runtime_sha = substr(sha256(join("", [
    filesha256("${local.runtime_dir}/Dockerfile"),
    filesha256("${local.runtime_dir}/ck_secure_guardrails.py"),
    filesha256("${local.runtime_dir}/litellm-upstream.json"),
  ])), 0, 12)
  image_tag = "${local.upstream.version}-ck-${local.runtime_sha}"
}

resource "null_resource" "push_image" {
  triggers = {
    repo_url  = aws_ecr_repository.litellm.repository_url
    version   = local.upstream.version
    digest    = local.upstream.digest
    image_tag = local.image_tag
  }

  lifecycle {
    precondition {
      condition     = var.litellm_version == local.upstream.version
      error_message = "litellm_version must equal the reviewed pin in runtime/litellm-upstream.json; a new release needs a new reviewed digest there."
    }
    precondition {
      condition     = can(regex("^sha256:[0-9a-f]{64}$", local.upstream.digest)) && can(regex("^v[0-9]+\\.[0-9]+\\.[0-9]+$", local.upstream.version))
      error_message = "runtime/litellm-upstream.json must name an exact release and a sha256 image digest; a mutable tag alone is refused."
    }
  }

  provisioner "local-exec" {
    command = <<-EOT
      set -e
      AWS_REGION="${data.aws_region.current.region}"
      ACCOUNT_ID="${data.aws_caller_identity.current.account_id}"
      REPO_URL="${aws_ecr_repository.litellm.repository_url}"
      REPO_NAME="${aws_ecr_repository.litellm.name}"
      VERSION="${local.upstream.version}"
      DIGEST="${local.upstream.digest}"
      TAG="${local.image_tag}"

      # Idempotent: the tag is immutable and content-derived, so an existing tag already holds
      # exactly this overlay. A redeploy reuses it and never rebuilds or overwrites it.
      if aws ecr describe-images --region "$AWS_REGION" --repository-name "$REPO_NAME" --image-ids imageTag="$TAG" >/dev/null 2>&1; then
        echo "image $REPO_URL:$TAG already present, not rebuilt"
        exit 0
      fi

      aws ecr get-login-password --region "$AWS_REGION" | \
        docker login --username AWS --password-stdin "$ACCOUNT_ID.dkr.ecr.$AWS_REGION.amazonaws.com"

      # Force linux/amd64 — the ECS task definition pins
      # runtime_platform.cpu_architecture = "X86_64", so the image must match. Without
      # --platform, docker uses whichever variant matches the CodeBuild host (often ARM64
      # on Graviton runners) and the Fargate container fails with "exec format error".
      # FROM is version@digest: the reviewed upstream bytes, whatever the tag points at now.
      docker build --platform linux/amd64 \
        --build-arg LITELLM_VERSION="$VERSION" \
        --build-arg LITELLM_DIGEST="$DIGEST" \
        -t "$REPO_URL:$TAG" "${local.runtime_dir}"
      docker push "$REPO_URL:$TAG"
    EOT
  }

  depends_on = [aws_ecr_repository.litellm]
}
