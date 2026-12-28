# Holds the images of earlier gateway versions, so a service that rolls back can still pull
# them. Nothing is pushed here any more and nothing new runs from it (review F6): the image
# comes from the release repository below, by digest.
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
  # bytes. The Dockerfile, the source tag, secure.guardrails.expected_image_tag and
  # backend/scripts/verify-litellm-overlay-image.sh all read this file.
  upstream = jsondecode(file("${local.runtime_dir}/litellm-upstream.json"))
  # Names the reviewed SOURCES: the Dockerfile and every copied file. Anybody can compute it
  # and anybody with ECR rights can push under it, so it never selects or proves an image.
  runtime_sha = substr(sha256(join("", [
    filesha256("${local.runtime_dir}/Dockerfile"),
    filesha256("${local.runtime_dir}/ck_secure_guardrails.py"),
    filesha256("${local.runtime_dir}/ck_coding_decision_event.py"),
    filesha256("${local.runtime_dir}/ck_responses_parser.py"),
    filesha256("${local.runtime_dir}/ck_responses_wire.py"),
    filesha256("${local.runtime_dir}/ck_protected_readiness.py"),
    filesha256("${local.runtime_dir}/litellm-upstream.json"),
  ])), 0, 12)
  image_tag = "${local.upstream.version}-ck-${local.runtime_sha}"

  # The released IMAGE, by digest: written by backend/scripts/release-litellm-overlay.sh and
  # reviewed in git, which no template build can write. This job does not build or push it.
  release = var.overlay_release != null ? var.overlay_release : jsondecode(file("${path.module}/../../../../litellm-overlay-release.json"))
  overlay_image = join("", [
    "${data.aws_caller_identity.current.account_id}.dkr.ecr.${data.aws_region.current.region}.amazonaws.com/",
    "${try(local.release.repository, "")}@${try(local.release.digest, "")}",
  ])
}

# Read-only: stop before ECS is touched when this account and region do not hold the released
# bytes. Looked up by digest, so an image under any tag cannot answer for them; a missing image
# and a refused lookup both fail the deploy. There is no build and no push to fall back to.
resource "null_resource" "released_image" {
  triggers = {
    image = local.overlay_image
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
    precondition {
      condition     = can(regex("^sha256:[0-9a-f]{64}$", local.release.digest)) && can(regex("^[a-z0-9]+([._/-][a-z0-9]+)*$", local.release.repository))
      error_message = "No gateway image is released: litellm-overlay-release.json has no exact digest. An administrator must run backend/scripts/release-litellm-overlay.sh and merge the record. A tag is never used instead."
    }
    precondition {
      condition     = try(local.release.source_tag, "") == local.image_tag
      error_message = "The released gateway image was built from other sources than this template's runtime files. Release it again with backend/scripts/release-litellm-overlay.sh."
    }
  }

  provisioner "local-exec" {
    command = <<-EOT
      set -e
      FOUND=$(aws ecr describe-images --region "${data.aws_region.current.region}" \
        --registry-id "${data.aws_caller_identity.current.account_id}" --repository-name "${local.release.repository}" \
        --image-ids imageDigest="${local.release.digest}" --query 'imageDetails[0].imageDigest' --output text) || FOUND=""
      if [ "$FOUND" != "${local.release.digest}" ]; then
        echo "The released gateway image ${local.overlay_image} could not be confirmed in this account and region; nothing was deployed. Publish it with backend/scripts/release-litellm-overlay.sh, or allow ecr:DescribeImages on that repository." >&2
        exit 1
      fi
      echo "Released gateway image confirmed: ${local.overlay_image}"
    EOT
  }
}
