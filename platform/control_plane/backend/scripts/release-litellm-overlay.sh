#!/usr/bin/env bash
# Release the LiteLLM gateway overlay image: verify it, push that exact image, and record its digest in git.
#
#   AWS credentials of a release principal, then:  REF=<commit> backend/scripts/release-litellm-overlay.sh <region> [<region> ...]
#
# This is the ONLY way a new overlay image becomes runnable. Template builds never build, push or choose it: they run the
# digest in templates/llm-gateway/litellm-overlay-release.json, and this script's output takes effect only when that file is
# reviewed and merged. Run it from a trusted machine or a dedicated release job, never from the shared template build.
#
# The digest comes from the Docker client that pushed the verified image. It is never looked up by tag: a tag says who
# pushed first, not what the bytes are. The pushed tag is a label for people and nothing reads it.
#
# Prerequisite, once per account and region: infrastructure/litellm-overlay/repository.yaml.
# Exit codes: 0 released (record written, not committed) | 1 verification, push or confirmation failed | 2 cannot be set up.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: REF=<commit> $0 <region> [<region> ...]" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
template="$here/../../templates/llm-gateway"
record="$template/litellm-overlay-release.json"
DOCKER="${DOCKER:-docker}"; export DOCKER
sha="$(git -C "$here" rev-parse --verify "${REF:-HEAD}^{commit}")" || { echo "setup error: REF is not a commit" >&2; exit 2; }
runtime="platform/control_plane/templates/llm-gateway/runtime"
git -C "$here" diff --quiet "$sha" -- ":/$runtime" || { echo "setup error: the working tree's $runtime differs from $sha" >&2; exit 2; }
read -r _ _ source_tag <<<"$(python3 -I "$here/../src/secure/litellm_pin.py" "$template/runtime")"
repository="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["repository"])' "$record")"
[ -n "$source_tag" ] && [ -n "$repository" ] || { echo "setup error: the upstream pin or the release record cannot be read" >&2; exit 2; }
account="$(aws sts get-caller-identity --query Account --output text)" || { echo "setup error: no AWS credentials" >&2; exit 2; }

# Builds from the commit and runs every check inside the image. What is pushed below is this image, not a second build.
REF="$sha" KEEP_IMAGE=1 PLATFORM=linux/amd64 "$here/verify-litellm-overlay-image.sh" --provenance=false --sbom=false \
  || { echo "FAILED: the image did not verify; nothing was pushed" >&2; exit 1; }
verified="$("$DOCKER" image inspect --format '{{.Id}}' "litellm-overlay-verify:$(printf %.12s "$sha")")"

label="$source_tag-$(date -u +%Y%m%d%H%M%S)"
digest=""
for region in "$@"; do
  registry="$account.dkr.ecr.$region.amazonaws.com"
  target="$registry/$repository:$label"
  aws ecr get-login-password --region "$region" | "$DOCKER" login --username AWS --password-stdin "$registry" >/dev/null
  "$DOCKER" tag "$verified" "$target"
  push_log="$("$DOCKER" push --platform linux/amd64 "$target")" \
    || { echo "FAILED: the push to $registry was refused; nothing was recorded" >&2; exit 1; }
  printf '%s\n' "$push_log"
  pushed="$(sed -nE 's/^.*digest: (sha256:[0-9a-f]{64}) size: [0-9]+$/\1/p' <<<"$push_log")"
  [[ "$pushed" =~ ^sha256:[0-9a-f]{64}$ ]] \
    || { echo "FAILED: Docker reported no single digest for $target; nothing was recorded" >&2; exit 1; }
  [ -z "$digest" ] || [ "$digest" = "$pushed" ] || { echo "FAILED: $region holds other bytes ($pushed) than the first region ($digest)" >&2; exit 1; }
  digest="$pushed"
  found="$(aws ecr batch-get-image --region "$region" --registry-id "$account" --repository-name "$repository" \
             --image-ids imageDigest="$digest" --query 'images[0].[imageId.imageDigest,imageManifestMediaType]' --output text)"
  read -r found_digest media_type <<<"$found"
  if [ "$found_digest" != "$digest" ] || {
      [ "$media_type" != application/vnd.oci.image.manifest.v1+json ] &&
      [ "$media_type" != application/vnd.docker.distribution.manifest.v2+json ]
    }; then
    echo "FAILED: $registry/$repository does not hold $digest as a single-platform manifest" >&2
    exit 1
  fi
  echo "released $registry/$repository@$digest (label $label)"
done

printf '{\n  "repository": "%s",\n  "source_tag": "%s",\n  "digest": "%s"\n}\n' "$repository" "$source_tag" "$digest" > "$record"
echo "Wrote $record from commit $sha. It has no effect until it is reviewed and merged."
