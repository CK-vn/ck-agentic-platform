#!/usr/bin/env bash
# Build the CK Secure LiteLLM overlay image (templates/llm-gateway/runtime/Dockerfile, FROM the pinned release) from an IMMUTABLE git ref
# and run the black-box probe INSIDE it: the module loads from the image's config directory on LiteLLM 1.106.6, the stack's own startup and
# readiness commands pass, and blocked / anonymized / streamed / cached requests behave, against Bedrock and model fakes served inside
# the container.
#
# Isolation: build context = `git archive <ref>` of runtime/ only; the probe goes in with `docker cp` (no bind mount); the container runs with
# `--network none`, no inherited environment, no credentials, no volumes, no auth profile. The base image is pulled from the registry (a build
# input, like any build); nothing is pushed and no AWS, Bedrock or model endpoint is contacted.
#
# Exit codes: 0 pass | 1 build or probe failed | 2 cannot be set up | 3 PENDING: no Docker daemon, NOTHING verified.
# Env: REF (default HEAD)  PLATFORM (default linux/amd64: the stack pins X86_64 Fargate)  LITELLM_VERSION (default v1.106.6)  DOCKER  KEEP_IMAGE=1
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel 2>/dev/null)" || { echo "setup error: not inside a git checkout" >&2; exit 2; }
ref="${REF:-HEAD}"
sha="$(git -C "$repo" rev-parse --verify "$ref^{commit}" 2>/dev/null)" || { echo "setup error: $ref is not a commit" >&2; exit 2; }
platform="${PLATFORM:-linux/amd64}"
version="${LITELLM_VERSION:-v1.106.6}"
# Exact base image (linux/amd64 index digest of the pinned release), not a moving tag. Override with LITELLM_DIGEST only to verify a newer pin.
digest="${LITELLM_DIGEST:-sha256:7ef0e78fe00ad5ea7ea45666cc1d1f02cb7076aee69091543bf397de52db33ce}"
rt="platform/control_plane/templates/llm-gateway/runtime"
probe="$here/litellm_overlay_probe.py"
[ -f "$probe" ] || { echo "setup error: $probe is missing" >&2; exit 2; }
git -C "$repo" cat-file -e "$sha:$rt/ck_secure_guardrails.py" 2>/dev/null || { echo "setup error: $ref has no $rt/ck_secure_guardrails.py" >&2; exit 2; }
module_sha256="$(git -C "$repo" cat-file blob "$sha:$rt/ck_secure_guardrails.py" | shasum -a 256 | cut -d' ' -f1)"

DOCKER="${DOCKER:-docker}"
if ! "$DOCKER" info >/dev/null 2>&1; then
  echo "PENDING: no Docker daemon is reachable. The overlay image was NOT built and NOTHING was verified in an image." >&2
  exit 3
fi

ctx="$(mktemp -d)"; tag="litellm-overlay-verify:$(printf %.12s "$sha")"; ctr=""
cleanup() { rm -rf "$ctx"; [ -z "$ctr" ] || "$DOCKER" rm -f "$ctr" >/dev/null 2>&1 || true; [ "${KEEP_IMAGE:-}" = 1 ] || "$DOCKER" rmi -f "$tag" >/dev/null 2>&1 || true; }
trap cleanup EXIT

git -C "$repo" archive "$sha" "$rt" | tar -x -C "$ctx"
echo "ref $ref = $sha"
echo "tree  $rt = $(git -C "$repo" rev-parse "$sha:$rt")"
echo "module sha256 = $module_sha256"

"$DOCKER" build --platform "$platform" --build-arg LITELLM_VERSION="$version@$digest" -t "$tag" "$@" "$ctx/$rt" \
  || { echo "FAILED: the overlay image did not build" >&2; exit 1; }
echo "image $("$DOCKER" image inspect --format 'id={{.Id}} os/arch={{.Os}}/{{.Architecture}} size={{.Size}}' "$tag")"
echo "base  ghcr.io/berriai/litellm-database:$version@$digest"

# Mapping the Bedrock runtime name to loopback is what lets the real proxy and boto3 talk to the in-container fake.
ctr="$("$DOCKER" create --platform "$platform" --network none --add-host bedrock-runtime.us-east-1.amazonaws.com:127.0.0.1 \
        --entrypoint python3 "$tag" /litellm_overlay_probe.py "$module_sha256")"
"$DOCKER" cp "$probe" "$ctr:/litellm_overlay_probe.py" >/dev/null
if ! "$DOCKER" start -a "$ctr"; then echo "FAILED: the overlay probe failed inside the image" >&2; exit 1; fi
echo "OK: the overlay image verified ($sha, $platform, LiteLLM $version)"
