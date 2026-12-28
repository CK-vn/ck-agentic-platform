#!/usr/bin/env bash
# Build the CK Secure LiteLLM overlay image (templates/llm-gateway/runtime/Dockerfile, FROM the pinned release) from an IMMUTABLE git ref
# and run the black-box probe INSIDE it: the module loads from the image's config directory on the pinned LiteLLM, the stack's own startup and
# readiness commands pass, and blocked / anonymized / streamed / cached requests behave, against Bedrock and model fakes served inside
# the container.
#
# Isolation: build context = `git archive <ref>` of runtime/ only; the probe goes in with `docker cp` (no bind mount); the container runs with
# `--network none`, no inherited environment, no credentials, no volumes, no auth profile. The base image is pulled from the registry (a build
# input, like any build); nothing is pushed and no AWS, Bedrock or model endpoint is contacted.
#
# Exit codes: 0 pass | 1 build or probe failed | 2 cannot be set up | 3 PENDING: no Docker daemon, NOTHING verified.
# Env: REF (default HEAD)  PLATFORM (default linux/amd64: the stack pins X86_64 Fargate)  DOCKER  KEEP_IMAGE=1
# Arguments are passed to `docker build`. The upstream release and digest are NOT options: they come from the ref's own
# runtime/litellm-upstream.json, the pin Terraform builds production from, so this never verifies other bytes than production runs.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel 2>/dev/null)" || { echo "setup error: not inside a git checkout" >&2; exit 2; }
ref="${REF:-HEAD}"
sha="$(git -C "$repo" rev-parse --verify "$ref^{commit}" 2>/dev/null)" || { echo "setup error: $ref is not a commit" >&2; exit 2; }
platform="${PLATFORM:-linux/amd64}"
rt="platform/control_plane/templates/llm-gateway/runtime"
probe_path="platform/control_plane/backend/scripts/litellm_overlay_probe.py"
reader_path="platform/control_plane/backend/src/secure/litellm_pin.py"
for path in "$probe_path" "$reader_path"; do
    git -C "$repo" cat-file -e "$sha:$path" 2>/dev/null || { echo "setup error: $ref has no $path" >&2; exit 2; }
done
for f in ck_secure_guardrails.py litellm-upstream.json; do
  git -C "$repo" cat-file -e "$sha:$rt/$f" 2>/dev/null || { echo "setup error: $ref has no $rt/$f" >&2; exit 2; }
done
module_sha256="$(git -C "$repo" cat-file blob "$sha:$rt/ck_secure_guardrails.py" | shasum -a 256 | cut -d' ' -f1)"
pin_sha256="$(git -C "$repo" cat-file blob "$sha:$rt/litellm-upstream.json" | shasum -a 256 | cut -d' ' -f1)"

DOCKER="${DOCKER:-docker}"
ctx="$(mktemp -d)"; tag="litellm-overlay-verify:$(printf %.12s "$sha")"; ctr=""; built=""
cleanup() { rm -rf "$ctx"; [ -z "$ctr" ] || "$DOCKER" rm -f "$ctr" >/dev/null 2>&1 || true; [ -z "$built" ] || [ "${KEEP_IMAGE:-}" = 1 ] || "$DOCKER" rmi -f "$tag" >/dev/null 2>&1 || true; }
trap cleanup EXIT

git -C "$repo" archive "$sha" "$rt" "$probe_path" "$reader_path" | tar -x -C "$ctx"
probe="$ctx/$probe_path"
reader="$ctx/$reader_path"
pinned="$(python3 -I "$reader" "$ctx/$rt")" || { echo "setup error: $ref does not pin exact upstream bytes" >&2; exit 2; }
read -r version digest production_tag <<<"$pinned"
overlay_files="$(python3 -I -c '
import runpy
import sys

source = runpy.run_path(sys.argv[1])
print("\n".join(name for name in source["OVERLAY_FILES"] if name != "Dockerfile"))
' "$reader")"

if ! "$DOCKER" info >/dev/null 2>&1; then
  echo "PENDING: no Docker daemon is reachable. The overlay image was NOT built and NOTHING was verified in an image." >&2
  exit 3
fi

echo "ref $ref = $sha"
echo "tree  $rt = $(git -C "$repo" rev-parse "$sha:$rt")"
echo "module sha256 = $module_sha256"
echo "pin    sha256 = $pin_sha256"
echo "production image tag = $production_tag"

# The pinned arguments come last: they win over anything passed in.
built=1
"$DOCKER" build "$@" --platform "$platform" --build-arg LITELLM_VERSION="$version" --build-arg LITELLM_DIGEST="$digest" -t "$tag" "$ctx/$rt" \
  || { echo "FAILED: the overlay image did not build" >&2; exit 1; }
echo "image $("$DOCKER" image inspect --format 'id={{.Id}} os/arch={{.Os}}/{{.Architecture}} size={{.Size}}' "$tag")"
echo "base  ghcr.io/berriai/litellm-database:$version@$digest"

# Mapping the Bedrock runtime name to loopback is what lets the real proxy and boto3 talk to the in-container fake.
ctr="$("$DOCKER" create --platform "$platform" --network none --add-host bedrock-runtime.us-east-1.amazonaws.com:127.0.0.1 \
        --entrypoint python3 "$tag" /litellm_overlay_probe.py "$module_sha256" "$pin_sha256")"
while IFS= read -r name; do
    "$DOCKER" cp "$ctr:/etc/litellm/$name" "$ctx/image-file"
    cmp -s "$ctx/$rt/$name" "$ctx/image-file" || { echo "FAILED: $name differs from $sha" >&2; exit 1; }
done <<<"$overlay_files"
"$DOCKER" cp "$probe" "$ctr:/litellm_overlay_probe.py" >/dev/null
if ! "$DOCKER" start -a "$ctr"; then echo "FAILED: the overlay probe failed inside the image" >&2; exit 1; fi
echo "OK: the overlay image verified ($sha, $platform, LiteLLM $version@$digest)"
