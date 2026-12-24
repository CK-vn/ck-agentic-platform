#!/usr/bin/env bash
# Build backend/Dockerfile.secure-worker from an IMMUTABLE git ref and verify the image: the import-closure/cold-start probe inside it,
# and both handlers through the REAL Lambda entrypoint (runtime interface emulator).
#
# Isolation: the build context is `git archive <ref>` of only the files the Dockerfile copies (no working tree, no .kiro/.git/.env), the
# probe goes in with `docker cp` (no bind mount), containers run with `--network none` and NO inherited environment, credentials, volumes
# or auth profiles. Nothing is pushed. No ECR, no AWS, no vendor call: the AWS endpoints in the smoke are unreachable by construction.
#
# Exit codes (nothing is masked by a pipe or `|| true`, and a step that did not run is never a pass):
#   0  the image built, the probe passed inside it, and both handlers answered through the Lambda entrypoint
#   1  the build, the probe, or a handler smoke failed
#   2  the check could not be set up (not in a git checkout, an input is missing, the ref does not exist)
#   3  PENDING: no Docker daemon. NOTHING was verified.
#
# Usage:  scripts/verify-secure-worker-image.sh [extra docker build args...]
# Env:    REF (default HEAD)  PLATFORM (default linux/amd64, the Lambda architecture of the stack)  DOCKER  KEEP_IMAGE=1
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel 2>/dev/null)" || { echo "setup error: not inside a git checkout" >&2; exit 2; }
ref="${REF:-HEAD}"
sha="$(git -C "$repo" rev-parse --verify "$ref^{commit}" 2>/dev/null)" || { echo "setup error: $ref is not a commit" >&2; exit 2; }
platform="${PLATFORM:-linux/amd64}"
be="platform/control_plane/backend"
probe="$here/verify_secure_worker_package.py"
# Exact base image (Lambda Python 3.11, amd64 index), not a moving tag. Override with BASE_IMAGE only to verify a newer pin.
base="${BASE_IMAGE:-public.ecr.aws/lambda/python:3.11@sha256:0140f355eecd3de698dac44b989644e37ac1eb0638859eb1183f77763f6b2157}"
smoke="$here/lambda_runtime_smoke.py"
for f in "$probe" "$smoke"; do [ -f "$f" ] || { echo "setup error: $f is missing" >&2; exit 2; }; done
git -C "$repo" cat-file -e "$sha:$be/Dockerfile.secure-worker" 2>/dev/null || { echo "setup error: $ref has no $be/Dockerfile.secure-worker" >&2; exit 2; }

DOCKER="${DOCKER:-docker}"
if ! "$DOCKER" info >/dev/null 2>&1; then
  echo "PENDING: no Docker daemon is reachable. The worker image was NOT built and NOTHING was verified in an image." >&2
  echo "Run backend/scripts/verify_secure_worker_package.py for the offline equivalent, and run this script on a host with Docker." >&2
  exit 3
fi

ctx="$(mktemp -d)"
cleanup() { rm -rf "$ctx"; for c in ${containers:-}; do "$DOCKER" rm -f "$c" >/dev/null 2>&1 || true; done; [ "${KEEP_IMAGE:-}" = 1 ] || "$DOCKER" rmi -f "$tag" >/dev/null 2>&1 || true; }
tag="secure-worker-verify:$(printf %.12s "$sha")"
containers=""
trap cleanup EXIT

# The worker installs the hashed lock only; a ref without it cannot be verified (never fall back to an unhashed file).
git -C "$repo" cat-file -e "$sha:$be/requirements.lock" 2>/dev/null || { echo "setup error: $ref has no $be/requirements.lock; the worker image requires the hashed lock" >&2; exit 2; }
files=("$be/Dockerfile.secure-worker" "$be/requirements.lock" "$be/src")
git -C "$repo" archive "$sha" "${files[@]}" | tar -x -C "$ctx"
echo "ref $ref = $sha"
echo "base image $base"
for f in "${files[@]}"; do echo "tree  $f = $(git -C "$repo" rev-parse "$sha:$f")"; done

"$DOCKER" build --platform "$platform" -f "$ctx/$be/Dockerfile.secure-worker" --build-arg BASE_IMAGE="$base" --build-arg AVA_BUILD_COMMIT="$sha" -t "$tag" "$@" "$ctx" \
  || { echo "FAILED: the image did not build" >&2; exit 1; }
echo "image $("$DOCKER" image inspect --format 'id={{.Id}} os/arch={{.Os}}/{{.Architecture}} size={{.Size}}' "$tag")"
echo "base  $("$DOCKER" image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$tag") (revision label)"

# Names of src/ (the project's modules, to tell them from packages installed next to them in /var/task).
names="$(cd "$ctx/$be/src" && find . -mindepth 1 -maxdepth 1 \( -type d -o -name '*.py' \) ! -name __pycache__ | sed 's|^\./||; s|\.py$||' | sort | paste -sd, -)"

# 1. The package probe, with the image's own interpreter. No bind mount, no network, no inherited environment.
c="$("$DOCKER" create --platform "$platform" --network none --entrypoint /var/lang/bin/python "$tag" \
      /verify_secure_worker_package.py --python /var/lang/bin/python --in-image /var/task --local-names "$names" --requirements /opt/requirements.lock)"
containers="$c"
"$DOCKER" cp "$probe" "$c:/verify_secure_worker_package.py" >/dev/null
if ! "$DOCKER" start -a "$c"; then echo "FAILED: the package probe failed inside the image" >&2; exit 1; fi
"$DOCKER" rm -f "$c" >/dev/null; containers=""

# 2. Both handlers through the real Lambda entrypoint (the base image's runtime interface emulator resolves `secure.worker.<name>` itself).
# The base image's runtime interface emulator (a Go binary) intermittently dies with a Go runtime `fatal error` under amd64 emulation, before or while a
# handler runs. That says nothing about the handler, so ONLY that crash (a Go crash dump in the container log: a line starting `fatal error:` AND a
# `goroutine N` header, which the emulator, the only Go program there, prints and a Python handler does not; and no `FAIL ` line from the smoke) is
# retried, up to 3 attempts, and every retry is printed. A handler that answers wrongly prints `FAIL ` and fails at once.
# The whole log is matched with here-strings: under `pipefail` a `printf | grep -q` fails on a long dump, when grep exits before printf is done.
run_smoke() {  # <handler command> <smoke mode>
  local cmd="$1" mode="$2" name out rc attempt logs crash
  for attempt in 1 2 3; do
    name="$("$DOCKER" create --platform "$platform" --network none \
        -e AWS_ACCESS_KEY_ID=probe -e AWS_SECRET_ACCESS_KEY=probe -e AWS_REGION=us-east-1 -e AWS_DEFAULT_REGION=us-east-1 -e AWS_MAX_ATTEMPTS=1 \
        -e AWS_EC2_METADATA_DISABLED=true -e ENVIRONMENT=production -e USE_DEV_AUTH=false \
        -e SECURE_OPERATIONS_TABLE_NAME=t-ops -e SECURE_INTEGRATIONS_TABLE_NAME=t-int -e GUARDRAILS_TABLE_NAME=t-gr \
        -e SECURE_JOBS_WORKER_ENABLED=true -e SECURE_JOBS_BUCKET=probe-bucket \
        -e SECURE_JOBS_QUEUE_URL=https://sqs.us-east-1.amazonaws.com/111111111111/probe -e SECURE_JOBS_DLQ_URL=https://sqs.us-east-1.amazonaws.com/111111111111/probe-dlq \
        "$tag" "$cmd")"
    containers="$name"
    "$DOCKER" cp "$smoke" "$name:/lambda_runtime_smoke.py" >/dev/null
    "$DOCKER" start "$name" >/dev/null
    rc=0; out="$("$DOCKER" exec "$name" /var/lang/bin/python /lambda_runtime_smoke.py "$mode" 2>&1)" || rc=$?
    printf '%s\n' "$out"
    if [ "$rc" -eq 0 ]; then "$DOCKER" rm -f "$name" >/dev/null; containers=""; return 0; fi
    logs="$("$DOCKER" logs "$name" 2>&1 || true)"
    "$DOCKER" rm -f "$name" >/dev/null; containers=""
    crash="$(grep -a -m1 '^fatal error:' <<<"$logs" || true)"
    if grep -q '^FAIL ' <<<"$out" || [ -z "$crash" ] || ! grep -aqE '^goroutine [0-9]+ ' <<<"$logs"; then
      echo "FAILED: $cmd did not behave through the Lambda entrypoint ($mode)" >&2
      printf '%s\n' "$logs" | tail -40 >&2
      exit 1
    fi
    echo "RETRY $attempt/3: the runtime interface emulator itself crashed (${crash:0:120}); the handler did not answer wrongly" >&2
  done
  echo "FAILED: the runtime interface emulator crashed 3 times for $cmd ($mode); nothing was verified for this handler" >&2
  exit 1
}
run_smoke secure.worker.handler jobs
run_smoke secure.worker.maintenance_handler maintenance

echo "OK: the image built and the probe and both Lambda handlers passed inside it ($sha, $platform)"
