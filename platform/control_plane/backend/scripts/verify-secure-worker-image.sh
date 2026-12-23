#!/usr/bin/env bash
# Build backend/Dockerfile.secure-worker and run the import-closure and cold-start probe INSIDE the image.
#
# Exit codes (nothing is masked by a pipe or by `|| true`, and a step that did not run is never a pass):
#   0  the image built and the probe passed inside it
#   1  the build, or the probe in the image, failed
#   2  the check could not be set up (not run from a git checkout, an input is missing)
#   3  PENDING: there is no Docker daemon. NOTHING WAS VERIFIED. This is not success.
#
# Usage (any directory):  backend/scripts/verify-secure-worker-image.sh [extra docker build args...]
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel 2>/dev/null)" || { echo "setup error: not inside a git checkout" >&2; exit 2; }
dockerfile="platform/control_plane/backend/Dockerfile.secure-worker"
probe="$here/verify_secure_worker_package.py"
[ -f "$repo/$dockerfile" ] || { echo "setup error: $dockerfile is missing" >&2; exit 2; }
[ -f "$probe" ] || { echo "setup error: $probe is missing" >&2; exit 2; }

DOCKER="${DOCKER:-docker}"
if ! "$DOCKER" info >/dev/null 2>&1; then
  echo "PENDING: no Docker daemon is reachable. The worker image was NOT built and NOTHING was verified in an image." >&2
  echo "Run backend/scripts/verify_secure_worker_package.py for the offline equivalent, and run this script on a host with Docker." >&2
  exit 3
fi

tag="secure-worker-verify:$(git -C "$repo" rev-parse --short=12 HEAD)"
"$DOCKER" build --platform linux/amd64 -f "$repo/$dockerfile" -t "$tag" "$@" "$repo" || { echo "FAILED: the image did not build" >&2; exit 1; }

# The same probe, in the image, with the image's own interpreter and the task root the image was built with. The names of src/ tell
# the probe which modules are the project's and which were installed next to them in /var/task.
names="$(cd "$repo/platform/control_plane/backend/src" && find . -mindepth 1 -maxdepth 1 \( -type d -o -name '*.py' \) ! -name __pycache__ | sed 's|^\./||; s|\.py$||' | sort | paste -sd, -)"
if ! "$DOCKER" run --rm --entrypoint /var/lang/bin/python -v "$probe:/probe/verify_secure_worker_package.py:ro" "$tag" \
    /probe/verify_secure_worker_package.py --python /var/lang/bin/python --in-image /var/task --local-names "$names" --requirements /opt/requirements.txt; then
  echo "FAILED: the probe failed inside the image" >&2
  exit 1
fi
echo "OK: the image built and the probe passed inside it"
