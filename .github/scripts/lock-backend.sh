#!/usr/bin/env bash
# Regenerate platform/control_plane/backend/requirements.lock from requirements.txt and
# requirements.constraints.txt. Existing pins are kept unless those files rule them out.
# With --check, fail if the committed lock is out of date.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../platform/control_plane/backend"

uv pip compile requirements.txt \
  --constraint requirements.constraints.txt \
  --python-version 3.11 --python-platform x86_64-manylinux_2_28 \
  --generate-hashes --quiet \
  --custom-compile-command ".github/scripts/lock-backend.sh" \
  --output-file requirements.lock >/dev/null

if [[ "${1:-}" == "--check" ]] && ! git diff --exit-code --stat -- requirements.lock; then
  echo "::error file=platform/control_plane/backend/requirements.lock::Out of date. Run .github/scripts/lock-backend.sh and commit the result."
  exit 1
fi
