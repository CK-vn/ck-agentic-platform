"""The reviewed LiteLLM upstream pin of the gateway overlay image (Secure review R3).

`templates/llm-gateway/runtime/litellm-upstream.json` is the only place the upstream image is named: exact
release, image digest, and the SHA-256 of the SDK files the mandatory guardrail depends on. Terraform
(modules/litellm/ecr.tf) reads it to name the reviewed sources; this module is the Python reader, used by
`secure.guardrails.expected_image_tag` and by `scripts/verify-litellm-overlay-image.sh`, the only build.

Which IMAGE may run is a second, separate record: `litellm-overlay-release.json` next to `runtime/`, written by
`scripts/release-litellm-overlay.sh` and reviewed in git. The source tag is computable by anybody and anybody with
ECR rights can push under it, so it identifies sources and is never accepted as proof of an image (review F6).

Standard library only: the verifier runs this file directly (`python3 -I litellm_pin.py <runtime dir>`).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, NamedTuple

PIN_NAME = "litellm-upstream.json"
RELEASE_NAME = "litellm-overlay-release.json"
IMAGE = "ghcr.io/berriai/litellm-database"
#: What the tag hashes, in the order `local.runtime_sha` hashes it in ecr.tf.
OVERLAY_FILES = ("Dockerfile", "ck_secure_guardrails.py", "ck_coding_decision_event.py",
                 "ck_responses_parser.py", "ck_responses_wire.py", "ck_protected_readiness.py", PIN_NAME)
_VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SHA = re.compile(r"[0-9a-f]{64}")
_REPOSITORY = re.compile(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*")


class PinError(ValueError):
    """The upstream is not pinned to reviewed bytes. `code` is safe to show."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _is(pattern: "re.Pattern[str]", value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def read_pin(runtime: Path) -> Dict[str, Any]:
    """The validated pin. A missing file raises OSError; anything but an exact release + digest raises PinError."""
    try:
        pin = json.loads((Path(runtime) / PIN_NAME).read_bytes())
    except ValueError:
        raise PinError("runtime_pin_invalid", "the upstream pin is not valid JSON") from None
    if not isinstance(pin, dict):
        raise PinError("runtime_pin_invalid", "the upstream pin is not an object")
    files = pin.get("sdk_files_sha256")
    checks = {
        "image": pin.get("image") == IMAGE,
        "version": _is(_VERSION, pin.get("version")),
        "digest": _is(_DIGEST, pin.get("digest")),
        "sdk_version": pin.get("sdk_version") == str(pin.get("version"))[1:],
        "sdk_files_sha256": isinstance(files, dict) and bool(files) and all(_is(_SHA, v) for v in files.values()),
    }
    bad = [k for k, ok in checks.items() if not ok]
    if bad:
        raise PinError("runtime_pin_invalid", f"the upstream pin does not name exact reviewed bytes: {', '.join(bad)}")
    return pin


def overlay_image_tag(runtime: Path) -> str:
    """`local.image_tag` in ecr.tf. The pin is hashed, so a new upstream digest is a new tag."""
    pin = read_pin(runtime)
    inner = "".join(hashlib.sha256((Path(runtime) / f).read_bytes()).hexdigest() for f in OVERLAY_FILES)
    return f"{pin['version']}-ck-{hashlib.sha256(inner.encode()).hexdigest()[:12]}"


class ReleasedOverlay(NamedTuple):
    repository: str
    source_tag: str
    digest: str


def released_overlay(template: Path) -> ReleasedOverlay:
    """The one image a gateway of this template may run. PinError when these sources have no released image:
    there is no fallback to a tag, to a build or to whatever the registry holds."""
    tag = overlay_image_tag(Path(template) / "runtime")
    try:
        record = json.loads((Path(template) / RELEASE_NAME).read_bytes())
    except (OSError, ValueError):
        record = None
    if not isinstance(record, dict) or not _is(_DIGEST, record.get("digest")) or not _is(_REPOSITORY, record.get("repository")):
        raise PinError("overlay_not_released", "no reviewed gateway image is released; an administrator must release it first")
    if record.get("source_tag") != tag:
        raise PinError("overlay_release_stale", "the released gateway image was built from other sources; it must be released again")
    return ReleasedOverlay(record["repository"], tag, record["digest"])


def running_digest(image: Any) -> str:
    """The digest a container image reference is qualified with, or "" (a tag proves nothing about the bytes)."""
    digest = image.rpartition("@")[2] if isinstance(image, str) and "@" in image else ""
    return digest if _is(_DIGEST, digest) else ""


if __name__ == "__main__":  # prints: version digest production-image-tag
    try:
        _pin = read_pin(Path(sys.argv[1]))
        print(_pin["version"], _pin["digest"], overlay_image_tag(Path(sys.argv[1])))
    except (OSError, PinError) as exc:
        sys.exit(f"upstream pin refused: {exc}")
