"""Secure T05: the llm-gateway template's telemetry callback contract (source-level).

What LiteLLM v1.106.6 does with these settings was read from that tag's source:
`langfuse_otel` reads LANGFUSE_HOST/PUBLIC_KEY/SECRET_KEY and exports to
`<host>/api/public/otel`; `turn_off_message_logging` forces the OTel capture mode to
NO_CONTENT and strips client redaction opt-outs; `allow_dynamic_callback_disabling=false`
ignores `x-litellm-disable-callbacks`. Whether traces arrive is the canary's job, not this.
"""

from __future__ import annotations

import re
from pathlib import Path

_HERE = Path(__file__).resolve()
MODULE = next(p / "templates" for p in (_HERE.parents[2], _HERE.parents[1]) if (p / "templates").is_dir()) \
    / "llm-gateway/iac/terraform/modules/litellm"


def _code(name: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in (MODULE / name).read_text().splitlines())


def test_langfuse_is_exported_once_over_otel():
    tf = _code("config.tf")
    assert re.search(r'callbacks\s*=\s*compact\(\[local\.attach_lf \? "langfuse_otel" : ""\]\)', tf)
    # The legacy v2 callback next to langfuse_otel would write every request twice.
    assert "success_callback" not in tf and "failure_callback" not in tf
    assert '"langfuse"' not in tf


def test_telemetry_is_metadata_only_and_cannot_be_switched_off_by_a_client():
    tf = _code("config.tf")
    assert re.search(r"turn_off_message_logging\s*=\s*true", tf)
    assert re.search(r"allow_dynamic_callback_disabling\s*=\s*false", tf)


def test_langfuse_keys_are_selected_from_the_json_secret():
    tf = _code("ecs.tf")
    assert '"${var.langfuse_public_key_secret_arn}:langfuse_public_key::"' in tf
    assert '"${var.langfuse_secret_key_secret_arn}:langfuse_secret_key::"' in tf
    assert "valueFrom = var.langfuse_public_key_secret_arn" not in tf


def test_the_readback_judges_the_template_settings_compliant():
    """The backend's posture check and the template agree on the same four settings."""
    from secure.gateway import posture_of

    rendered = {"litellm_settings": {"callbacks": ["langfuse_otel"], "turn_off_message_logging": True,
                                     "allow_dynamic_callback_disabling": False}}
    assert posture_of(rendered, 1).compliant
    legacy = {"litellm_settings": {"success_callback": ["langfuse"], "failure_callback": ["langfuse"]}}
    assert posture_of(legacy, 1).issues == [
        "langfuse_otel_not_configured", "legacy_langfuse_callback_enabled", "message_logging_on",
        "dynamic_callback_disabling_allowed",
    ]
