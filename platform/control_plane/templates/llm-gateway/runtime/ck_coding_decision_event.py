"""Emit one terminal guardrail decision for an authenticated CK coding grant."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import json
import re
from uuid import uuid4

_SESSION = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")
_INTEGRATION = re.compile(r"sec-[0-9a-f]{16}")
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_ALLOWED = frozenset({"ck_guardrail_allowed", "ck_guardrail_anonymized"})
_DENIED = frozenset({
    "ck_guardrail_blocked",
    "ck_guardrail_unavailable",
    "ck_guardrail_unsupported_route",
    "ck_guardrail_unscannable_content",
    "coding_model_not_allowed",
})


def grant_scope(auth: object) -> tuple[str, str, str] | None:
    """Read the issuing service's scope from the authenticated key only."""
    metadata = getattr(auth, "metadata", None)
    if not isinstance(metadata, Mapping) or metadata.get("ck_managed") is not True:
        return None
    session_id = metadata.get("ck_coding_session_id")
    integration_id = metadata.get("ck_integration_id")
    alias = metadata.get("ck_coding_model_alias")
    if (
        not isinstance(session_id, str) or not _SESSION.fullmatch(session_id)
        or not isinstance(integration_id, str) or not _INTEGRATION.fullmatch(integration_id)
        or not isinstance(alias, str) or not _ALIAS.fullmatch(alias)
    ):
        return None
    return session_id, integration_id, alias


def emit_decision(
    auth: object, *, mode: str, revision: int, reason: str,
) -> str | None:
    """Return the server request ID if a standalone JSON log record was written."""
    if mode != "enforce" or type(revision) is not int or revision < 1:
        return None
    if reason in _ALLOWED:
        decision = "allow"
    elif reason in _DENIED:
        decision = "deny"
    else:
        return None
    scope = grant_scope(auth)
    if scope is None:
        return None
    session_id, integration_id, alias = scope

    request_id = uuid4().hex
    record = {
        "event": "ck.coding.model_decision",
        "event_id": uuid4().hex,
        "request_id": request_id,
        "integration_id": integration_id,
        "session_id": session_id,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "guardrail_revision": revision,
        "model_alias": alias,
        "decision": decision,
        "reason_code": reason,
    }
    try:
        print(json.dumps(record, separators=(",", ":")), flush=True)
    except OSError:
        return None
    return request_id
