from datetime import datetime
import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest

from ck_coding_decision_event import emit_decision


@pytest.fixture
def key_metadata():
    return {
        "ck_managed": True,
        "ck_integration_id": "sec-0123456789abcdef",
        "ck_coding_session_id": uuid4().hex,
        "ck_coding_model_alias": "pilot-claude",
        "prompt": "sensitive-canary",
        "key_hash": "restricted-canary",
    }


@pytest.mark.parametrize(("reason", "decision"), [
    ("ck_guardrail_allowed", "allow"),
    ("ck_guardrail_blocked", "deny"),
    ("ck_guardrail_unscannable_content", "deny"),
])
def test_event_uses_only_authenticated_key_metadata(key_metadata, capsys, reason, decision):
    auth = SimpleNamespace(metadata=key_metadata, api_key="key-canary")
    request_id = emit_decision(auth, mode="enforce", revision=7, reason=reason)
    event = json.loads(capsys.readouterr().out)
    assert UUID(event.pop("event_id")).version == 4
    assert UUID(request_id).version == 4
    assert datetime.fromisoformat(event.pop("observed_at")).utcoffset().total_seconds() == 0
    assert event == {
        "event": "ck.coding.model_decision",
        "request_id": request_id,
        "integration_id": key_metadata["ck_integration_id"],
        "session_id": key_metadata["ck_coding_session_id"],
        "model_alias": key_metadata["ck_coding_model_alias"],
        "guardrail_revision": 7,
        "reason_code": reason,
        "decision": decision,
    }


@pytest.mark.parametrize("override", [
    {"ck_managed": False},
    {"ck_managed": 1},
    {"ck_coding_session_id": None},
    {"ck_coding_model_alias": "model\nunverified"},
    {"ck_integration_id": "external"},
])
def test_unverified_key_scope_writes_no_event(key_metadata, capsys, override):
    auth = SimpleNamespace(metadata={**key_metadata, **override})
    assert emit_decision(auth, mode="enforce", revision=7, reason="ck_guardrail_blocked") is None
    assert capsys.readouterr().out == ""


def test_advisory_and_unrecognized_outcomes_write_no_event(key_metadata, capsys):
    auth = SimpleNamespace(metadata=key_metadata)
    assert emit_decision(auth, mode="observe", revision=7, reason="ck_guardrail_blocked") is None
    assert emit_decision(auth, mode="enforce", revision=7, reason="unstructured-vendor-error") is None
    assert capsys.readouterr().out == ""
