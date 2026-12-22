"""The frozen SourceResult contract and the validated binding models."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from secure.contracts import (
    CapabilityReport,
    IntegrationBinding,
    PublicIntegration,
    SourceMeta,
    SourceResult,
    SourceState,
    derive_integration_id,
    empty,
    live,
    not_configured,
    partial,
    stale,
    unavailable,
)
from secure_fixtures import ACCOUNT, NOW, make_binding

META = SourceMeta(system="litellm", region="us-east-1", fetched_at=NOW, complete=True)


def test_state_vocabulary_is_frozen():
    assert {s.value for s in SourceState} == {"live", "empty", "not_configured", "unavailable", "partial", "stale"}


def test_serialised_shape_matches_the_frozen_contract():
    out = live([1], META, next_cursor="c").model_dump(mode="json", exclude_none=True)
    assert set(out) == {"state", "data", "source", "next_cursor"}
    assert set(out["source"]) <= {
        "system", "gateway_id", "project_id", "region", "window_start", "window_end",
        "fetched_at", "last_success_at", "expected_delay_s", "complete", "reason",
    }


@pytest.mark.parametrize("state", ["unavailable", "not_configured"])
def test_failed_read_can_never_carry_data(state):
    """A read that did not happen must serialise data=null, never [] or 0."""
    with pytest.raises(ValidationError):
        SourceResult[list](state=state, data=[], source=META.model_copy(update={"complete": False, "reason": "x"}))
    r = unavailable(META, "http_503") if state == "unavailable" else not_configured(META, "no_table")
    assert r.data is None and r.source.complete is False


@pytest.mark.parametrize("state", ["live", "empty", "partial", "stale"])
def test_measured_states_must_carry_data(state):
    with pytest.raises(ValidationError):
        SourceResult[list](state=state, data=None, source=META.model_copy(update={"reason": "x"}))


def test_failure_states_require_a_reason_and_partial_is_incomplete():
    with pytest.raises(ValidationError):
        SourceResult[list](state="unavailable", data=None, source=META.model_copy(update={"complete": False}))
    p = partial([1], META, "page_limit", next_cursor="2")
    assert p.state is SourceState.PARTIAL and p.source.complete is False and p.next_cursor == "2"
    s = stale([1], META.model_copy(update={"last_success_at": NOW}), "refresh_failed")
    assert s.state is SourceState.STALE


def test_empty_is_a_successful_measurement():
    r = empty([], META)
    assert r.state is SourceState.EMPTY and r.data == [] and r.source.complete is True


@pytest.mark.parametrize("reason", ["upstream said: sk-live-abc123", "has space", "x" * 200, "https://h/x?key=1"])
def test_reason_is_a_short_code_never_free_text(reason):
    with pytest.raises(ValidationError):
        unavailable(META, reason)


def test_naive_timestamps_are_rejected():
    with pytest.raises(ValidationError):
        SourceMeta(system="x", region="us-east-1", fetched_at=datetime(2026, 1, 1), complete=True)


def test_unknown_fields_are_rejected_and_result_is_immutable():
    with pytest.raises(ValidationError):
        SourceResult[list](state="live", data=[], source=META, bogus=1)
    with pytest.raises(ValidationError):
        live([1], META).state = SourceState.EMPTY


# ---------------------------------------------------------------------------- binding


def test_integration_id_is_deterministic_and_does_not_depend_on_scan_position():
    a = derive_integration_id("us-east-1", "gw-alpha")
    assert a == derive_integration_id("us-east-1", "gw-alpha")
    assert a != derive_integration_id("us-west-2", "gw-alpha")
    assert a != derive_integration_id("us-east-1", "gw-beta")
    assert make_binding("gw-alpha").id == a


def test_binding_id_cannot_be_forged():
    good = make_binding()
    with pytest.raises(ValidationError):
        IntegrationBinding(**{**good.model_dump(), "id": "sec-0000000000000000"})


@pytest.mark.parametrize(
    "field,value",
    [
        ("gateway_endpoint", "http://gw.example.com"),
        ("gateway_endpoint", "https://user:pw@gw.example.com"),
        ("gateway_endpoint", "https://gw.example.com/path?x=1"),
        ("gateway_endpoint", "https://127.0.0.1"),
        ("langfuse_endpoint", "https://langfuse.example.com#frag"),
        ("region", "mars-1"),
        ("master_secret_arn", f"arn:aws:secretsmanager:us-west-2:{ACCOUNT}:secret:x-AbCdEf"),  # wrong region
        ("master_secret_arn", "arn:aws:secretsmanager:us-east-1:222222222222:secret:x-AbCdEf"),  # other account
        ("master_secret_arn", f"arn:aws:iam::{ACCOUNT}:role/x"),  # wrong service
        ("service_arn", f"arn:aws:ecs:us-east-1:{ACCOUNT}:cluster/not-a-service"),
        ("config_parameter_arn", f"arn:aws:ssm:us-east-1:{ACCOUNT}:parameter/*"),  # wildcard
        ("langfuse_secret_arn", "sk-lf-this-is-a-raw-secret"),
    ],
)
def test_binding_rejects_unsafe_or_inconsistent_references(field, value):
    with pytest.raises(ValidationError):
        make_binding(**{field: value})


def test_langfuse_fields_are_all_or_nothing():
    with pytest.raises(ValidationError):
        make_binding(langfuse=False, langfuse_endpoint="https://langfuse.example.com")
    assert make_binding(langfuse=False).langfuse_endpoint is None


def test_rollout_state_is_derived_from_revisions_not_supplied():
    assert make_binding().rollout_state == "unknown"
    assert make_binding(desired_revision=3, observed_revision=3).rollout_state == "in_sync"
    assert make_binding(desired_revision=4, observed_revision=3).rollout_state == "pending"
    with pytest.raises(ValidationError):
        make_binding(desired_revision=4, observed_revision=3, rollout_state="in_sync")


def test_guardrail_binding_requires_a_published_numeric_version():
    ok = {"scope": "global", "scope_id": "*", "guardrail_id": "gr1", "numeric_version": 2, "mode": "enforce",
          "input_enabled": True, "output_enabled": True, "revision": 1}
    assert make_binding(guardrail_bindings=[ok]).guardrail_bindings[0].numeric_version == 2
    for bad in ("DRAFT", 0, -1, "2"):
        with pytest.raises(ValidationError):
            make_binding(guardrail_bindings=[{**ok, "numeric_version": bad}])


def test_public_view_carries_no_references_or_secrets():
    b = make_binding()
    pub = PublicIntegration.from_binding(b)
    blob = pub.model_dump_json()
    for needle in (b.master_secret_arn, b.langfuse_secret_arn, b.cluster_arn, b.service_arn, ACCOUNT, "secretsmanager"):
        assert needle not in blob
    assert pub.id == b.id and pub.langfuse_configured is True and pub.region == "us-east-1"
    assert PublicIntegration.from_binding(make_binding(langfuse=False)).langfuse_configured is False


def test_capability_report_never_reports_enforcement_as_available_from_health():
    rep = CapabilityReport.empty(make_binding().id, NOW)
    assert rep.capabilities["enforcement"].state.value == "unverified"
    assert rep.capabilities["tracing"].state.value == "unverified"
