"""Write failures are never reported as success.

Preflight drift is a zero-write StaleTarget. Once writes start, any failure ends the batch with
PartialApply (or WriteOutcomeUnknown for a single write) carrying what was written, what failed
(reason codes only), what was not attempted, and whether the outcome is ambiguous. A store
timeout may have committed, so it is re-read before it is believed either way. Nothing here
retries: a re-plan after a partial apply no longer matches the approved digest.
"""

from __future__ import annotations

import json

import pytest
from botocore.exceptions import ConnectTimeoutError, ReadTimeoutError

from secure.contracts import CapabilityState, IntegrationBinding
from secure.registry import (
    DynamoIntegrationStore, PartialApply, Rollout, StaleTarget, StoreError, WriteOutcomeUnknown,
)
from secure_fixtures import ACCOUNT, FakeStore, make_binding
from test_secure_registry import FakeClient, apply_all, discover_reg, record, registry
from test_secure_registry_gated_primitives import BOTH, A, B

THROTTLED = StoreError("store_throttled")
TIMEOUT = StoreError("store_timeout")


def staged(script):
    store = FakeStore()
    reg = discover_reg(BOTH, store=store)
    plan = reg.plan_discovery()
    store.put_script = list(script)
    return store, reg, plan, [e.integration_id for e in plan.entries]


def test_first_write_failure_stops_the_batch_and_reports_nothing_written():
    store, reg, plan, (first, second) = staged([{"commit": False, "error": THROTTLED}])
    with pytest.raises(PartialApply) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    x = e.value
    assert x.code == "partial_apply" and x.written == [] and x.not_attempted == [second]
    assert [(f.integration_id, f.code, f.ambiguous) for f in x.failed] == [(first, "store_throttled", False)]
    assert x.ambiguous is False and store.put_calls == [first]  # second write was never attempted


def test_second_write_failure_reports_the_first_as_written():
    store, reg, plan, (first, second) = staged([None, {"commit": False, "error": StoreError("store_access_denied")}])
    with pytest.raises(PartialApply) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    x = e.value
    assert x.written == [first] and x.not_attempted == [] and x.failed[0].integration_id == second
    assert store.puts == [first] and second not in store.items


def test_timeout_after_commit_is_confirmed_by_reading_back_and_counts_as_written():
    store, reg, plan, ids = staged([{"commit": True, "error": TIMEOUT}])
    rep = reg.apply_discovery(expected_digest=plan.plan_digest)
    assert rep.applied is True and rep.written == ids and rep.confirmed_after_error == [ids[0]]
    assert store.puts == ids


def test_timeout_with_an_old_or_absent_read_back_is_still_ambiguous_never_a_definite_failure():
    """An immediate read cannot prove a timed-out write failed: the request may still complete."""
    store, reg, plan, (first, second) = staged([{"commit": False, "error": TIMEOUT}])
    with pytest.raises(PartialApply) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    x = e.value
    assert x.ambiguous is True and x.failed[0].ambiguous is True and x.failed[0].code == "store_timeout"
    assert x.written == [] and x.not_attempted == [second] and store.put_calls == [first]


def test_read_old_then_late_commit_is_never_retried_or_reported_failed():
    store, reg, plan, (first, second) = staged([{"commit": False, "error": TIMEOUT, "late_commit": True}])
    with pytest.raises(PartialApply) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    x = e.value
    assert x.ambiguous is True and x.written == [] and x.not_attempted == [second]
    assert store.put_calls == [first]  # no retry, and the second entry was never attempted
    # the late commit then lands: the row exists although the batch reported nothing written
    assert first in store.items and store.puts == [first]
    # replaying the same approval is refused before any write: the plan moved (first is now unchanged)
    calls = len(store.put_calls)
    with pytest.raises(StaleTarget) as again:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    assert again.value.written == [] and len(store.put_calls) == calls


def test_a_read_back_matching_the_version_but_not_the_intended_identity_is_a_conflict_not_a_confirmation():
    store, reg, plan, (first, second) = staged([{"commit": False, "error": TIMEOUT}])
    other = discover_reg([record("gw-alpha", host="gw-alpha.other.example.com"), record("gw-beta", "us-west-2")]).plan_discovery().bindings[first]
    assert other.binding_version == plan.bindings[first].binding_version and other != plan.bindings[first]
    store.race = lambda: store.items.update({first: {"id": first, "binding_json": other.model_dump_json()}})  # another writer won with the same version
    with pytest.raises(StaleTarget) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    assert e.value.written == [] and e.value.not_attempted == [second]


@pytest.mark.parametrize("commit", [True, False])
def test_timeout_with_an_unreadable_store_is_ambiguous_and_stops(commit):
    store, reg, plan, (first, second) = staged([{"commit": commit, "error": TIMEOUT, "reads_fail": True}])
    with pytest.raises(PartialApply) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    x = e.value
    assert x.ambiguous is True and x.failed[0].ambiguous is True and x.failed[0].integration_id == first
    assert x.written == [] and x.not_attempted == [second] and store.put_calls == [first]
    # the committed variant really is in the store: the executor must reconcile, not replay
    assert (first in store.items) is commit


def test_a_failed_partial_apply_cannot_be_replayed_with_the_same_approval():
    store, reg, plan, (first, second) = staged([None, {"commit": False, "error": THROTTLED}])
    with pytest.raises(PartialApply):
        reg.apply_discovery(expected_digest=plan.plan_digest)
    calls = len(store.put_calls)
    with pytest.raises(StaleTarget) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    assert e.value.written == [] and len(store.put_calls) == calls  # zero-write preflight rejection


def test_conflict_mid_batch_is_stale_and_names_what_was_written_and_skipped():
    store = FakeStore()
    reg = discover_reg(BOTH, store=store)
    plan = reg.plan_discovery()
    first, second = [e.integration_id for e in plan.entries]
    intruder = {A.id: A, B.id: B}[first]
    store.race = lambda: store.items.update({first: {"id": first, "binding_json": intruder.model_dump_json()}})
    with pytest.raises(StaleTarget) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    assert e.value.written == [] and e.value.not_attempted == [second]


def test_failure_details_are_codes_only():
    store, reg, plan, _ = staged([{"commit": False, "error": StoreError("store_access_denied")}])
    with pytest.raises(PartialApply) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    blob = json.dumps(e.value.detail())
    assert "arn:" not in blob and ACCOUNT not in blob and "example.com" not in blob and "store_access_denied" in blob
    assert set(e.value.detail()) == {"code", "ambiguous", "written", "failed", "not_attempted"}


# ------------------------------------------------------------------ single writes


class Probes:
    def __call__(self, binding):
        return FakeClient({"litellm.version": CapabilityState.AVAILABLE}), None


def test_verify_timeout_after_commit_is_confirmed_and_returned():
    store = FakeStore(A)
    store.put_script = [{"commit": True, "error": TIMEOUT}]
    out = registry(store, client_factory=Probes()).verify(A.id, expected_version=1)
    assert out.binding_version == 2 and IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"]).binding_version == 2


def test_verify_timeout_with_an_old_read_back_is_unknown_and_a_late_commit_is_not_retried():
    store = FakeStore(A)
    store.put_script = [{"commit": False, "error": TIMEOUT, "late_commit": True}]
    with pytest.raises(WriteOutcomeUnknown) as e:
        registry(store, client_factory=Probes()).verify(A.id, expected_version=1)
    assert e.value.cause_code == "store_timeout" and store.put_calls == [A.id]
    assert IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"]).binding_version == 2  # landed late


def test_verify_timeout_when_another_writer_took_the_version_is_stale_not_unknown():
    store = FakeStore(A)
    winner = A.updated(desired_revision=9, binding_version=2)
    store.race = lambda: store.items.update({A.id: {"id": A.id, "binding_json": winner.model_dump_json()}})
    store.put_script = [{"commit": False, "error": TIMEOUT}]
    with pytest.raises(StaleTarget):
        registry(store, client_factory=Probes()).verify(A.id, expected_version=1)
    assert IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"]).desired_revision == 9


@pytest.mark.parametrize("commit", [True, False])
def test_verify_with_an_unreadable_store_after_a_timeout_is_unknown_not_success(commit):
    store = FakeStore(A)
    store.put_script = [{"commit": commit, "error": TIMEOUT, "reads_fail": True}]
    with pytest.raises(WriteOutcomeUnknown) as e:
        registry(store, client_factory=Probes()).verify(A.id, expected_version=1)
    assert e.value.code == "write_outcome_unknown" and e.value.cause_code == "store_timeout"


def test_reconcile_non_conflict_failure_is_raised_not_swallowed():
    class Inv:
        def read_rollout(self, binding):
            return Rollout(5, 5)

    store = FakeStore(A)
    store.put_script = [{"commit": False, "error": THROTTLED}]
    with pytest.raises(StoreError) as e:
        registry(store, inventory=Inv()).reconcile(A.id, expected_version=1)
    assert e.value.code == "store_throttled"


# ------------------------------------------------------------------ real store error mapping


class RaisingTable:
    def __init__(self, exc):
        self.exc = exc

    def put_item(self, **kw):
        raise self.exc


@pytest.mark.parametrize(
    "exc,code,ambiguous",
    [
        (ReadTimeoutError(endpoint_url="https://dynamodb.example.com"), "store_timeout", True),
        (ConnectTimeoutError(endpoint_url="https://dynamodb.example.com"), "store_unreachable", False),
        (RuntimeError("anything else"), "store_error", True),
    ],
)
def test_dynamo_store_distinguishes_ambiguous_from_definite_write_failures(exc, code, ambiguous):
    with pytest.raises(StoreError) as e:
        DynamoIntegrationStore(RaisingTable(exc)).put(A)
    assert e.value.code == code and e.value.ambiguous_write is ambiguous


def test_definite_store_codes_are_not_ambiguous():
    for code in ("store_throttled", "store_access_denied", "store_missing", "store_conflict", "store_unreachable"):
        assert StoreError(code).ambiguous_write is False
