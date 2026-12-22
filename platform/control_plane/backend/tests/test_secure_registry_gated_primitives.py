"""Approval-bindable registry primitives: plan digests and expected-version writers.

Every drift case must end in StaleTarget with zero writes (or, for a race inside a batch,
with the already-written entries reported). The routes stay closed; this is the contract the
approval gate will call.
"""

from __future__ import annotations

import pytest

from secure.contracts import CapabilityState, IntegrationBinding
from secure.registry import EcsMatch, LangfuseRef, Rollout, StaleTarget
from secure_fixtures import ACCOUNT, NOW, FakeStore, make_binding
from test_secure_registry import (
    LF, FakeClient, FakeDeployments, FakeInventory, FakeLangfuse, apply_all, discover_reg, ecs_match, record, registry,
)

A, B = make_binding("gw-alpha"), make_binding("gw-beta", "us-west-2")
BOTH = [record("gw-alpha"), record("gw-beta", "us-west-2")]


def plan_of(records=BOTH, **kw):
    return discover_reg(records, **kw).plan_discovery()


# ------------------------------------------------------------------ plan_discovery


def test_plan_is_read_only_deterministic_and_carries_hashes_not_references():
    store = FakeStore()
    p1 = plan_of(BOTH, store=store)
    p2 = plan_of(list(reversed(BOTH)), store=store)
    assert p1.plan_digest == p2.plan_digest and len(p1.plan_digest) == 64
    assert [e.integration_id for e in p1.entries] == sorted([A.id, B.id])
    assert {(e.action, e.expected_version) for e in p1.entries} == {("create", 0)}
    assert store.puts == [] and p1.report().applied is False and p1.report().written == []
    blob = "".join(e.model_dump_json() for e in p1.entries)
    assert "arn:" not in blob and ACCOUNT not in blob and "example.com" not in blob


def test_discover_is_the_plan_preview_and_has_no_apply_switch():
    reg = discover_reg(BOTH)
    assert reg.discover().model_dump() == reg.plan_discovery().report().model_dump()
    with pytest.raises(TypeError):
        reg.discover(apply=True)  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda r: r[0]["outputs"].update(gateway_endpoint="https://gw-alpha.moved.example.com"), id="endpoint"),
        pytest.param(lambda r: r[0]["outputs"].update(master_key_secret_arn=r[0]["outputs"]["master_key_secret_arn"].replace("AbCdEf", "ZzZzZz")), id="master-secret"),
        pytest.param(lambda r: r[0]["outputs"].update(config_parameter_name="/gw-alpha/other.yaml"), id="config-parameter"),
        pytest.param(lambda r: r.pop(), id="candidate-vanishes"),
        pytest.param(lambda r: r.append(record("gw-gamma")), id="candidate-appears"),
    ],
)
def test_digest_changes_when_any_candidate_identity_field_or_membership_changes(mutate):
    inv = FakeInventory({g: ecs_match(g, "us-west-2" if g == "gw-beta" else "us-east-1") for g in ("gw-alpha", "gw-beta", "gw-gamma")})
    before = plan_of([record("gw-alpha"), record("gw-beta", "us-west-2")], inventory=inv).plan_digest
    recs = [record("gw-alpha"), record("gw-beta", "us-west-2")]
    mutate(recs)
    assert plan_of(recs, inventory=inv).plan_digest != before


def test_digest_changes_when_inventory_resolves_a_different_service_or_langfuse_project():
    base = plan_of(BOTH).plan_digest
    a = ecs_match("gw-alpha")
    moved = FakeInventory({"gw-alpha": EcsMatch(cluster_arn=a.cluster_arn, service_arn=a.service_arn.replace("svc", "svc2"), endpoint_confirmed=True),
                           "gw-beta": ecs_match("gw-beta", "us-west-2")})
    assert plan_of(BOTH, inventory=moved).plan_digest != base
    lf2 = FakeLangfuse(LangfuseRef(endpoint=LF.endpoint, project_id="proj-other", secret_arn=LF.secret_arn))
    assert plan_of(BOTH, langfuse=lf2).plan_digest != base


def test_digest_changes_when_the_stored_binding_version_or_action_changes():
    store = FakeStore()
    first = plan_of(BOTH, store=store)
    apply_all(discover_reg(BOTH, store=store))
    after = plan_of(BOTH, store=store)  # everything now unchanged
    assert after.entries == () and after.plan_digest != first.plan_digest
    moved = [record("gw-alpha", host="gw-alpha.moved.example.com"), record("gw-beta", "us-west-2")]
    upd = plan_of(moved, store=store)
    assert [(e.action, e.expected_version) for e in upd.entries] == [("update", 1)]
    store.items[A.id] = {"id": A.id, "binding_json": IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"]).updated(binding_version=2).model_dump_json()}
    assert plan_of(moved, store=store).plan_digest != upd.plan_digest  # same change, newer stored version


def test_unresolved_candidates_are_outside_the_digest_until_they_resolve():
    inv_missing = FakeInventory({"gw-beta": ecs_match("gw-beta", "us-west-2")})
    partial_plan = plan_of(BOTH, inventory=inv_missing)
    assert [e.integration_id for e in partial_plan.entries] == [B.id]
    assert plan_of(BOTH).plan_digest != partial_plan.plan_digest  # alpha resolving is a new write


# ------------------------------------------------------------------ apply_discovery


def test_apply_with_the_approved_digest_writes_exactly_the_plan():
    store = FakeStore()
    reg = discover_reg(BOTH, store=store)
    plan = reg.plan_discovery()
    assert store.puts == []
    rep = reg.apply_discovery(expected_digest=plan.plan_digest)
    assert rep.applied is True and rep.written == [e.integration_id for e in plan.entries] and sorted(store.puts) == sorted([A.id, B.id])


def test_apply_with_an_empty_approved_plan_writes_nothing():
    store = FakeStore()
    apply_all(discover_reg(BOTH, store=store))
    store.puts.clear()
    reg = discover_reg(BOTH, store=store)
    plan = reg.plan_discovery()
    assert plan.entries == ()
    assert reg.apply_discovery(expected_digest=plan.plan_digest).written == [] and store.puts == []


@pytest.mark.parametrize("bad", ["", "abc", "Z" * 64, "A" * 64, None, 5])
def test_apply_refuses_a_malformed_digest_without_planning_or_writing(bad):
    store, deployments = FakeStore(), FakeDeployments(*BOTH)
    reg = registry(store, deployments=deployments, inventory=FakeInventory(), langfuse=FakeLangfuse(LF))
    with pytest.raises(StaleTarget):
        reg.apply_discovery(expected_digest=bad)  # type: ignore[arg-type]
    assert store.puts == [] and store.reads == 0


def test_apply_after_inventory_drift_is_stale_and_writes_nothing():
    store = FakeStore()
    approved = discover_reg(BOTH, store=store).plan_discovery().plan_digest
    drifted = [record("gw-alpha", host="gw-alpha.moved.example.com"), record("gw-beta", "us-west-2")]
    with pytest.raises(StaleTarget) as e:
        discover_reg(drifted, store=store).apply_discovery(expected_digest=approved)
    assert e.value.code == "requires_new_approval" and e.value.written == [] and store.puts == []


def test_apply_after_a_binding_was_created_elsewhere_is_stale():
    store = FakeStore()
    approved = discover_reg(BOTH, store=store).plan_discovery().plan_digest
    store.put(A)  # someone else registered gw-alpha after the approval
    store.puts.clear()
    with pytest.raises(StaleTarget):
        discover_reg(BOTH, store=store).apply_discovery(expected_digest=approved)
    assert store.puts == []


def test_an_approval_is_single_use_because_the_replanned_digest_no_longer_matches():
    store = FakeStore()
    reg = discover_reg(BOTH, store=store)
    approved = reg.plan_discovery().plan_digest
    reg.apply_discovery(expected_digest=approved)
    n = len(store.puts)
    with pytest.raises(StaleTarget):
        reg.apply_discovery(expected_digest=approved)
    assert len(store.puts) == n


def test_a_concurrent_write_inside_the_batch_stops_it_and_reports_what_was_written():
    store = FakeStore()
    reg = discover_reg(BOTH, store=store)
    plan = reg.plan_discovery()
    first, second = [e.integration_id for e in plan.entries]
    intruder = {A.id: A, B.id: B}[second]
    store.race = lambda: store.items.update({second: {"id": second, "binding_json": intruder.model_dump_json()}})
    with pytest.raises(StaleTarget) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    assert e.value.written == [first]
    assert store.puts == [first]
    assert IntegrationBinding.model_validate_json(store.items[second]["binding_json"]) == intruder  # not overwritten


def test_a_concurrent_write_before_the_first_put_writes_nothing():
    store = FakeStore()
    reg = discover_reg(BOTH, store=store)
    plan = reg.plan_discovery()
    first = plan.entries[0].integration_id
    intruder = {A.id: A, B.id: B}[first]
    store.race = lambda: store.items.update({first: {"id": first, "binding_json": intruder.model_dump_json()}})
    with pytest.raises(StaleTarget) as e:
        reg.apply_discovery(expected_digest=plan.plan_digest)
    assert e.value.written == [] and store.puts == []


# ------------------------------------------------------------------ verify / reconcile


class Probes:
    def __init__(self):
        self.calls = 0

    def __call__(self, binding):
        self.calls += 1
        return FakeClient({"litellm.version": CapabilityState.AVAILABLE}), None


def test_verify_at_the_approved_version_persists_exactly_the_next_version():
    store, probes = FakeStore(A), Probes()
    out = registry(store, client_factory=probes).verify(A.id, expected_version=1)
    assert out.binding_version == 2 and out.verified_at == NOW and store.puts == [A.id] and probes.calls == 1


@pytest.mark.parametrize("wrong", [0, 2, 7])
def test_verify_with_a_stale_version_neither_probes_nor_writes(wrong):
    store, probes = FakeStore(A), Probes()
    with pytest.raises(StaleTarget):
        registry(store, client_factory=probes).verify(A.id, expected_version=wrong)
    assert probes.calls == 0 and store.puts == []


def test_verify_requires_the_expected_version_argument():
    with pytest.raises(TypeError):
        registry(FakeStore(A), client_factory=Probes()).verify(A.id)  # type: ignore[call-arg]


def test_verify_loses_a_race_with_a_concurrent_writer_without_overwriting_it():
    store, probes = FakeStore(A), Probes()
    winner = A.updated(desired_revision=9, binding_version=2)
    store.race = lambda: store.items.update({A.id: {"id": A.id, "binding_json": winner.model_dump_json()}})
    with pytest.raises(StaleTarget):
        registry(store, client_factory=probes).verify(A.id, expected_version=1)
    assert probes.calls == 1 and store.puts == []  # the probe is read-only; the write was refused
    assert IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"]).desired_revision == 9


class Inv:
    def __init__(self, rollout):
        self.rollout = rollout
        self.reads = 0

    def read_rollout(self, binding):
        self.reads += 1
        return self.rollout


def test_reconcile_is_bound_to_the_expected_version_and_reads_nothing_when_stale():
    store, inv = FakeStore(A.updated(binding_version=3)), Inv(Rollout(5, 5))
    reg = registry(store, inventory=inv)
    with pytest.raises(StaleTarget):
        reg.reconcile(A.id, expected_version=1)
    assert inv.reads == 0 and store.puts == []
    out = reg.reconcile(A.id, expected_version=3)
    assert (out.binding_version, out.rollout_state) == (4, "in_sync") and store.puts == [A.id]


def test_reconcile_loses_a_race_without_overwriting():
    store, inv = FakeStore(A), Inv(Rollout(5, 5))
    store.race = lambda: store.items.update({A.id: {"id": A.id, "binding_json": A.updated(binding_version=2).model_dump_json()}})
    with pytest.raises(StaleTarget):
        registry(store, inventory=inv).reconcile(A.id, expected_version=1)
    assert store.puts == []


def test_reconcile_with_nothing_to_change_does_not_write_or_advance_the_version():
    store = FakeStore(A.updated(desired_revision=5, observed_revision=5))
    out = registry(store, inventory=Inv(Rollout(5, 5))).reconcile(A.id, expected_version=1)
    assert out.binding_version == 1 and store.puts == []
