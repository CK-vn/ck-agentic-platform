"""Integration registry: read-only listing, explicit discovery, and honest failure states.

AWS and the vendors are never called; stores, inventories and clients are injected fakes.
"""

from __future__ import annotations

import itertools
import json
from typing import Any, Dict, List, Mapping, Optional

import pytest

from secure.contracts import CapabilityState, IntegrationBinding, SourceState, derive_integration_id
from secure.registry import (
    BindingNotFound,
    DynamoIntegrationStore,
    EcsMatch,
    IntegrationRegistry,
    LangfuseRef,
    NotConfiguredStore,
    StoreError,
)
from secure_fixtures import ACCOUNT, NOW, FakeStore, make_binding

A = make_binding("gw-alpha", "us-east-1")
B = make_binding("gw-beta", "us-west-2")


def registry(store, **kw):
    return IntegrationRegistry(store, now=lambda: NOW, **kw)


# ----------------------------------------------------------------------------- GET


def test_listing_is_deterministic_across_two_gateways_and_independent_of_storage_order():
    ids = []
    for order in itertools.permutations([A, B]):
        r = registry(FakeStore(*order)).list_integrations()
        assert r.state is SourceState.LIVE and r.source.complete is True
        ids.append([p.id for p in r.data])
    assert ids[0] == ids[1] == sorted([A.id, B.id])


def test_listing_never_writes_even_when_empty_or_failing():
    for store in (FakeStore(), FakeStore(A, B), FakeStore(fail=StoreError("store_throttled"))):
        registry(store).list_integrations()
        registry(store).list_integrations(limit=1, cursor=None)
        assert store.puts == []


def test_empty_store_is_empty_not_a_stub_gateway():
    store = FakeStore()
    r = registry(store).list_integrations()
    assert r.state is SourceState.EMPTY and r.data == [] and store.puts == []


def test_store_failure_is_unavailable_with_null_data_and_creates_nothing():
    store = FakeStore(fail=StoreError("store_access_denied"))
    r = registry(store).list_integrations()
    assert r.state is SourceState.UNAVAILABLE and r.data is None
    assert r.source.reason == "store_access_denied" and store.puts == []


def test_missing_table_configuration_is_not_configured_not_empty():
    r = registry(NotConfiguredStore()).list_integrations()
    assert r.state is SourceState.NOT_CONFIGURED and r.data is None


def test_corrupt_or_inconsistent_records_make_the_page_partial_and_are_not_repaired():
    bad_region = A.model_dump()
    bad_region["region"] = "us-west-2"  # ARNs now disagree with region
    raw = [
        {"id": "sec-0000000000000001", "binding_json": "{not json"},
        {"id": "sec-0000000000000002", "binding_json": json.dumps(bad_region)},
    ]
    store = FakeStore(A, B, raw=raw)
    r = registry(store).list_integrations()
    assert r.state is SourceState.PARTIAL and r.source.complete is False
    assert r.source.reason == "invalid_records:2"
    assert [p.id for p in r.data] == sorted([A.id, B.id])
    assert store.puts == []


def test_all_records_invalid_is_unavailable_not_empty():
    store = FakeStore(raw=[{"id": "sec-0000000000000001", "binding_json": "{x"}])
    r = registry(store).list_integrations()
    assert r.state is SourceState.UNAVAILABLE and r.data is None and r.source.reason == "invalid_records:1"


def test_pagination_walks_every_binding_exactly_once():
    many = [make_binding(f"gw-{i:02d}") for i in range(5)]
    reg, seen, cursor = registry(FakeStore(*many)), [], None
    for _ in range(10):
        page = reg.list_integrations(limit=2, cursor=cursor)
        seen += [p.id for p in page.data]
        cursor = page.next_cursor
        if cursor is None:
            break
    assert seen == sorted(b.id for b in many)
    assert len(seen) == len(set(seen))


@pytest.mark.parametrize("limit", [0, -1, 1000])
def test_page_size_is_bounded(limit):
    r = registry(FakeStore(A)).list_integrations(limit=limit)
    assert r.state is SourceState.LIVE  # clamped, never an unbounded read
    assert len(r.data) == 1


def test_forged_cursor_is_refused_before_touching_the_store():
    store = FakeStore(A)
    r = registry(store).list_integrations(cursor="'; DROP TABLE x")
    assert r.state is SourceState.UNAVAILABLE and r.source.reason == "bad_cursor" and store.reads == 0


def test_listing_exposes_no_secret_references():
    blob = registry(FakeStore(A, B)).list_integrations().model_dump_json()
    for b in (A, B):
        assert b.master_secret_arn not in blob and b.langfuse_secret_arn not in blob
    assert "secretsmanager" not in blob and ACCOUNT not in blob


def test_get_binding_returns_the_requested_gateway_and_never_the_other():
    reg = registry(FakeStore(A, B))
    assert reg.get_binding(B.id).master_secret_arn == B.master_secret_arn
    assert reg.get_binding(B.id).region == "us-west-2"
    with pytest.raises(BindingNotFound):
        reg.get_binding(derive_integration_id("us-east-1", "gw-missing"))
    with pytest.raises(BindingNotFound):
        reg.get_binding("not-an-id")


# -------------------------------------------------------------------------- discovery


def record(gateway_id, region="us-east-1", *, full=False, host=None):
    host = host or f"{gateway_id}.gateway.example.com"
    outputs = {
        "gateway_endpoint": f"https://{host}",
        "master_key_secret_arn": f"arn:aws:secretsmanager:{region}:{ACCOUNT}:secret:{gateway_id}-master-AbCdEf",
        "config_parameter_name": f"/{gateway_id}/config.yaml",
        "alb_dns_name": f"internal-{gateway_id}.elb.example.internal",
        "cloudfront_distribution_id": f"DIST{gateway_id}",
    }
    if full:
        outputs.update(
            cluster_arn=f"arn:aws:ecs:{region}:{ACCOUNT}:cluster/{gateway_id}-cluster",
            service_arn=f"arn:aws:ecs:{region}:{ACCOUNT}:service/{gateway_id}-cluster/{gateway_id}-svc",
        )
    return {"deployment_id": gateway_id, "template_id": "llm-gateway", "status": "deployed", "region": region,
            "project_name": "llm-gateway", "parameters": {"environment": "dev"}, "outputs": outputs}


class FakeDeployments:
    def __init__(self, *records):
        self.records = list(records)

    def list_gateway_records(self):
        return list(self.records)


class FakeInventory:
    """Tagged-inventory stand-in. Records every lookup so tests can prove nothing is guessed."""

    def __init__(self, matches: Optional[Dict[str, Any]] = None):
        self.matches, self.lookups = matches or {}, []

    def find_ecs_service(self, rec) -> Any:
        self.lookups.append(rec["deployment_id"])
        return self.matches.get(rec["deployment_id"], "ecs_service_not_found")


class FakeLangfuse:
    def __init__(self, ref: Optional[LangfuseRef] = None, code: Optional[str] = None):
        self.ref, self.code = ref, code

    def resolve(self, region: str):
        return self.ref if self.ref else self.code


LF = LangfuseRef(
    endpoint="https://langfuse.example.com",
    project_id="proj-1",
    secret_arn=f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:seed-langfuse-GhIjKl",
)


def ecs_match(gid, region="us-east-1"):
    return EcsMatch(
        cluster_arn=f"arn:aws:ecs:{region}:{ACCOUNT}:cluster/{gid}-cluster",
        service_arn=f"arn:aws:ecs:{region}:{ACCOUNT}:service/{gid}-cluster/{gid}-svc",
        endpoint_confirmed=True,
    )


def apply_all(reg):
    """Apply exactly the plan the registry currently computes (what an approval would bind)."""
    return reg.apply_discovery(expected_digest=reg.plan_discovery().plan_digest)


def discover_reg(records, inventory=None, store=None, langfuse=None):
    return registry(
        store or FakeStore(),
        deployments=FakeDeployments(*records),
        inventory=inventory or FakeInventory({"gw-alpha": ecs_match("gw-alpha"), "gw-beta": ecs_match("gw-beta", "us-west-2")}),
        langfuse=langfuse or FakeLangfuse(LF),
    )


def test_discovery_defaults_to_a_dry_run_that_writes_nothing():
    store = FakeStore()
    rep = discover_reg([record("gw-alpha"), record("gw-beta", "us-west-2")], store=store).discover()
    assert store.puts == [] and rep.applied is False
    assert [c.status for c in rep.candidates] == ["resolved", "resolved"]


def test_discovery_is_stable_when_the_scan_order_reverses():
    recs = [record("gw-alpha"), record("gw-beta", "us-west-2")]
    one = discover_reg(recs).discover()
    two = discover_reg(list(reversed(recs))).discover()
    assert [c.integration_id for c in one.candidates] == [c.integration_id for c in two.candidates]
    assert [c.integration_id for c in one.candidates] == sorted(c.integration_id for c in one.candidates)
    assert {c.integration_id for c in one.candidates} == {A.id, B.id}


def test_apply_writes_each_gateway_with_its_own_secret_region_and_config():
    store = FakeStore()
    rep = apply_all(discover_reg([record("gw-alpha"), record("gw-beta", "us-west-2")], store=store))
    assert rep.applied is True and sorted(store.puts) == sorted([A.id, B.id])
    a = IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"])
    b = IntegrationBinding.model_validate_json(store.items[B.id]["binding_json"])
    assert a.region == "us-east-1" and b.region == "us-west-2"
    assert a.master_secret_arn.endswith("gw-alpha-master-AbCdEf") and b.master_secret_arn.endswith("gw-beta-master-AbCdEf")
    assert a.config_parameter_arn != b.config_parameter_arn
    assert a.config_parameter_arn.endswith(":parameter/gw-alpha/config.yaml")
    assert a.gateway_endpoint != b.gateway_endpoint


def test_outputs_that_already_carry_ecs_arns_need_no_inventory_lookup():
    inv = FakeInventory()
    rep = discover_reg([record("gw-alpha", full=True)], inventory=inv).discover()
    assert rep.candidates[0].status == "resolved" and inv.lookups == []


def test_missing_ecs_outputs_resolve_through_tagged_inventory_only():
    inv = FakeInventory({"gw-alpha": ecs_match("gw-alpha")})
    rep = discover_reg([record("gw-alpha")], inventory=inv).discover()
    assert inv.lookups == ["gw-alpha"] and rep.candidates[0].status == "resolved"


@pytest.mark.parametrize("answer", ["ecs_service_not_found", "ecs_service_ambiguous", "inventory_denied"])
def test_unresolvable_ecs_is_reported_and_never_guessed_or_written(answer):
    store = FakeStore()
    inv = FakeInventory({"gw-alpha": answer})
    rep = apply_all(discover_reg([record("gw-alpha")], inventory=inv, store=store))
    assert rep.candidates[0].status == "unresolved" and rep.candidates[0].reason == answer
    assert store.puts == [] and rep.written == []


def test_inventory_match_without_endpoint_confirmation_is_not_accepted():
    unconfirmed = EcsMatch(cluster_arn=ecs_match("gw-alpha").cluster_arn, service_arn=ecs_match("gw-alpha").service_arn, endpoint_confirmed=False)
    store = FakeStore()
    rep = apply_all(discover_reg([record("gw-alpha")], inventory=FakeInventory({"gw-alpha": unconfirmed}), store=store))
    assert rep.candidates[0].reason == "endpoint_unconfirmed" and store.puts == []


def test_one_unresolved_gateway_does_not_block_or_corrupt_the_other():
    store = FakeStore()
    inv = FakeInventory({"gw-beta": ecs_match("gw-beta", "us-west-2")})
    rep = apply_all(discover_reg([record("gw-alpha"), record("gw-beta", "us-west-2")], inventory=inv, store=store))
    assert store.puts == [B.id] and rep.written == [B.id]
    assert {c.integration_id: c.status for c in rep.candidates} == {A.id: "unresolved", B.id: "resolved"}


def test_only_deployed_llm_gateway_records_are_considered():
    other = {**record("gw-gamma"), "template_id": "foundation-stack"}
    failed = {**record("gw-delta"), "status": "failed"}
    rep = discover_reg([record("gw-alpha"), other, failed]).discover()
    assert [c.gateway_id for c in rep.candidates] == ["gw-alpha"]


def test_unresolved_langfuse_leaves_the_binding_without_langfuse_not_with_a_guess():
    store = FakeStore()
    rep = apply_all(discover_reg([record("gw-alpha")], store=store, langfuse=FakeLangfuse(code="langfuse_ambiguous")))
    b = IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"])
    assert b.langfuse_endpoint is None and b.langfuse_secret_arn is None
    assert "langfuse_ambiguous" in rep.candidates[0].warnings


def test_reapplying_an_unchanged_binding_does_not_bump_the_version_or_write():
    store = FakeStore()
    reg = discover_reg([record("gw-alpha")], store=store)
    apply_all(reg)
    first = IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"])
    apply_all(reg)
    assert store.puts == [A.id]  # second apply found nothing to change
    assert first.binding_version == 1


def test_a_changed_binding_increments_binding_version():
    store = FakeStore()
    apply_all(discover_reg([record("gw-alpha")], store=store))
    moved = record("gw-alpha", host="gw-alpha.moved.example.com")
    apply_all(discover_reg([moved], store=store))
    now = IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"])
    assert now.binding_version == 2 and now.gateway_endpoint == "https://gw-alpha.moved.example.com"


# ----------------------------------------------------------------- probe/verify/reconcile


class FakeClient:
    def __init__(self, caps):
        from secure.contracts import Capability, CapabilityReport

        self._rep = CapabilityReport(
            integration_id="x", probed_at=NOW,
            capabilities={k: Capability(name=k, state=v) for k, v in caps.items()},
        )

    def capabilities(self):
        return self._rep


def test_probe_merges_both_vendors_without_persisting_and_defaults_unproven_claims():
    store = FakeStore(A)
    reg = registry(store, client_factory=lambda b: (
        FakeClient({"litellm.version": CapabilityState.AVAILABLE}),
        FakeClient({"langfuse.health": CapabilityState.AVAILABLE}),
    ))
    rep = reg.probe_binding(A.id)
    assert rep.integration_id == A.id
    assert rep.capabilities["litellm.version"].state is CapabilityState.AVAILABLE
    assert rep.capabilities["langfuse.health"].state is CapabilityState.AVAILABLE
    assert rep.capabilities["enforcement"].state is CapabilityState.UNVERIFIED
    assert store.puts == []


def test_verify_persists_the_probe_and_bumps_the_version_once():
    store = FakeStore(A)
    reg = registry(store, client_factory=lambda b: (FakeClient({"litellm.version": CapabilityState.AVAILABLE}), None))
    reg.verify(A.id, expected_version=A.binding_version)
    saved = IntegrationBinding.model_validate_json(store.items[A.id]["binding_json"])
    assert saved.capabilities.capabilities["litellm.version"].state is CapabilityState.AVAILABLE
    assert saved.verified_at == NOW and saved.binding_version == A.binding_version + 1


def test_probe_of_unknown_binding_is_not_found_and_calls_no_client():
    calls = []
    reg = registry(FakeStore(), client_factory=lambda b: calls.append(b))
    with pytest.raises(BindingNotFound):
        reg.probe_binding(A.id)
    assert calls == []


# -------------------------------------------------------------------- Dynamo store (moto)


def test_dynamo_store_reads_only_with_query_and_surfaces_missing_table_as_store_error():
    boto3 = pytest.importorskip("boto3")
    moto = pytest.importorskip("moto")
    with moto.mock_aws():
        ddb = boto3.resource("dynamodb", region_name="us-east-1")
        ddb.create_table(
            TableName="t", BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}],
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        )
        table = ddb.Table("t")
        calls: List[str] = []

        class Spy:
            def __getattr__(self, name):
                calls.append(name)
                return getattr(table, name)

        store = DynamoIntegrationStore(Spy())
        store.put(B)
        store.put(A)
        calls.clear()
        reg = registry(store)
        r = reg.list_integrations()
        assert [p.id for p in r.data] == sorted([A.id, B.id])
        assert reg.get_binding(A.id).gateway_id == "gw-alpha"
        assert set(calls) == {"query", "get_item"}  # no scan, no put/update/delete on the read path

        missing = DynamoIntegrationStore(ddb.Table("does-not-exist"))
        r = registry(missing).list_integrations()
        assert r.state is SourceState.UNAVAILABLE and r.source.reason == "store_missing"
