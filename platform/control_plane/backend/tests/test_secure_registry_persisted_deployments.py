"""Registry discovery against the PERSISTED deployment shape, not a hand-written one.

Every fixture is `DeploymentService._to_item(Deployment(...))` (the real serializer), written to a
moto DynamoDB table and read back by the real `AwsDeploymentSource` scan, so the field names, the
enum status and the null handling are production's. Deployment rows carry `aws_region` and have no
`region`; the legacy `region` key is accepted only when `aws_region` is absent, and a row that
carries both with different values fails closed.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest

from models.deployment import Deployment, DeploymentStatus
from secure.contracts import derive_integration_id
from secure.registry import AwsDeploymentSource, AwsInventory, FoundationLangfuseDirectory, LangfuseRef
from secure_fixtures import ACCOUNT, NOW, FakeStore
from services.deployment_service import DeploymentService
from test_secure_discovery_inputs import aws as aws_stub
from test_secure_registry import FakeInventory, FakeLangfuse, LF, ecs_match, registry

E, W = "us-east-1", "us-west-2"


def to_item(d: Deployment) -> Dict[str, Any]:
    return DeploymentService._to_item(None, d)  # the real serializer; it never reads `self`


def gateway(gid: str, region: Optional[str], **over) -> Deployment:
    host = f"{gid}.gateway.example.com"
    fields: Dict[str, Any] = dict(
        deployment_id=gid, deployment_name=gid, template_id="llm-gateway", status=DeploymentStatus.DEPLOYED, aws_region=region,
        parameters={"project_name": "llm-gateway", "environment": "dev"},
        outputs={
            "gateway_endpoint": f"https://{host}",
            "master_key_secret_arn": f"arn:aws:secretsmanager:{region or E}:{ACCOUNT}:secret:{gid}-master-AbCdEf",
            "config_parameter_name": f"/{gid}/config.yaml",
            "alb_dns_name": "alb.internal.example", "cloudfront_distribution_id": "DIST1",
            "cluster_arn": f"arn:aws:ecs:{region or E}:{ACCOUNT}:cluster/{gid}-cluster",
            "service_arn": f"arn:aws:ecs:{region or E}:{ACCOUNT}:service/{gid}-cluster/{gid}-svc",
        },
    )
    fields.update(over)
    return Deployment(**fields)


def foundation(fid: str, region: Optional[str], *, langfuse: bool = True, **over) -> Deployment:
    out = {"langfuse_host": f"https://{fid}.langfuse.example.com", "langfuse_secret_name": f"{fid}-seed"} if langfuse else {}
    fields: Dict[str, Any] = dict(deployment_id=fid, deployment_name=fid, template_id="foundation-stack",
                                  status=DeploymentStatus.DEPLOYED, aws_region=region, outputs=out)
    fields.update(over)
    return Deployment(**fields)


def _table(res, name="deployments"):
    res.create_table(
        TableName=name, BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
    )
    return res.Table(name)


@pytest.fixture
def ddb():
    import boto3
    from moto import mock_aws

    with mock_aws():
        res = boto3.resource("dynamodb", region_name=E)
        yield _table(res)


def persist(table, *items: Dict[str, Any]) -> AwsDeploymentSource:
    for it in items:
        table.put_item(Item=it)
    return AwsDeploymentSource(table)


def reg(source, **kw):
    inv = FakeInventory({"gw-east": ecs_match("gw-east", E), "gw-west": ecs_match("gw-west", W)})
    return registry(FakeStore(), deployments=source, inventory=kw.pop("inventory", inv), langfuse=kw.pop("langfuse", FakeLangfuse(LF)), **kw)


def statuses(plan):
    return {c.gateway_id: (c.status, c.reason) for c in plan.candidates}


# ----------------------------------------------------------------------- the reviewed defect


def test_the_persisted_row_has_aws_region_and_no_region():
    item = to_item(gateway("gw-east", E))
    assert item["aws_region"] == E and "region" not in item


def test_two_persisted_gateways_in_different_regions_resolve_deterministically(ddb):
    source = persist(ddb, to_item(gateway("gw-west", W)), to_item(gateway("gw-east", E)))
    plan = reg(source).plan_discovery()
    assert statuses(plan) == {"gw-east": ("resolved", None), "gw-west": ("resolved", None)}
    assert {b.gateway_id: b.region for b in plan.bindings.values()} == {"gw-east": E, "gw-west": W}
    assert set(plan.bindings) == {derive_integration_id(E, "gw-east"), derive_integration_id(W, "gw-west")}


def test_scan_and_insert_order_do_not_change_ids_candidates_or_digest(ddb):
    rows = [to_item(gateway("gw-east", E)), to_item(gateway("gw-west", W))]
    forward = reg(persist(ddb, *rows)).plan_discovery()
    import boto3
    from moto import mock_aws

    with mock_aws():
        backward = reg(persist(_table(boto3.resource("dynamodb", region_name=E), "d2"), *reversed(rows))).plan_discovery()
    assert forward.plan_digest == backward.plan_digest and [c.integration_id for c in forward.candidates] == [c.integration_id for c in backward.candidates]


def test_a_raw_serialized_item_with_an_enum_status_is_also_accepted():
    class Raw:
        def list_gateway_records(self):
            return [to_item(gateway("gw-east", E))]  # status is still the DeploymentStatus member here

    assert statuses(reg(Raw()).plan_discovery()) == {"gw-east": ("resolved", None)}


def test_discovery_passes_the_normalised_region_to_the_inventory(ddb):
    seen: List[Dict[str, Any]] = []

    class Spy(FakeInventory):
        def find_ecs_service(self, rec):
            seen.append(dict(rec))
            return super().find_ecs_service(rec)

    thin = gateway("gw-east", E, outputs={k: v for k, v in gateway("gw-east", E).outputs.items() if k not in ("cluster_arn", "service_arn")})
    source = persist(ddb, to_item(thin))
    reg(source, inventory=Spy({"gw-east": ecs_match("gw-east", E)})).plan_discovery()
    assert seen and seen[0]["region"] == E and seen[0]["aws_region"] == E


def test_the_real_inventory_resolves_a_persisted_record_that_has_no_region_key():
    inv, tagging = aws_stub([f"arn:aws:ecs:{E}:{ACCOUNT}:service/c1/svc-1"])
    rec = to_item(gateway("gw-alpha", E))
    rec["outputs"] = {**rec["outputs"], "gateway_endpoint": "https://gw-alpha.gateway.example.com"}
    assert "region" not in rec
    assert inv.find_ecs_service(rec).service_arn.endswith("service/c1/svc-1")
    assert {f["Key"]: f["Values"] for f in tagging.filters["TagFilters"]} == {"Module": ["llm-gateway"], "Project": ["llm-gateway"], "Environment": ["dev"]}


# ----------------------------------------------------------------------- foundation / Langfuse


def directory(source):
    secret = lambda region, name: f"arn:aws:secretsmanager:{region}:{ACCOUNT}:secret:{name}-GhIjKl"  # noqa: E731
    return FoundationLangfuseDirectory(source.list_foundation_records, secret, lambda endpoint, arn: f"proj-{endpoint.split('//')[1].split('.')[0]}")


def test_a_same_region_persisted_foundation_row_resolves_its_langfuse_reference(ddb):
    source = persist(ddb, to_item(foundation("fdn-east", E)), to_item(foundation("fdn-west", W)))
    east, west = directory(source).resolve(E), directory(source).resolve(W)
    assert isinstance(east, LangfuseRef) and east.endpoint == "https://fdn-east.langfuse.example.com" and east.secret_arn.endswith("fdn-east-seed-GhIjKl")
    assert isinstance(west, LangfuseRef) and west.endpoint == "https://fdn-west.langfuse.example.com"
    assert directory(source).resolve("eu-west-1") == "langfuse_not_found"


def test_two_deployed_foundations_in_one_region_are_ambiguous_not_picked(ddb):
    source = persist(ddb, to_item(foundation("fdn-a", E)), to_item(foundation("fdn-b", E)))
    assert directory(source).resolve(E) == "langfuse_ambiguous"


def test_a_foundation_row_that_is_not_deployed_or_has_no_langfuse_outputs_is_ignored(ddb):
    source = persist(
        ddb, to_item(foundation("fdn-east", E)), to_item(foundation("fdn-old", E, status=DeploymentStatus.FAILED)),
        to_item(foundation("fdn-bare", E, langfuse=False, aws_region=None)),
    )
    ref = directory(source).resolve(E)
    assert isinstance(ref, LangfuseRef) and ref.endpoint == "https://fdn-east.langfuse.example.com"


@pytest.mark.parametrize("bad", [
    pytest.param({"aws_region": None}, id="region-missing"),
    pytest.param({"aws_region": E, "_legacy_region": W}, id="region-conflict"),
    pytest.param({"aws_region": "mars-1"}, id="region-invalid"),
])
def test_a_relevant_foundation_row_with_an_unreadable_region_fails_closed_never_skipped(ddb, bad):
    item = to_item(foundation("fdn-bad", bad["aws_region"]))
    if "_legacy_region" in bad:
        item["region"] = bad["_legacy_region"]
    source = persist(ddb, to_item(foundation("fdn-east", E)), item)
    assert directory(source).resolve(E) == "langfuse_record_invalid"


# ----------------------------------------------------------------------- missing / conflicting / partial


def test_a_gateway_without_any_region_is_unresolved_and_does_not_block_the_others(ddb):
    source = persist(ddb, to_item(gateway("gw-east", E)), to_item(gateway("gw-none", None)))
    plan = reg(source).plan_discovery()
    assert statuses(plan) == {"gw-east": ("resolved", None), "gw-none": ("unresolved", "region_missing")}
    assert [e.integration_id for e in plan.entries] == [derive_integration_id(E, "gw-east")]


def test_conflicting_region_fields_fail_closed_with_no_arbitrary_fallback(ddb):
    item = to_item(gateway("gw-east", E))
    item["region"] = W  # a legacy key that disagrees with the authoritative one
    plan = reg(persist(ddb, item)).plan_discovery()
    assert statuses(plan) == {"gw-east": ("unresolved", "region_conflict")} and plan.entries == ()


def test_an_invalid_region_value_is_unresolved(ddb):
    plan = reg(persist(ddb, to_item(gateway("gw-east", "mars-1")))).plan_discovery()
    assert statuses(plan) == {"gw-east": ("unresolved", "region_invalid")}


# ----------------------------------------------------------------------- explicit legacy compatibility


def test_a_legacy_row_with_only_region_is_accepted_explicitly(ddb):
    item = to_item(gateway("gw-east", E))
    item.pop("aws_region")
    item["region"] = E
    plan = reg(persist(ddb, item)).plan_discovery()
    assert statuses(plan) == {"gw-east": ("resolved", None)}


def test_a_null_aws_region_falls_back_to_a_legacy_region_but_a_blank_one_does_not(ddb):
    ok = to_item(gateway("gw-east", None))
    ok["region"] = E
    blank = to_item(gateway("gw-west", None))
    blank["region"] = "  "
    plan = reg(persist(ddb, ok, blank)).plan_discovery()
    assert statuses(plan) == {"gw-east": ("resolved", None), "gw-west": ("unresolved", "region_missing")}


def test_both_fields_present_and_equal_is_accepted(ddb):
    item = to_item(gateway("gw-east", E))
    item["region"] = E
    assert statuses(reg(persist(ddb, item)).plan_discovery()) == {"gw-east": ("resolved", None)}


def test_an_unrelated_template_or_status_is_not_a_candidate_even_with_a_bad_region(ddb):
    other = to_item(Deployment(deployment_id="x", template_id="agent-x", status=DeploymentStatus.DEPLOYED, aws_region=None))
    failed = to_item(gateway("gw-dead", None, status=DeploymentStatus.FAILED))
    plan = reg(persist(ddb, to_item(gateway("gw-east", E)), other, failed)).plan_discovery()
    assert statuses(plan) == {"gw-east": ("resolved", None)}
