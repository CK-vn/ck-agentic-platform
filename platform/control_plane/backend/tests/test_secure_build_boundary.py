"""N8: what the build pipeline refuses, before approval, before an execution starts, and in the build.

The IAM side (what the build roles may do) is tested in infrastructure/tests/build_authority.
Route tests use the real routes and approval code against moto. Build tests run the real
CodeBuild commands with recording tool stubs.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys

import pytest
import yaml

from core.config import settings
from models.deployment import Deployment, DeploymentStatus, StatusHistoryEntry
from secure import build_boundary
from secure_alt_deploy_world import FRAMEWORK, REGION
from secure_executor_harness import MODULES, SPEC, Job
from secure_gate_fakes import policy
from services.template_catalog import TemplateCatalog
from services.template_job_service import has_pipeline_jobs
from test_secure_destroy_teardown import (  # noqa: F401
    ALICE, approve_last, archive, assert_refused, auto_approve, destroy, destroyed_stages, execution, require_approval,
    seed_record, state, world)

HASH = "a" * 64
CONTROL_POOL = "us-east-1_Control01"
REFUSED = {"agent-safety", "agentcore-in-a-box", "ai-eval-platform", "case-management", "kyc-governance-insights",
           "merchant-onboarding", "secure-agentcore-app", "shopping-concierge-agent"}


@pytest.fixture(scope="module")
def catalog():
    return TemplateCatalog(templates_dir=settings.TEMPLATES_DIR, extra_dirs=[settings.REFERENCE_IMPLEMENTATIONS_DIR])


@pytest.fixture
def control_pool(monkeypatch):
    monkeypatch.setattr(settings, "COGNITO_USER_POOL_ID", CONTROL_POOL)


def redeploy(world, deployment_id):  # noqa: F811
    return world.http.post(f"/deployments/{deployment_id}/redeploy", json={},
                           headers={"x-test-principal": ALICE, "Idempotency-Key": "idem-redeploy-0001"})


# --- the matrix, over the catalog that ships ---------------------------------------------------


def test_every_shipped_template_with_jobs_is_either_built_or_says_why_not(catalog):
    with_jobs = {t.metadata.id: t for t in catalog.list_templates() if has_pipeline_jobs(t)}
    refused = {i for i, t in with_jobs.items() if t.metadata.deploy_refusal}
    assert refused == REFUSED
    assert set(with_jobs) - refused == set(build_boundary.BUILDS)
    for i in refused:
        refusal = with_jobs[i].metadata.deploy_refusal
        assert refusal["code"] == "build_not_supported" and i in refusal["message"] and build_boundary.DOC in refusal["message"]


def test_a_template_without_jobs_is_only_packaged_and_stays_available(catalog):
    without = [t for t in catalog.list_templates() if not has_pipeline_jobs(t)]
    assert len(without) > 10 and all(t.metadata.deploy_refusal is None for t in without)


def test_a_template_cannot_clear_its_own_refusal(tmp_path):
    root = tmp_path / "shopping-concierge-agent"
    root.mkdir()
    source = json.loads(open(f"{settings.REFERENCE_IMPLEMENTATIONS_DIR}/shopping-concierge-agent/template.json").read())
    (root / "template.json").write_text(json.dumps({**source, "deploy_refusal": None}))
    (template,) = TemplateCatalog(templates_dir=str(tmp_path)).list_templates()
    assert template.metadata.deploy_refusal["code"] == "build_not_supported"


@pytest.mark.parametrize("template_id, iac_type, allowed", [
    ("foundation-stack", "terraform", True), ("llm-gateway", "terraform", True), ("foundry-kyc_banking", "terraform", True),
    ("sales-recommend", "terraform", True), ("market-surveillance", "terraform", True), ("market-surveillance", None, True),
    ("foundation-stack", "cdk", False), ("llm-gateway", "cloudformation", False), ("foundry-kyc_banking", "sam", False),
    ("sales-recommend", "bash", False), ("new-template", "terraform", False), ("", "terraform", False), (None, "terraform", False),
    ("Foundation-Stack", "terraform", False), ("llm-gateway ", "terraform", False), ("x-foundry-kyc", "terraform", False),
])
def test_what_is_not_listed_is_refused(template_id, iac_type, allowed):
    refusal = build_boundary.template_refusal(template_id, iac_type)
    assert (refusal is None) is allowed
    if refusal:
        assert refusal["code"] == "build_not_supported"


# --- refused before anyone is asked to approve -------------------------------------------------


@pytest.mark.parametrize("template_id", sorted(REFUSED))
def test_an_unsupported_template_is_refused_before_approval(world, catalog, template_id):  # noqa: F811
    for pattern in catalog.get_template(template_id).metadata.deployment_patterns:
        r = world.post("create", {}, template_id=template_id, iac_type=pattern.id, key=f"idem-{pattern.id}-0001")
        assert_refused(world, r, "build_not_supported")


@pytest.mark.parametrize("template_id", ["shopping-concierge-agent", "agentcore-in-a-box", "secure-agentcore-app"])
def test_an_unsupported_record_cannot_be_redeployed_and_can_still_be_read(world, template_id):  # noqa: F811
    seed_record(world, "old-1", template_id)
    r = redeploy(world, "old-1")
    assert_refused(world, r, "build_not_supported")
    assert "not changed" in r.json()["detail"]["message"] and "by hand" in r.json()["detail"]["message"]
    assert r.json()["detail"]["deployment_id"] == "old-1"
    read = world.http.get("/deployments/old-1", headers={"x-test-principal": ALICE})
    assert read.status_code == 200 and read.json()["status"] == "deployed"


def test_no_approval_rule_lets_an_unsupported_template_through(world):  # noqa: F811
    world.policies.policies = [policy(mode="auto_approve")]
    r = world.post("create", {}, template_id="shopping-concierge-agent", iac_type="cdk")
    assert_refused(world, r, "build_not_supported")


def test_a_command_approved_before_the_boundary_existed_does_not_run(world, monkeypatch):  # noqa: F811
    from api.routes import deployments

    with monkeypatch.context() as m:
        m.setattr(deployments, "_refuse_new_build", lambda *a: None)
        r = world.post("create", {"project_name": "x"}, template_id="agent-safety", iac_type="terraform")
        assert r.status_code == 202, r.text
    assert approve_last(world).status_code != 200
    (row,) = world.approval_rows()
    assert row["execution_state"] == "failed" and "does not build" in row["execution_detail"], row
    assert world.deployed_rows() == [] and world.sfn.inputs == []


def test_a_redeploy_approved_before_the_boundary_existed_does_not_run(world, monkeypatch, released_gateway_image):  # noqa: F811
    from api.routes import deployments

    seed_record(world, "gw-2", "llm-gateway", {"project_name": "gw"})        # state still at the old location
    with monkeypatch.context() as m:
        m.setattr(deployments, "_refuse_existing_build", lambda *a: None)
        r = redeploy(world, "gw-2")
        assert r.status_code == 202, r.text
    approve_last(world)
    assert world.sfn.inputs == []
    row = world.deployments.get_item(Key={"pk": "DEPLOY#gw-2", "sk": "META"})["Item"]
    assert row["status"] == "deployed" and row["s3_key"] == "k.zip"


# --- this platform's own user pool --------------------------------------------------------------


@pytest.mark.parametrize("template_id", ["foundation-stack", "llm-gateway"])
def test_a_template_may_not_use_the_platforms_own_user_pool(world, control_pool, released_gateway_image, template_id):  # noqa: F811
    r = world.post("create", {"project_name": "x", "cognito_user_pool_id": CONTROL_POOL}, template_id=template_id)
    assert_refused(world, r, "control_user_pool_not_allowed")
    assert r.json()["detail"]["fields"] == ["cognito_user_pool_id"]


def test_the_gateway_page_refuses_it_too(world, control_pool, released_gateway_image):  # noqa: F811
    assert_refused(world, world.post("llm_gateway", cognito_user_pool_id=CONTROL_POOL), "control_user_pool_not_allowed")


def test_an_existing_deployment_that_uses_it_is_refused(world, control_pool, released_gateway_image):  # noqa: F811
    seed_record(world, "gw-2", "llm-gateway", {"cognito_user_pool_id": CONTROL_POOL}, state_root="gateway")
    assert_refused(world, redeploy(world, "gw-2"), "control_user_pool_not_allowed")
    assert_refused(world, destroy(world, "gw-2"), "control_user_pool_not_allowed")


@pytest.mark.parametrize("pool, control", [("us-east-1_Other01", CONTROL_POOL), ("", CONTROL_POOL), (None, CONTROL_POOL), ("", ""), (None, None)])
def test_another_pool_or_none_is_allowed(pool, control):
    assert build_boundary.user_pool_refusal("llm-gateway", {"cognito_user_pool_id": pool}, control) is None


# --- state that is still at its old location ----------------------------------------------------


@pytest.mark.parametrize("template_id", ["foundation-stack", "llm-gateway"])
def test_a_record_whose_state_was_not_moved_is_refused(world, released_gateway_image, template_id):  # noqa: F811
    seed_record(world, "old-1", template_id, {"project_name": "x"})
    assert_refused(world, redeploy(world, "old-1"), "state_migration_required")
    assert_refused(world, destroy(world, "old-1"), "state_migration_required")


def test_a_new_deployment_records_where_its_state_is(world, released_gateway_image):  # noqa: F811
    world.policies.policies = [policy(mode="auto_approve")]
    # The gateway last: once it is there and not listed, no catalog template is built.
    for template_id, expected, params in (("market-surveillance", None, {}),
                                          ("llm-gateway", "gateway", {"project_name": "x"})):
        r = world.post("create", params, template_id=template_id, key=f"idem-{template_id}")
        assert r.status_code == 201, r.text
        (row,) = [d for d in world.deployed_rows() if d["template_id"] == template_id]
        assert row.get("state_root") == expected and ("state_root" in row) is bool(expected)
        assert world.sfn.inputs[-1]["state_expected"] == ""
    assert build_boundary.state_root("foundation-stack") == "foundation"


def test_a_caller_cannot_set_where_the_state_is(world, released_gateway_image):  # noqa: F811
    world.policies.policies = [policy(mode="auto_approve")]
    r = world.post("create", {}, template_id="market-surveillance", state_root="gateway")
    assert r.status_code in (201, 422)
    assert all("state_root" not in d for d in world.deployed_rows())


def test_the_inventory_names_every_new_refusal(world, control_pool):  # noqa: F811
    from cli import teardown_inventory

    seed_record(world, "fdn-old", "foundation-stack", {"project_name": "x"})
    seed_record(world, "gw-pool", "llm-gateway", {"cognito_user_pool_id": CONTROL_POOL}, state_root="gateway")
    seed_record(world, "gw-ok", "llm-gateway", {"project_name": "x"}, state_root="gateway")
    seed_record(world, "fnd-cdk", "foundry-kyc_banking", {"USE_CASE_ID": "kyc_banking", "FRAMEWORK": FRAMEWORK}, iac_type="cdk")
    rows = {r["deployment_id"]: r["destroy"] for r in teardown_inventory.inventory()}
    assert rows["fdn-old"] == "state_migration_required"
    assert rows["gw-pool"] == "control_user_pool_not_allowed"
    assert rows["gw-ok"] == "supported"
    assert rows["fnd-cdk"] != "supported"
    assert world.writes() == []


# --- the last check before an execution starts ---------------------------------------------------


def _gateway(**over):
    return Deployment(**{"deployment_id": "gw-9", "deployment_name": "gw", "template_id": "llm-gateway", "iac_type": "terraform",
                         "s3_bucket": "b", "s3_key": "k.zip", "s3_sha256": HASH, "state_root": "gateway",
                         "status": DeploymentStatus.DEPLOYED, **over})


@pytest.mark.parametrize("over, path, message", [
    ({}, "/elsewhere/llm-gateway", "own template"),
    ({"s3_sha256": None}, None, "no packaged bundle"), ({"s3_sha256": "A" * 64}, None, "no packaged bundle"),
    ({"s3_key": None}, None, "no packaged bundle"),
    ({"state_root": None}, None, "has not been moved"), ({"state_root": "foundation"}, None, "has not been moved"),
    ({"iac_type": "cdk"}, None, "not built"), ({"template_id": "agent-safety"}, None, "not built"),
])
@pytest.mark.parametrize("start", ["start_pipeline", "start_destroy_pipeline"])
def test_dispatch_refuses_before_an_execution_starts(world, catalog, start, over, path, message):  # noqa: F811
    from services.pipeline_service import PipelineService

    service = PipelineService(settings.STATE_MACHINE_ARN, REGION)
    template = catalog.get_template("llm-gateway")
    if path:
        template = template.model_copy(update={"path": path})
    with pytest.raises(ValueError, match=message):
        getattr(service, start)(_gateway(**over), template)
    assert world.sfn.inputs == []


@pytest.mark.parametrize("start", ["start_pipeline", "start_destroy_pipeline"])
def test_dispatch_starts_the_platforms_own_bundle(world, catalog, start):  # noqa: F811
    from services.pipeline_service import PipelineService

    getattr(PipelineService(settings.STATE_MACHINE_ARN, REGION), start)(_gateway(), catalog.get_template("llm-gateway"))
    (sent,) = world.sfn.inputs
    assert sent["template_id"] == "llm-gateway" and sent["s3_sha256"] == HASH and not sent.get("codecommit_repo")


@pytest.mark.parametrize("history, action, expected", [
    ([], "deploy", ""), (["pending", "failed"], "deploy", ""),
    (["deployed"], "deploy", "true"), (["deployed", "failed"], "deploy", "true"), ([], "destroy", "true"),
])
def test_the_build_is_told_when_resources_should_exist(world, catalog, history, action, expected):  # noqa: F811
    from services.pipeline_service import PipelineService

    d = _gateway(status_history=[StatusHistoryEntry(status=s, timestamp="2026-01-01T00:00:00") for s in history])
    service = PipelineService(settings.STATE_MACHINE_ARN, REGION)
    (service.start_pipeline if action == "deploy" else service.start_destroy_pipeline)(d, catalog.get_template("llm-gateway"))
    assert world.sfn.inputs[0]["state_expected"] == expected


# --- no shared build while a peer's network is not closed to it (M4) --------------------------------


@pytest.fixture
def listed(monkeypatch):
    """The world these tests share already has fdn-1 and gw-1, which are always listed here."""
    return lambda ids: monkeypatch.setattr(settings, "BUILD_PEER_DEPLOYMENT_IDS", f"fdn-1,gw-1,{ids}")


def _peer(world, deployment_id="peer-1", template_id="llm-gateway", **over):  # noqa: F811
    seed_record(world, deployment_id, template_id, {"project_name": "p"}, state_root=build_boundary.state_root(template_id), **over)


@pytest.mark.parametrize("ids", ["", " , ", "peer-2", "peer", "peer-10"])
@pytest.mark.parametrize("status", ["pending", "deploying", "deployed", "failed", "destroying"])
def test_a_catalog_build_waits_until_every_live_peer_is_listed(world, listed, ids, status):  # noqa: F811
    listed(ids)
    _peer(world, status=status)
    r = world.post("create", {}, template_id="sales-recommend")
    assert_refused(world, r, "peer_networks_not_listed")
    assert r.json()["detail"]["deployment_ids"] == ["peer-1"]


def test_a_foundation_counts_and_a_destroyed_peer_does_not(world, listed):  # noqa: F811
    listed("peer-1")
    _peer(world, "gone", status="destroyed")
    assert world.post("create", {}, template_id="sales-recommend").status_code == 202
    _peer(world, "fdn-2", "foundation-stack")
    r = world.post("create", {}, template_id="sales-recommend", key="idem-second-0001")
    assert r.status_code == 409 and r.json()["detail"]["deployment_ids"] == ["fdn-2"]


@pytest.mark.parametrize("template_id", ["sales-recommend", "market-surveillance", "foundry-kyc_banking"])
def test_with_an_empty_list_nothing_shared_is_built_and_a_teardown_needs_no_unlisted_peer(template_id):
    check = build_boundary.peer_network_refusal
    assert check(template_id, [], "")["code"] == "peer_networks_not_listed"
    assert check(template_id, [], "", destroying=True) is None
    assert check(template_id, [_gateway()], "", destroying=True)["deployment_ids"] == ["gw-9"]
    assert check(template_id, [_gateway()], "x, gw-9") is None
    assert check(template_id, [_gateway()], "x, gw-9", destroying=True) is None


@pytest.mark.parametrize("template_id", ["llm-gateway", "foundation-stack"])
def test_the_peers_themselves_can_always_be_built(template_id):
    assert build_boundary.peer_network_refusal(template_id, [_gateway()], "") is None


@pytest.mark.parametrize("vpc, refused", [("vpc-control", True), ("vpc-own", True), ("vpc-reused", True), (" vpc-own ", True),
                                          ("vpc-gone", False), ("vpc-new", False), ("", False), (None, False)])
def test_a_gateway_gets_no_vpc_that_iam_closes_to_its_build(world, monkeypatch, released_gateway_image, vpc, refused):  # noqa: F811
    monkeypatch.setattr(settings, "CONTROL_PLANE_VPC_ID", "vpc-control")
    _peer(world, "fdn-own", "foundation-stack", outputs={"vpc_id": "vpc-own"})
    _peer(world, "fdn-gone", "foundation-stack", outputs={"vpc_id": "vpc-gone"}, status="destroyed")
    seed_record(world, "fdn-reused", "foundation-stack", {"existing_vpc_id": "vpc-reused"}, state_root="foundation")
    r = world.post("create", {"project_name": "x", "existing_vpc_id": vpc}, template_id="llm-gateway")
    assert (r.status_code == 409) is refused, r.text
    seed_record(world, "gw-there", "llm-gateway", {"project_name": "x", "existing_vpc_id": vpc}, state_root="gateway")
    if refused:
        assert_refused(world, r, "gateway_needs_its_own_vpc")
        assert_refused(world, redeploy(world, "gw-there"), "gateway_needs_its_own_vpc")
        assert_refused(world, destroy(world, "gw-there"), "gateway_needs_its_own_vpc")


def test_the_gateway_page_refuses_such_a_vpc_too(world, monkeypatch, released_gateway_image):  # noqa: F811
    monkeypatch.setattr(settings, "CONTROL_PLANE_VPC_ID", "vpc-control")
    assert_refused(world, world.post("llm_gateway", existing_vpc_id="vpc-control"), "gateway_needs_its_own_vpc")


def test_an_existing_catalog_deployment_waits_too_and_the_inventory_says_so(world, listed):  # noqa: F811
    from cli import teardown_inventory

    listed("peer-0")
    _peer(world)
    seed_record(world, "sales-1", "sales-recommend")
    assert_refused(world, redeploy(world, "sales-1"), "peer_networks_not_listed")
    assert_refused(world, destroy(world, "sales-1"), "peer_networks_not_listed")
    rows = {r["deployment_id"]: r for r in teardown_inventory.inventory()}
    assert rows["sales-1"]["destroy"] == "peer_networks_not_listed" and rows["sales-1"]["deployment_ids"] == ["peer-1"]
    assert rows["peer-1"]["destroy"] == "supported"


def test_a_peer_made_while_a_build_waited_for_approval_stops_it(world, listed):  # noqa: F811
    listed("peer-0")
    assert world.post("create", {}, template_id="sales-recommend").status_code == 202
    _peer(world)
    assert approve_last(world).status_code != 200
    (row,) = world.approval_rows()
    assert row["execution_state"] == "failed" and "peer-1" in row["execution_detail"], row
    assert world.sfn.inputs == []


@pytest.mark.parametrize("start", ["start_pipeline", "start_destroy_pipeline"])
def test_dispatch_checks_the_peers_once_more(world, catalog, listed, start):  # noqa: F811
    from services.pipeline_service import PipelineService

    listed("peer-0")
    _peer(world)
    service = PipelineService(settings.STATE_MACHINE_ARN, REGION)
    sales = _gateway(deployment_id="sales-1", template_id="sales-recommend", state_root=None)
    with pytest.raises(ValueError, match="peer-1"):
        getattr(service, start)(sales, catalog.get_template("sales-recommend"))
    assert world.sfn.inputs == []
    listed("peer-0, peer-1")
    getattr(service, start)(sales, catalog.get_template("sales-recommend"))
    assert len(world.sfn.inputs) == 1


# --- the Foundry routes and every other start obey the same rule ---------------------------------

FOUNDRY_OPS = ["foundry", "foundry_git"]
UNLISTED = ["", " , ", "peer-0", "peer-10", "fdn-1,gw-1,peer"]  # empty, or listed only in part


def _new_peer(world):  # noqa: F811
    """A foundation whose first build failed: live, not listed, and not one the platform routes to."""
    _peer(world, template_id="foundation-stack", status="failed")


def _only(monkeypatch, ids):
    """Replaces what conftest lists for the whole suite."""
    monkeypatch.setattr(settings, "BUILD_PEER_DEPLOYMENT_IDS", ids)


@pytest.mark.parametrize("listed_ids", UNLISTED)
@pytest.mark.parametrize("approval", [require_approval, auto_approve])
@pytest.mark.parametrize("op", FOUNDRY_OPS)
def test_a_foundry_route_refuses_an_unlisted_peer_before_approval(world, monkeypatch, op, approval, listed_ids):  # noqa: F811
    _only(monkeypatch, listed_ids)
    _new_peer(world)
    approval(world)
    r = world.post(op)
    assert_refused(world, r, "peer_networks_not_listed")
    assert "peer-1" in r.json()["detail"]["deployment_ids"]
    assert world.posts == [] and world.sfn.inputs == []


@pytest.mark.parametrize("op", FOUNDRY_OPS)
def test_a_foundry_route_builds_when_every_live_peer_is_listed(world, monkeypatch, op):  # noqa: F811
    _only(monkeypatch, "fdn-1,gw-1,peer-1")
    _new_peer(world)
    auto_approve(world)
    assert world.post(op).status_code == 201
    assert len(world.sfn.inputs) == 1


@pytest.mark.parametrize("op", FOUNDRY_OPS)
def test_a_retry_of_a_build_that_ran_is_answered_after_a_new_peer_appeared(world, monkeypatch, op):  # noqa: F811
    _only(monkeypatch, "fdn-1,gw-1")
    auto_approve(world)
    first = world.post(op)
    assert first.status_code == 201, first.text
    _new_peer(world)
    again = world.post(op)
    assert again.status_code == 201 and again.json()["deployment_id"] == first.json()["deployment_id"]
    assert len(world.sfn.inputs) == 1


@pytest.mark.parametrize("op", FOUNDRY_OPS)
def test_an_approval_given_before_a_peer_appeared_builds_nothing(world, monkeypatch, op):  # noqa: F811
    _only(monkeypatch, "fdn-1,gw-1")
    assert world.post(op).status_code == 202
    _new_peer(world)
    world.ops.clear()
    assert approve_last(world).status_code != 200
    (row,) = world.approval_rows()
    assert row["execution_state"] == "failed" and "peer-1" in row["execution_detail"], row
    assert world.sfn.inputs == [] and world.posts == []
    assert [i["deployment_id"] for i in world.deployed_rows()] == ["peer-1"]


class _NoRecords:
    """A deployment service that knows of no peer: what a gate reading the wrong one would see."""

    class table:  # noqa: N801
        @staticmethod
        def scan(**_):
            return {"Items": []}


@pytest.mark.parametrize("approved_first", [False, True])
@pytest.mark.parametrize("op", FOUNDRY_OPS)
def test_the_foundry_routes_read_the_records_of_their_own_service(world, monkeypatch, op, approved_first):  # noqa: F811
    from api.routes import deployments

    _only(monkeypatch, "fdn-1,gw-1")
    monkeypatch.setattr(deployments, "get_deploy_svc", lambda: _NoRecords())
    if approved_first:
        assert world.post(op).status_code == 202
        _new_peer(world)
        approve_last(world)
        (row,) = world.approval_rows()
        assert row["execution_state"] == "failed" and "peer-1" in row["execution_detail"], row
    else:
        _new_peer(world)
        assert_refused(world, world.post(op), "peer_networks_not_listed")
    assert world.sfn.inputs == [] and world.posts == []


@pytest.mark.parametrize("claimed_first", [False, True])
@pytest.mark.parametrize("action", ["deploy", "destroy"])
def test_no_start_of_a_shared_build_passes_an_unlisted_peer(world, monkeypatch, action, claimed_first):  # noqa: F811
    from services import state_lock
    from services.deployment_service import DeploymentService

    _only(monkeypatch, "fdn-1,gw-1")
    seed_record(world, "app-1", "foundry-kyc_banking", {"USE_CASE_ID": "kyc_banking", "FRAMEWORK": FRAMEWORK},
                status="failed")
    _new_peer(world)
    svc = DeploymentService("deployments", REGION)
    deployment = svc.get_deployment("app-1")

    def start():
        lease = state_lock.admit(svc, deployment, action=action) if claimed_first else None
        state_lock.start(world.sfn, svc, deployment, action=action, state_machine_arn=settings.STATE_MACHINE_ARN,
                         name="n", sf_input={}, lease=lease)

    with pytest.raises(state_lock.StateLockRefused) as refused:
        start()
    assert refused.value.detail["code"] == "peer_networks_not_listed"
    assert world.sfn.inputs == []
    assert [i for i in world.deployments.scan()["Items"] if i["sk"] == "LOCK" and i.get("holder_token")] == []
    _only(monkeypatch, "fdn-1,gw-1,peer-1")
    start()
    assert len(world.sfn.inputs) == 1


# --- the build refuses on its own ----------------------------------------------------------------

TF = {"iac/terraform/main.tf": 'resource "aws_iam_role" "task" {\n  name = "t"\n}\n'}


def build(tmp_path, template_id="llm-gateway", action="deploy", files=None, sent=None, before=None, **env):
    data = archive(files or TF)
    job = Job(tmp_path / "job")
    if before:
        before(job)
    p = job.run(data, {**execution(data, action=action, template_id=template_id), **(sent or {})}, **env)
    return job, p


def assert_nothing_ran(job, p, message):
    assert p.returncode != 0 and message in p.stderr, p.stdout + p.stderr
    assert job.calls("terraform") == [] and job.calls("aws", "s3api", "put-object") == []


@pytest.mark.parametrize("template_id, env, sent, message", [
    ("llm-gateway", {"BUILD_AUTHORITY": "shared", "BUILD_TEMPLATE_ID": ""}, {}, "its own build project"),
    ("foundation-stack", {"BUILD_AUTHORITY": "shared", "BUILD_TEMPLATE_ID": ""}, {}, "its own build project"),
    ("foundry-kyc", {"BUILD_AUTHORITY": "gateway", "BUILD_TEMPLATE_ID": "llm-gateway"}, {}, "does not build this template"),
    ("llm-gateway", {"BUILD_AUTHORITY": "foundation", "BUILD_TEMPLATE_ID": "foundation-stack"}, {}, "does not build this template"),
    ("llm-gateway", {"BUILD_TEMPLATE_ID": ""}, {}, "does not build this template"),
    ("llm-gateway", {"BUILD_AUTHORITY": ""}, {}, "BUILD_AUTHORITY is not set"),
    ("llm-gateway", {"BUILD_AUTHORITY": "admin"}, {}, "BUILD_AUTHORITY is not set"),
    ("llm-gateway", {}, {"codecommit_repo": "r", "codecommit_commit": "c" * 40}, "not built from a Git repository"),
    ("foundation-stack", {}, {"codecommit_branch": "main"}, "not built from a Git repository"),
    ("llm-gateway", {}, {"s3_sha256": ""}, "bundle hash is missing"),
    ("foundry-kyc", {}, {"iac_type": "cdk"}, "CDK, CloudFormation and SAM"),
    ("foundry-kyc", {}, {"iac_type": "cloudformation"}, "CDK, CloudFormation and SAM"),
    ("foundry-kyc", {}, {"iac_type": "sam"}, "CDK, CloudFormation and SAM"),
    ("llm-gateway", {}, {"state_expected": "no"}, "STATE_EXPECTED is not valid"),
])
@pytest.mark.parametrize("action", ["deploy", "destroy"])
def test_the_build_checks_what_it_was_given_before_any_tool(tmp_path, template_id, env, sent, message, action):
    job, p = build(tmp_path, template_id, action, sent=sent, **env)
    assert_nothing_ran(job, p, message)
    assert job.calls("aws") == []


@pytest.mark.parametrize("template_id, root", [("llm-gateway", "gateway"), ("foundation-stack", "foundation"), ("sales-recommend", "deployments")])
def test_each_build_keeps_its_state_and_outputs_under_its_own_prefix(tmp_path, template_id, root):
    job, p = build(tmp_path, template_id)
    assert p.returncode == 0, p.stderr
    (init,) = job.calls("terraform", "init")
    assert f"-backend-config=key={root}/d-1/terraform.tfstate" in init
    (put,) = job.calls("aws", "s3api", "put-object")
    assert put[put.index("--key") + 1] == ("" if root == "deployments" else f"{root}/") + "d-1/outputs.ddb.json"


@pytest.mark.parametrize("action", ["deploy", "destroy"])
@pytest.mark.parametrize("template_id", ["llm-gateway", "foundation-stack"])
def test_a_state_still_at_the_old_location_stops_the_build(tmp_path, template_id, action):
    # The stub answers 1 object for the listing when this file exists.
    job, p = build(tmp_path, template_id, action, before=lambda j: (j.root / "orphan-ui.json").write_text("{}"))
    assert_nothing_ran(job, p, "still at its old location")
    listed = [c[c.index("--prefix") + 1] for c in job.calls("aws", "s3api", "list-objects-v2")]
    assert listed == [f"{'gateway' if template_id == 'llm-gateway' else 'foundation'}/d-1/terraform.tfstate", "deployments/d-1/terraform.tfstate"]


@pytest.mark.parametrize("template_id", ["llm-gateway", "foundation-stack"])
def test_an_object_planted_at_the_old_location_does_not_stop_a_build_with_its_own_state(tmp_path, template_id):
    """Every template of the shared build could write there (review finding B1)."""
    def planted(job):
        (job.root / "orphan-ui.json").write_text("{}")
        (job.root / "own-state").touch()
        state(job, "terraform", ("aws_ecs_cluster", "litellm", {}))

    job, p = build(tmp_path, template_id, sent={"state_expected": "true"}, before=planted)
    assert p.returncode == 0 and job.calls("terraform", "apply"), p.stderr
    assert not any("deployments/d-1" in a for c in job.calls("terraform", "init") for a in c)


@pytest.mark.parametrize("template_id, key", [("llm-gateway", "key-of-gateway"), ("foundation-stack", "key-of-foundation"), ("sales-recommend", "key-of-the-apps")])
def test_a_template_gets_the_key_of_its_own_gate_in_the_environment_only(tmp_path, template_id, key):
    job, p = build(tmp_path, template_id)
    assert p.returncode == 0 and (job.root / "edge-key").read_text() == key
    assert key not in job.log.read_text() + p.stdout + p.stderr


@pytest.mark.parametrize("template_id", ["llm-gateway", "foundation-stack"])
def test_a_console_is_not_deployed_without_a_key_and_can_still_be_removed(tmp_path, template_id):
    # Not even with the apps' key at hand, which every shared build has.
    without = {"AVA_EDGE_SIGNING_SECRET": "", "AVA_FSI_APP_SIGNING_SECRET": "key-of-the-apps"}
    job, p = build(tmp_path / "a", template_id, **without)
    assert_nothing_ran(job, p, "no signing key for its edge gate")
    has_state = lambda j: state(j, "terraform", ("aws_ecs_cluster", "litellm", {}))  # noqa: E731
    job, p = build(tmp_path / "b", template_id, action="destroy", sent={"state_expected": "true"}, before=has_state, **without)
    assert p.returncode == 0 and destroyed_stages(job) == ["terraform"], p.stderr


def test_a_state_listing_that_fails_stops_the_build(tmp_path):
    job, p = build(tmp_path, before=lambda j: (j.root / "fail-list").touch())
    assert p.returncode != 0 and job.calls("terraform") == []


@pytest.mark.parametrize("action, expected", [("destroy", "true"), ("deploy", "true")])
def test_an_empty_state_is_not_a_reason_to_create_or_to_report_destroyed(tmp_path, action, expected):
    job, p = build(tmp_path, action=action, sent={"state_expected": expected})
    assert p.returncode != 0 and "no Terraform state holds any resource" in p.stderr
    assert not any(job.calls("terraform", verb) for verb in ("plan", "apply", "destroy"))
    assert job.calls("aws", "s3api", "put-object") == []


def test_a_state_with_resources_is_updated_and_destroyed(tmp_path):
    has_state = lambda j: state(j, "terraform", ("aws_ecs_cluster", "litellm", {}))  # noqa: E731
    job, p = build(tmp_path / "a", sent={"state_expected": "true"}, before=has_state)
    assert p.returncode == 0 and job.calls("terraform", "apply")
    job, p = build(tmp_path / "b", action="destroy", sent={"state_expected": "true"}, before=has_state)
    assert p.returncode == 0 and destroyed_stages(job) == ["terraform"]
    assert job.calls("aws", "s3api", "put-object") == []


# --- the outputs the state machine stores --------------------------------------------------------


def _script(name, module="codebuild"):
    """A Python file the buildspec writes, as it is written."""
    spec = SPEC if module == "codebuild" else yaml.safe_load((MODULES / module / "buildspec.yml").read_text())
    text = "\n".join(c for phase in spec["phases"].values() for c in phase["commands"])
    return re.search(rf"cat > /tmp/{re.escape(name)} << 'PYEOF'\n(.*?)\nPYEOF", text, re.S).group(1)


def _python(tmp_path, name, *args, module="codebuild", stdin="", **env):
    script = tmp_path / name
    script.write_text(_script(name, module).replace("/tmp/", f"{tmp_path}/"))
    return subprocess.run([sys.executable, "-I", str(script), *map(str, args)], capture_output=True, text=True, input=stdin, timeout=60, env=env)


def test_outputs_are_typed_and_a_sensitive_one_never_leaves_the_build(tmp_path):
    from boto3.dynamodb.types import TypeDeserializer

    outputs = {"url": {"value": "https://x"}, "count": {"value": 3}, "on": {"value": True}, "ids": {"value": ["a", {"b": None}]},
               "master": {"value": "sk-secret-value", "sensitive": True}}
    (tmp_path / "tf.json").write_text(json.dumps(outputs))
    p = _python(tmp_path, "merge_outputs.py", tmp_path / "tf.json", DEPLOYMENT_ID="d-1", IAC_TYPE="terraform")
    assert p.returncode == 0, p.stderr
    p = _python(tmp_path, "ddb_outputs.py")
    assert p.returncode == 0, p.stderr
    text = (tmp_path / "outputs.ddb.json").read_text()
    stored = {k: TypeDeserializer().deserialize(v) for k, v in json.loads(text).items()}
    assert "sk-secret-value" not in text and "master" not in stored
    assert stored["url"] == "https://x" and stored["count"] == "3" and stored["iac_type"] == "terraform"
    assert "status" not in stored and "deployment_id" not in stored


# --- the path and boundary every role gets ---------------------------------------------------------

IDENTITY = {"BUILD_IAM_PATH": "/ck-build/shared/", "BUILD_PERMISSIONS_BOUNDARY": "arn:aws:iam::123456789012:policy/cp-build-shared-boundary"}
OVERRIDE = "zz_ck_build_identity_override.tf.json"


def identity(tmp_path, files, **env):
    root = tmp_path / "src"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root, _python(tmp_path, "build_identity.py", root, **{**IDENTITY, **env})


def test_both_pipelines_use_the_same_reviewed_step():
    assert _script("build_identity.py") == _script("build_identity.py", "frontier_agents_pipeline")


def test_every_role_policy_and_profile_gets_the_path_and_roles_the_boundary(tmp_path):
    files = {"a/main.tf": 'resource "aws_iam_role" "one" {}\n  resource aws_iam_role two {\n}\nresource "aws_iam_policy" "p" {\n}\n'
                          '# resource "aws_iam_role" "comment" {}\n/* resource "aws_iam_role" "block" {} */\n'
                          'resource "aws_iam_role_policy" "inline" {}\ndata "aws_iam_role" "read" {}\n',
             "b/mod/roles.tf": 'resource "aws_iam_instance_profile" "ip" {}\n', "c/other.tf": 'resource "aws_s3_bucket" "b" {}\n'}
    root, p = identity(tmp_path, files)
    assert p.returncode == 0, p.stderr
    path = IDENTITY["BUILD_IAM_PATH"]
    role = {"path": path, "permissions_boundary": IDENTITY["BUILD_PERMISSIONS_BOUNDARY"]}
    assert json.loads((root / "a" / OVERRIDE).read_text()) == {"resource": {
        "aws_iam_role": {"one": role, "two": role}, "aws_iam_policy": {"p": {"path": path}}}}
    assert json.loads((root / "b/mod" / OVERRIDE).read_text()) == {"resource": {"aws_iam_instance_profile": {"ip": {"path": path}}}}
    assert not (root / "c" / OVERRIDE).exists()
    assert {n: (root / n).read_text() for n in files} == files          # the source itself is not edited


def test_the_same_source_always_gives_the_same_files_and_the_log_names_them(tmp_path):
    import hashlib

    for d in ("1", "2"):
        (tmp_path / d).mkdir()
    first, a = identity(tmp_path / "1", TF)
    second, b = identity(tmp_path / "2", TF)
    written = (first / "iac/terraform" / OVERRIDE).read_bytes()
    assert a.stdout == b.stdout and written == (second / "iac/terraform" / OVERRIDE).read_bytes()
    assert hashlib.sha256(written).hexdigest() in a.stdout


@pytest.mark.parametrize("files, env", [
    ({"main.tf.json": '{"resource": {"aws_iam_role": {"x": {}}}}'}, {}),
    ({OVERRIDE: '{"resource": {"aws_iam_role": {"x": {"permissions_boundary": null}}}}', **TF}, {}),
    (TF, {"BUILD_IAM_PATH": "/"}), (TF, {"BUILD_PERMISSIONS_BOUNDARY": ""}),
    (TF, {"BUILD_PERMISSIONS_BOUNDARY": 'arn:aws:iam::123456789012:policy/x" }'}),
])
def test_a_source_it_cannot_place_or_a_project_without_a_boundary_stops_the_build(tmp_path, files, env):
    _, p = identity(tmp_path, files, **env)
    assert p.returncode != 0


def test_the_override_is_written_only_after_the_archive_was_verified(tmp_path):
    job, p = build(tmp_path, sent={"s3_sha256": "0" * 64})
    assert p.returncode != 0 and "does not match the approved bundle" in p.stderr
    assert not list(job.root.rglob(OVERRIDE))
    job, p = build(tmp_path / "ok")
    assert p.returncode == 0 and "verified source" in p.stdout and "build identity: iac/terraform/" in p.stdout
    written = json.loads((job.work / "iac/terraform" / OVERRIDE).read_text())["resource"]["aws_iam_role"]["task"]
    assert written["path"] == "/ck-build/gateway/" and written["permissions_boundary"].endswith("cp-build-gateway-boundary")


# --- what the UI is told ---------------------------------------------------------------------------


def test_the_template_api_carries_the_refusal(monkeypatch, catalog):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.routes import templates
    from core import rbac

    monkeypatch.setattr(templates, "get_catalog", lambda: catalog)
    monkeypatch.setattr(rbac, "_extract_role", lambda _r: rbac.Role.VIEWER)
    app = FastAPI()
    app.include_router(templates.router)
    http = TestClient(app)
    listed = {t["id"]: t["deploy_refusal"] for t in http.get(templates.router.prefix).json()["templates"]}
    assert {i for i, refusal in listed.items() if refusal} == REFUSED
    one = http.get(f"{templates.router.prefix}/agent-safety").json()["metadata"]["deploy_refusal"]
    assert one == listed["agent-safety"] and one["code"] == "build_not_supported"
