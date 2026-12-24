"""F2: a Foundry deploy goes direct to Bedrock only when there is NO gateway.

A gateway record that is pending, failed, incomplete or ambiguous means "unknown", never
"absent". The request, the resume and the executor all stop with a reason the user can act
on. Real routes and services against moto; see `secure_alt_deploy_world`.
"""

from __future__ import annotations

import json

import pytest

from secure_alt_deploy_world import APPROVER, ENDPOINT
from test_secure_alt_deploy_secrets import world  # noqa: F401 - fixture

from secure import commands

OPS = ("foundry", "foundry_git")
READY = {"status": "deployed"}
UNREADY = {
    **{s: {"status": s} for s in ("pending", "deploying", "failed", "destroying", "rolled_back", "delivered", "surprise")},
    "no-outputs": {"outputs": {}},
    "no-endpoint": {"outputs": {"master_key_secret_arn": "arn:x"}},
    "no-master-key": {"outputs": {"gateway_endpoint": ENDPOINT}},
}


def _gateway(world, deployment_id="gw-1", **change):
    key = {"pk": f"DEPLOY#{deployment_id}", "sk": "META"}
    row = world.deployments.get_item(Key=key)["Item"]
    world.deployments.put_item(Item={**row, **change})
    world.ops.clear()


def _second_gateway(world, **change):
    row = world.deployments.get_item(Key={"pk": "DEPLOY#gw-1", "sk": "META"})["Item"]
    world.deployments.put_item(Item={**row, "pk": "DEPLOY#gw-2", "deployment_id": "gw-2", **change})
    world.ops.clear()


def _execute(world):
    rid = world.approval_rows()[0]["request_id"]
    return world.http.post(f"/approval-requests/{rid}/execute", headers={"x-test-principal": APPROVER})


def _platform(world):
    return json.loads(world.approval_rows()[0]["command_payload"])["server"]["platform"]


@pytest.mark.parametrize("change", UNREADY.values(), ids=UNREADY)
@pytest.mark.parametrize("op", OPS)
def test_an_unready_gateway_refuses_the_request_and_writes_nothing(world, op, change):  # noqa: F811
    _gateway(world, **change)
    r = world.post(op)
    assert r.status_code == 503, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "llm_gateway_not_ready" and detail["retryable"] is True
    assert "gw-1" in detail["message"] and "direct Bedrock" in detail["message"]
    assert world.writes() == [] and world.approval_rows() == []


@pytest.mark.parametrize("second", ["deployed", "pending", "failed"])
@pytest.mark.parametrize("op", OPS)
def test_two_live_gateways_are_ambiguous(world, op, second):  # noqa: F811
    _second_gateway(world, status=second)
    r = world.post(op)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "llm_gateway_not_ready", r.text
    assert "gw-1" in r.text and "gw-2" in r.text and world.writes() == []


@pytest.mark.parametrize("op", OPS)
def test_a_destroyed_gateway_does_not_hide_its_replacement(world, op):  # noqa: F811
    _second_gateway(world, status="destroyed", outputs={})
    assert world.post(op).status_code == 202
    assert world.approve().status_code == 200
    assert world.sfn.inputs[0]["parameters"]["LLM_GATEWAY_BASE_URL"] == ENDPOINT


@pytest.mark.parametrize("change", UNREADY.values(), ids=UNREADY)
@pytest.mark.parametrize("op", OPS)
def test_a_gateway_that_becomes_unready_pauses_the_resume_until_it_is_back(world, op, change):  # noqa: F811
    before = world.deployments.get_item(Key={"pk": "DEPLOY#gw-1", "sk": "META"})["Item"]
    assert world.post(op).status_code == 202
    _gateway(world, **change)
    r = world.approve()
    assert r.status_code == 502 and "gw-1" in r.text and "direct Bedrock" in r.text
    again = _execute(world)
    assert again.status_code == 503 and again.json()["detail"]["code"] == "llm_gateway_not_ready"
    assert world.effects() == [] and world.deployed_rows() == []
    # Not spent: the same approval runs once the SAME gateway is ready again.
    world.deployments.put_item(Item=before)
    assert _execute(world).status_code == 200
    assert world.sfn.inputs[0]["parameters"]["LLM_GATEWAY_BASE_URL"] == ENDPOINT


@pytest.mark.parametrize("op", OPS)
def test_a_gateway_that_becomes_unready_after_the_claim_stops_the_executor(world, monkeypatch, op):  # noqa: F811
    assert world.post(op).status_code == 202
    real = commands.claim_execution

    def claim(*a, **k):
        lease = real(*a, **k)
        _gateway(world, status="pending", outputs={})
        return lease

    monkeypatch.setattr(commands, "claim_execution", claim)
    r = world.approve()
    assert r.status_code == 502 and "gw-1" in r.text
    assert world.effects() == [] and world.deployed_rows() == []
    assert world.approval_rows()[0]["execution_state"] == "failed"


@pytest.mark.parametrize("op", OPS)
def test_a_plan_approved_as_direct_stops_when_a_gateway_appears(world, op):  # noqa: F811
    _gateway(world, status="destroyed", outputs={})
    assert world.post(op).status_code == 202
    _second_gateway(world, status="pending", outputs={})
    r = world.approve()
    assert r.status_code == 502 and "gw-2" in r.text and world.effects() == []
    # Ready now, but it is not what was approved.
    _gateway(world, "gw-2", status="deployed", outputs={"gateway_endpoint": ENDPOINT, "master_key_secret_arn": "arn:x"})
    r = _execute(world)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "requires_new_approval"
    assert world.effects() == []


@pytest.mark.parametrize("op", OPS)
def test_direct_bedrock_is_stated_and_bound(world, op):  # noqa: F811
    _gateway(world, status="destroyed", outputs={})
    assert world.post(op).status_code == 202
    assert _platform(world)["model_access"] == "direct-bedrock" and _platform(world)["gateway"] is None
    # A row that lost the statement is not the approved plan.
    (row,) = world.approval_rows()
    payload = json.loads(row["command_payload"])
    del payload["server"]["platform"]["model_access"]
    world.approvals.put_item(Item={**row, "command_payload": json.dumps(payload)})
    assert world.approve().status_code == 502 and world.effects() == []


@pytest.mark.parametrize("op", OPS)
def test_gateway_routing_is_stated_and_bound(world, op):  # noqa: F811
    assert world.post(op).status_code == 202
    assert _platform(world)["model_access"] == "llm-gateway"
    assert _platform(world)["gateway"]["deployment_id"] == "gw-1"


@pytest.mark.parametrize("name", ["LLM_GATEWAY_BASE_URL", "llm_gateway_base_url"])
@pytest.mark.parametrize("gateway", ["deployed", "destroyed"])
@pytest.mark.parametrize("op", OPS)
def test_a_requester_cannot_name_the_model_endpoint(world, op, gateway, name):  # noqa: F811
    """With no gateway the value would reach the agent while the approval says direct Bedrock."""
    _gateway(world, status=gateway)
    r = world.post(op, {name: "https://evil.example.net"})
    assert r.status_code == 400 and world.writes() == []


def test_an_unreadable_record_store_is_not_an_absent_gateway(world, monkeypatch):  # noqa: F811
    from services.llm_gateway_provisioning import LLMGatewayProvisioningService as Service

    def boom(self):
        raise TimeoutError("read timed out")

    monkeypatch.setattr(Service, "read_active_gateway", boom)
    assert world.post("foundry").status_code == 503 and world.writes() == []
    with pytest.raises(TimeoutError):
        Service(region="us-east-1", deployments_table_name="deployments").find_active_gateway()
