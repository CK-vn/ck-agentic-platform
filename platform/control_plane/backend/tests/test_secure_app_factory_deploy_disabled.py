"""F1: App Factory cannot reach a privileged build until a reviewed flow exists.

An approval could only describe a submission, while the build ran code a model wrote
afterwards. Every way in is closed on the server: the route, an approval that already
exists (vote, resume, direct dispatch), the deployment service and a redeploy. Capturing
and browsing submissions keeps working.
"""

from __future__ import annotations

import json

import boto3
import pytest

from secure_alt_deploy_world import APPROVER, REGION, REQUESTER, policy
from test_secure_alt_deploy_secrets import world  # noqa: F401 - fixture

from api.routes import app_factory
from core.rbac import Role
from secure import commands, deploy_admission

CODE = "app_factory_deploy_disabled"
FORM = {"use_case_name": "loan helper", "problem": "p", "domain": "Lending", "current_process": "c", "users": "u",
        "successful_interaction": "s", "workflow": "w", "frequency": "f", "data_inputs": "i", "data_outputs": "o"}
ITEM = {"pk": "SUBMISSION#s-1", "sk": "META", "submission_id": "s-1", "status": "pending", **FORM}
PAYLOAD = {"op": "app_factory", "request": {"submission_id": "s-1"}, "write_only_fields": []}


@pytest.fixture
def af(world, monkeypatch):  # noqa: F811
    from core.config import settings

    table = boto3.resource("dynamodb", region_name=REGION).create_table(
        TableName="af", BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("pk", "sk")])
    monkeypatch.setattr(settings, "APP_FACTORY_TABLE_NAME", "af", raising=False)
    monkeypatch.setattr(app_factory, "settings", settings)
    monkeypatch.setattr(app_factory, "get_table", lambda: table)
    world.http.app.include_router(app_factory.router)
    table.put_item(Item=ITEM)
    world.af = table
    world.ops.clear()
    return world


def _deploy(w):
    return w.http.post("/app-factory/submissions/s-1/deploy",
                       headers={"x-test-principal": REQUESTER, "Idempotency-Key": "idem-af-0001"})


def _earlier_approval():
    """The request as the previous version stored it, bound to a revision that still matches."""
    try:
        revision = deploy_admission.op_revision(PAYLOAD)
    except commands.CommandError:
        revision = "stored-before-the-change"
    return commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "application:deploy",
                                    "app-factory-loan_helper", revision, "idem-af-0001", payload=PAYLOAD)


def _nothing_ran(w):
    assert w.effects() == [] and w.deployed_rows() == [] and w.sfn.inputs == []
    assert w.af.get_item(Key={"pk": "SUBMISSION#s-1", "sk": "META"})["Item"]["status"] == "pending"


@pytest.mark.parametrize("mode", ["require_approval", "auto_approve"])
def test_the_route_refuses_before_an_approval_exists(af, mode):
    af.policies.policies = [policy(mode=mode)]
    r = _deploy(af)
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == CODE and "review" in detail["message"]
    assert af.approval_rows() == [] and af.writes() == []
    _nothing_ran(af)


def test_a_vote_on_an_earlier_request_runs_nothing(af):
    _earlier_approval()
    r = af.approve()
    assert r.status_code == 502 and "App Factory deployment is turned off" in r.text
    _nothing_ran(af)


def test_an_already_approved_request_cannot_be_executed_or_resubmitted(af):
    af.policies.policies = [policy(mode="auto_approve")]
    intent = _earlier_approval()
    assert intent.status == "approved"
    r = af.http.post(f"/approval-requests/{intent.intent_id}/execute", headers={"x-test-principal": APPROVER})
    assert r.status_code == 409 and r.json()["detail"]["code"] == CODE
    with pytest.raises(commands.CommandError):
        commands.dispatch(intent.intent_id)
    assert _deploy(af).json()["detail"]["code"] == CODE
    _nothing_ran(af)


def test_the_executor_refuses_even_with_a_matching_revision(af, monkeypatch):
    """The last door: a claimed lease whose revision check passed."""
    af.policies.policies = [policy(mode="auto_approve")]
    execute, _ = deploy_admission._OPS["app_factory"]
    monkeypatch.setitem(deploy_admission._OPS, "app_factory", (execute, lambda payload: "same"))
    intent = commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "application:deploy",
                                      "app-factory-loan_helper", "same", "idem-af-0002", payload=PAYLOAD)
    af.ops.clear()
    with pytest.raises(commands.DefinitiveFailure, match="App Factory deployment is turned off"):
        commands.dispatch(intent.intent_id)
    _nothing_ran(af)


def test_the_deployment_service_refuses_an_app_factory_record(af, monkeypatch):
    """Any other executor that reached the shared service, now or later."""
    from models.deployment import DeploymentCreate
    from services.deployment_service import DeploymentService

    monkeypatch.setattr(deploy_admission, "require", lambda *a, **k: None)
    for call in (lambda: app_factory._deploy_submission_now("s-1", REQUESTER),
                 lambda: DeploymentService("deployments", REGION).create_deployment(DeploymentCreate(
                     deployment_name="x", template_id="app-factory-loan_helper", iac_type="terraform"))):
        with pytest.raises(commands.CommandError) as e:
            call()
        assert e.value.code == CODE
    _nothing_ran(af)


def test_the_generic_routes_cannot_deploy_or_redeploy_one(af):
    headers = {"x-test-principal": REQUESTER, "Idempotency-Key": "idem-af-0003"}
    af.policies.policies = [policy(mode="auto_approve")]
    r = af.http.post("/deployments", headers=headers, json={
        "deployment_name": "x", "template_id": "app-factory-loan_helper", "iac_type": "terraform"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == CODE, r.text
    af.seed_deployment("app-factory-loan_helper", {}, "af-old")
    af.ops.clear()
    r = af.http.post("/deployments/af-old/redeploy", headers=headers)
    assert r.status_code == 409 and r.json()["detail"]["code"] == CODE, r.text
    assert af.writes() == [] and af.sfn.inputs == []


def test_submissions_are_still_captured_and_browsed_with_the_reason(af):
    headers = {"x-test-principal": REQUESTER}
    r = af.http.post("/app-factory/submissions", headers=headers, json=FORM)
    assert r.status_code == 201, r.text
    assert r.json()["deploy"]["available"] is False and r.json()["deploy"]["code"] == CODE
    assert "review" in r.json()["deploy"]["reason"]
    sid = r.json()["submission_id"]
    assert sid in {i["submission_id"] for i in af.http.get("/app-factory/submissions", headers=headers).json()}
    one = af.http.get(f"/app-factory/submissions/{sid}", headers=headers).json()
    assert one["problem"] == "p" and one["deploy"]["available"] is False
    assert "deploy" not in af.af.get_item(Key={"pk": f"SUBMISSION#{sid}", "sk": "META"})["Item"]  # never stored
    assert json.dumps(af.sfn.inputs) == "[]"
