"""Composed B+C: approval gate (secure.commands) over lane B's secret externalization.

Runs the REAL `DeploymentService.create_deployment` (secure.secrets externalization),
the REAL `S3DeliveryService.deliver_template` (archive bytes) and the real approval
routes. Only the AWS clients (STS, S3, Secrets Manager, the deployments table) and the
Step Functions starter are fakes, and every persisted byte is inspected:
the approval intent rows, the deployment business row and the delivered archive.
"""

from __future__ import annotations

import io
import json
import zipfile
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from secure_gate_fakes import fake_request, install_gate, policy

from api.routes import approval_requests, deployments
from core.rbac import Role
from models.deployment import Deployment, DeploymentCreate, DeploymentStatus, StatusHistoryEntry
from services.deployment_service import DeploymentService
from services.s3_delivery_service import S3DeliveryService

pytestmark = pytest.mark.usefixtures("released_gateway_image", "lease_always_free")  # stand-in deployment table

ACCOUNT = "000000000000"
REGION = "us-east-1"
REQUESTER = "alice@example.com"
APPROVER = "bob@example.com"
RAW = "sk-raw-composed-Zq7GraniteFerret"
REF_PREFIX = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:ck-secure-input/"


class _Aws:
    """STS / S3 / Secrets Manager fakes recording every call."""

    def __init__(self):
        self.sm = MagicMock()
        self.sm.create_secret.side_effect = lambda **kw: {"ARN": REF_PREFIX + kw["Name"].split("ck-secure-input/", 1)[1]}
        self.s3 = MagicMock()
        self.sts = MagicMock()
        self.sts.get_caller_identity.return_value = {"Account": ACCOUNT}

    def client(self, service, region=None, *a, **k):
        return {"secretsmanager": self.sm, "s3": self.s3, "sts": self.sts}[service]

    def archives(self):
        out = []
        for call in self.s3.put_object.call_args_list:
            with zipfile.ZipFile(io.BytesIO(call.kwargs["Body"])) as z:
                out.append({n: z.read(n).decode("utf-8", "replace") for n in z.namelist()})
        return out


class _Table:
    def __init__(self):
        self.items = {}

    def put_item(self, Item, **kw):  # noqa: N803
        self.items[Item["pk"]] = json.loads(json.dumps(Item, default=str))
        return {}

    def get_item(self, Key, **kw):  # noqa: N803
        item = self.items.get(Key["pk"])
        return {"Item": item} if item else {}


@pytest.fixture
def world(monkeypatch, tmp_path):
    from core import aws_clients

    gate = install_gate(monkeypatch, [
        policy(),  # application deploy requires ADMIN approval
        policy(policy_id="p-app-delete", action_pattern="delete"),
    ])
    aws = _Aws()
    monkeypatch.setattr(aws_clients, "client", aws.client)
    (tmp_path / "iac" / "terraform").mkdir(parents=True)
    (tmp_path / "iac" / "terraform" / "main.tf").write_text('variable "master_key_secret_arn" {}\n')
    template = SimpleNamespace(
        metadata=SimpleNamespace(id="llm-gateway", version="1.0.0", type="application",
                                 parameters=[], dependencies=None),
        path=str(tmp_path),
        get_deployment_pattern=lambda iac: SimpleNamespace(path="iac/terraform"),
    )
    svc = DeploymentService.__new__(DeploymentService)
    svc.region, svc.table_name, svc.table = REGION, "deployments", _Table()
    s3_delivery = S3DeliveryService(region=REGION)
    sfn = MagicMock()
    sfn.start_pipeline.return_value = f"arn:aws:states:{REGION}:{ACCOUNT}:execution:x:1"
    sfn.start_destroy_pipeline.return_value = f"arn:aws:states:{REGION}:{ACCOUNT}:execution:x:d"
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: template))
    monkeypatch.setattr(deployments, "get_deploy_svc", lambda: svc)
    monkeypatch.setattr(deployments, "get_s3_svc", lambda: s3_delivery)
    monkeypatch.setattr(deployments, "get_pipeline_svc", lambda: sfn)
    monkeypatch.setattr(deployments, "has_pipeline_jobs", lambda _t: True)
    monkeypatch.setattr(deployments.settings, "STATE_MACHINE_ARN", f"arn:aws:states:{REGION}:{ACCOUNT}:stateMachine:x")
    monkeypatch.setattr(approval_requests, "_table", lambda: gate.table)
    monkeypatch.setattr(approval_requests, "_invalidate_model_spine", lambda *a, **k: None)
    return SimpleNamespace(gate=gate, aws=aws, svc=svc, sfn=sfn)


def _deploy(principal=REQUESTER, key="idem-composed-1", **params):
    req = DeploymentCreate(deployment_name="gw", template_id="llm-gateway", iac_type="terraform",
                           aws_region=REGION, parameters={"rpm": 10, **params})
    return deployments.create_deployment(req, fake_request(principal), None, Role.OPERATOR, key)


def _approve(rid, principal=APPROVER):
    from core import rbac

    rbac_before = rbac._extract_role
    rbac._extract_role = lambda _r: Role.ADMIN
    try:
        app = FastAPI()
        app.include_router(approval_requests.router)
        return TestClient(app).post(f"/approval-requests/{rid}/approve", json={},
                                    headers={"x-test-principal": principal})
    finally:
        rbac._extract_role = rbac_before


def _everything_persisted(world) -> str:
    return json.dumps([world.gate.table.rows, world.svc.table.items, world.aws.archives()], default=str)


def _no_writes(world):
    world.aws.sm.create_secret.assert_not_called()
    world.aws.s3.create_bucket.assert_not_called()
    world.aws.s3.put_object.assert_not_called()
    world.sfn.start_pipeline.assert_not_called()
    assert world.svc.table.items == {}


def test_pending_and_deny_make_no_secret_s3_or_sfn_writes(world):
    resp = _deploy(master_key=RAW)
    assert resp.status_code == 202
    _no_writes(world)
    assert RAW not in _everything_persisted(world)

    world.gate.policies.policies = [policy(mode="deny")]
    with pytest.raises(HTTPException) as ei:
        _deploy(key="idem-composed-deny", master_key=RAW)
    assert ei.value.status_code == 403
    _no_writes(world)


def test_auto_approved_raw_value_exists_only_in_memory_and_secrets_manager(world):
    world.gate.policies.policies = [policy(mode="auto_approve")]
    dep = _deploy(master_key=RAW)
    assert dep.deployment_id
    (call,) = world.aws.sm.create_secret.call_args_list
    assert RAW in call.kwargs["SecretString"]  # the ONE place the value goes
    assert {"Key": "ck-secure:owner", "Value": REQUESTER} in call.kwargs["Tags"]
    persisted = _everything_persisted(world)
    assert RAW not in persisted
    assert REF_PREFIX in persisted  # business row and archive carry the reference
    (archive,) = world.aws.archives()
    assert "master_key_secret_arn" in archive["deploy.auto.tfvars.json"]
    assert world.sfn.start_pipeline.call_count == 1


def test_approved_resubmission_runs_once_as_the_requester(world):
    _deploy(master_key=RAW)
    rid = next(iter(world.gate.table.rows))
    r = _approve(rid)
    assert r.status_code == 200 and r.json()["execution_state"] == "awaiting_write_only_inputs"
    _no_writes(world)
    dep = _deploy(master_key=RAW)  # requester resubmits, same Idempotency-Key
    assert dep.deployment_id
    assert world.aws.sm.create_secret.call_count == 1
    assert {"Key": "ck-secure:owner", "Value": REQUESTER} in world.aws.sm.create_secret.call_args.kwargs["Tags"]
    stored = next(iter(world.svc.table.items.values()))
    assert stored["created_by"] == REQUESTER
    assert RAW not in _everything_persisted(world)
    _deploy(master_key=RAW)
    assert world.sfn.start_pipeline.call_count == 1


@pytest.mark.parametrize("ref, tags", [
    # not a backend-created ck-secure-input ARN
    (f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:other/x", None),
    # well-formed, but staged by ANOTHER actor
    (REF_PREFIX + "deployment/llm-gateway/master_key/abc",
     [{"Key": "ck-secure:managed-by", "Value": "control-plane"},
      {"Key": "ck-secure:kind", "Value": "deployment/llm-gateway/master_key"},
      {"Key": "ck-secure:owner", "Value": "mallory@example.com"}]),
])
def test_bad_or_foreign_reference_is_a_400_before_any_write(world, ref, tags):
    world.gate.policies.policies = [policy(mode="auto_approve")]
    if tags is not None:
        world.aws.sm.describe_secret.return_value = {"ARN": ref, "Tags": tags}
    with pytest.raises(HTTPException) as ei:
        _deploy(master_key_secret_arn=ref)
    assert ei.value.status_code == 400 and "master_key_secret_arn" in ei.value.detail["message"]
    _no_writes(world)
    assert world.gate.table.rows == {}  # refused before the approval row


def test_a_reference_that_changed_hands_before_execution_is_refused_without_writes(world):
    """The request-time check is repeated at execution, where nothing has been written yet."""
    ref = REF_PREFIX + "deployment/llm-gateway/master_key/abc"
    tags = {"ck-secure:managed-by": "control-plane", "ck-secure:kind": "deployment/llm-gateway/master_key"}
    owned_by = lambda who: {"ARN": ref, "Tags": [{"Key": k, "Value": v} for k, v in {**tags, "ck-secure:owner": who}.items()]}  # noqa: E731
    world.aws.sm.describe_secret.return_value = owned_by(REQUESTER)
    assert _deploy(master_key_secret_arn=ref).status_code == 202
    world.aws.sm.describe_secret.return_value = owned_by("mallory@example.com")
    (rid,) = world.gate.table.rows
    assert _approve(rid).status_code == 502
    _no_writes(world)
    assert world.gate.table.rows[rid]["execution_state"] == "failed"


def test_secret_store_failure_is_unknown_and_never_retried(world):
    world.gate.policies.policies = [policy(mode="auto_approve")]
    world.aws.sm.create_secret.side_effect = TimeoutError("socket timeout")
    with pytest.raises(Exception) as ei:
        _deploy(master_key=RAW)
    assert type(ei.value).__name__ == "SecretStoreError"
    (row,) = world.gate.table.rows.values()
    assert row["execution_state"] == "unknown"
    with pytest.raises(HTTPException) as ei:
        _deploy(master_key=RAW)
    assert ei.value.status_code == 409
    assert world.aws.sm.create_secret.call_count == 1
    world.aws.s3.create_bucket.assert_not_called()
    assert RAW not in _everything_persisted(world)


def _legacy_record(world) -> Deployment:
    d = Deployment(deployment_name="old-gw", template_id="llm-gateway", status=DeploymentStatus.DEPLOYED,
                   s3_bucket="b", s3_key="bundles/old.zip", aws_region=REGION, state_root="gateway",
                   parameters={"master_key": RAW, "rpm": 10},
                   status_history=[StatusHistoryEntry(status="deployed", timestamp="t")])
    world.svc.table.put_item(Item=world.svc._to_item(d))
    return d


def test_legacy_raw_record_cannot_be_redeployed(world):
    d = _legacy_record(world)
    with pytest.raises(HTTPException) as ei:
        deployments.redeploy_deployment(d.deployment_id, fake_request(REQUESTER), Role.OPERATOR, "idem-legacy-r")
    assert ei.value.status_code == 409
    assert ei.value.detail["fields"] == ["master_key"] and RAW not in json.dumps(ei.value.detail)
    assert world.gate.table.rows == {}
    world.aws.s3.put_object.assert_not_called()


def test_legacy_raw_record_destroy_is_refused_for_inspection(world):
    """Its bundle predates approval binding and repackaging would archive the raw value
    again, so neither runs: the record is migrated or torn down by hand."""
    d = _legacy_record(world)
    with pytest.raises(HTTPException) as ei:
        deployments.destroy_deployment(d.deployment_id, fake_request(REQUESTER), Role.OPERATOR, "idem-legacy-d")
    assert ei.value.status_code == 409
    assert ei.value.detail["code"] == "destroy_manual_teardown_required"
    assert ei.value.detail["fields"] == ["master_key"] and RAW not in json.dumps(ei.value.detail)
    assert world.gate.table.rows == {}
    world.aws.s3.put_object.assert_not_called()
    world.sfn.start_destroy_pipeline.assert_not_called()
