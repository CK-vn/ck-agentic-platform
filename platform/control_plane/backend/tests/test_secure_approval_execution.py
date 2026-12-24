"""Secure T04: no protected side effect before a valid approval.

Drives the REAL route handlers (`POST /deployments`, `/redeploy`, `/destroy`, the
approval queue) with every provider replaced by a mock, and asserts on the mocks: a
deny, an unreadable or raising policy, a pending approval or an expired one leaves ZERO
bucket-creation / S3 archive / Step Functions calls. The engine's own fail-closed unit
tests live in test_approval_policy_fails_closed.py; these verify its CALLERS.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import EndpointConnectionError
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from secure_gate_fakes import fake_request, install_gate, policy

from api.routes import approval_requests, approval_policies, deployments
from core.rbac import Role
from models.deployment import Deployment, DeploymentCreate, DeploymentStatus, StatusHistoryEntry

pytestmark = pytest.mark.usefixtures("released_gateway_image", "lease_always_free",  # stand-in deployment table
                                     "every_template_builds")

REQUESTER = "alice@example.com"
APPROVER_1 = "bob@example.com"
APPROVER_2 = "carol@example.com"


def _template():
    return SimpleNamespace(
        metadata=SimpleNamespace(id="agent-x", version="1.2.0", type="application",
                                 parameters=[], dependencies=None),
        path="/tmp/agent-x",
        get_deployment_pattern=lambda iac: SimpleNamespace(path="iac/terraform"),
    )


class _Svc:
    def __init__(self):
        self.created = []
        self.table = MagicMock()
        self.records = {}

    def create_deployment(self, req, created_by="system"):  # creates the S3 bucket in the real service
        self.created_by = created_by
        d = Deployment(deployment_name=req.deployment_name, template_id=req.template_id,
                       iac_type=req.iac_type, parameters=dict(req.parameters), s3_bucket="b",
                       status_history=[StatusHistoryEntry(status="pending", timestamp="t")])
        self.created.append(d)
        self.records[d.deployment_id] = d
        return d

    def update_status(self, deployment_id, status, message=None, **kw):
        d = self.records[deployment_id]
        d.status = status
        if kw.get("s3_key"):
            d.s3_key = kw["s3_key"]
        return d

    def get_deployment(self, deployment_id):
        return self.records.get(deployment_id)

    def _to_item(self, d):
        return {"pk": d.deployment_id}


@pytest.fixture
def env(monkeypatch):
    gate = install_gate(monkeypatch, [
        policy(),
        policy(policy_id="p-app-delete", action_pattern="delete", quorum=1),
    ])
    svc = _Svc()
    s3 = MagicMock()
    s3.deliver_template.return_value = "bundles/agent-x.zip"
    sfn = MagicMock()
    sfn.start_pipeline.return_value = "arn:aws:states:us-east-1:000000000000:execution:x:1"
    sfn.start_destroy_pipeline.return_value = "arn:aws:states:us-east-1:000000000000:execution:x:d"
    catalog = SimpleNamespace(get_template=lambda _id: _template())
    monkeypatch.setattr(deployments, "get_catalog", lambda: catalog)
    monkeypatch.setattr(deployments, "get_deploy_svc", lambda: svc)
    monkeypatch.setattr(deployments, "get_s3_svc", lambda: s3)
    monkeypatch.setattr(deployments, "get_pipeline_svc", lambda: sfn)
    monkeypatch.setattr(deployments, "has_pipeline_jobs", lambda _t: True)
    monkeypatch.setattr(deployments.settings, "STATE_MACHINE_ARN", "arn:aws:states:us-east-1:000000000000:stateMachine:x")
    monkeypatch.setattr(approval_requests, "_table", lambda: gate.table)
    monkeypatch.setattr(approval_requests, "_invalidate_model_spine", lambda *a, **k: None)
    monkeypatch.setattr(approval_requests.settings, "APPROVAL_REQUESTS_TABLE_NAME", "test-approval-requests", raising=False)
    return SimpleNamespace(gate=gate, svc=svc, s3=s3, sfn=sfn)


def _no_side_effects(env):
    assert env.svc.created == [], "a deployment record + S3 bucket was created"
    env.s3.deliver_template.assert_not_called()
    env.sfn.start_pipeline.assert_not_called()
    env.sfn.start_destroy_pipeline.assert_not_called()
    env.sfn.sfn_client.start_execution.assert_not_called()


def _call(fn, *args, **kw):
    """Pass only the keywords `fn` declares (so the same test runs against older handlers)."""
    import inspect

    params = inspect.signature(fn).parameters
    return fn(*args, **{k: v for k, v in kw.items() if k in params})


def _deploy(principal=REQUESTER, key="idem-0001", **params):
    req = DeploymentCreate(deployment_name="demo", template_id="agent-x", iac_type="terraform",
                           parameters=params)
    return _call(deployments.create_deployment, req, fake_request(principal),
                 x_user_email=None, _=Role.OPERATOR, idempotency_key=key)


def _client(role="ADMIN"):
    from core import rbac

    app = FastAPI()
    app.include_router(approval_requests.router)
    app.include_router(approval_policies.router)
    rbac._extract_role = lambda _r: getattr(Role, role)  # restored by the fixture below
    return TestClient(app)


@pytest.fixture(autouse=True)
def _restore_extract_role():
    from core import rbac

    real = rbac._extract_role
    yield
    rbac._extract_role = real


# ─── deny / unreadable / raising / pending: zero side effects ─────────────────────────


def test_policy_deny_blocks_before_any_side_effect(env):
    env.gate.policies.policies = [policy(mode="deny", description="frozen")]
    with pytest.raises(HTTPException) as ei:
        _deploy()
    assert ei.value.status_code == 403
    _no_side_effects(env)
    assert env.gate.table.rows == {}


def test_unreadable_policy_is_503_and_no_side_effect(env):
    env.gate.policies.read_ok = False
    with pytest.raises(HTTPException) as ei:
        _deploy()
    assert ei.value.status_code == 503
    _no_side_effects(env)
    assert env.gate.table.rows == {}


def test_evaluator_exception_does_not_fail_open(env):
    env.gate.policies.raise_exc = EndpointConnectionError(endpoint_url="https://dynamodb")
    with pytest.raises(HTTPException) as ei:
        _deploy()
    assert ei.value.status_code == 503
    _no_side_effects(env)


def test_malformed_policy_row_does_not_fail_open(env):
    env.gate.policies.policies = [policy(quorum="two")]
    with pytest.raises(HTTPException) as ei:
        _deploy()
    assert ei.value.status_code == 503
    _no_side_effects(env)


def test_pending_approval_persists_intent_and_does_not_deploy(env):
    resp = _deploy(region_note="ok")
    assert resp.status_code == 202
    _no_side_effects(env)
    (row,) = env.gate.table.rows.values()
    assert row["status"] == "pending"
    assert row["requested_by"] == REQUESTER
    assert row["command_action"] == "application:deploy"
    assert row["resource_id"] == "agent-x"
    assert row["idempotency_key"] == "idem-0001"
    assert row["command_revision"]
    assert (row["policy_id"], row["required_role"], int(row["quorum"])) == ("p-app-deploy", "ADMIN", 1)
    assert row["execution_state"] == "none"


def test_queue_reads_do_not_expose_the_command_payload(env):
    _deploy(region_note="ok")
    rows = _client(role="VIEWER").get("/approval-requests/list").json()["requests"]
    assert rows and all("command_payload" not in r for r in rows)


def test_auto_approve_policy_keeps_deploying_with_an_auditable_intent(env):
    env.gate.policies.policies = [policy(mode="auto_approve", required_role="OPERATOR")]
    resp = _deploy()
    assert resp.status == DeploymentStatus.DEPLOYING or resp.deployment_id
    assert env.s3.deliver_template.call_count == 1
    assert env.sfn.start_pipeline.call_count == 1
    (row,) = env.gate.table.rows.values()
    assert row["status"] == "approved" and row["execution_state"] == "succeeded"
    assert row["decisions"][0]["provenance"] == "auto"
    assert row["execution_result"]["deployment_id"] == resp.deployment_id


def test_replaying_a_finished_idempotency_key_does_not_deploy_twice(env):
    env.gate.policies.policies = [policy(mode="auto_approve")]
    first = _deploy(key="idem-replay-1")
    second = _deploy(key="idem-replay-1")
    assert second.deployment_id == first.deployment_id
    assert env.sfn.start_pipeline.call_count == 1


# ─── approval → single execution ──────────────────────────────────────────────────────


def _vote(client, rid, principal, verb="approve"):
    return client.post(f"/approval-requests/{rid}/{verb}", json={"comment": "ok"},
                       headers={"x-test-principal": principal})


def test_quorum_two_distinct_approvers_then_exactly_one_execution(env):
    env.gate.policies.policies = [policy(quorum=2)]
    _deploy()
    rid = next(iter(env.gate.table.rows))
    client = _client()

    assert _vote(client, rid, REQUESTER).status_code == 403  # self-approval
    r1 = _vote(client, rid, APPROVER_1)
    assert r1.status_code == 200 and r1.json()["status"] == "pending"
    _no_side_effects(env)
    assert _vote(client, rid, APPROVER_1).status_code == 409  # duplicate vote not counted
    assert env.gate.table.rows[rid]["approvals_count"] == 1
    r2 = _vote(client, rid, APPROVER_2)
    assert r2.status_code == 200, r2.text
    assert r2.json()["execution_state"] == "succeeded"
    assert env.sfn.start_pipeline.call_count == 1

    # Retrying execution or a late vote never runs it again.
    assert client.post(f"/approval-requests/{rid}/execute", headers={"x-test-principal": APPROVER_1}).status_code == 409
    assert _vote(client, rid, "dave@example.com").status_code == 409
    assert env.sfn.start_pipeline.call_count == 1
    assert env.s3.deliver_template.call_count == 1


def test_deny_vote_is_final_and_nothing_runs(env):
    _deploy()
    rid = next(iter(env.gate.table.rows))
    client = _client()
    assert _vote(client, rid, APPROVER_1, "deny").json()["status"] == "denied"
    assert _vote(client, rid, APPROVER_2).status_code == 409
    assert client.post(f"/approval-requests/{rid}/execute", headers={"x-test-principal": APPROVER_1}).status_code == 409
    _no_side_effects(env)


def test_expired_approval_cannot_be_approved_or_executed(env):
    _deploy()
    rid = next(iter(env.gate.table.rows))
    env.gate.table.rows[rid]["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    client = _client()
    r = _vote(client, rid, APPROVER_1)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "expired"
    assert env.gate.table.rows[rid]["status"] == "expired"
    _no_side_effects(env)


def test_target_changed_after_request_requires_new_approval(env, monkeypatch):
    _deploy()
    rid = next(iter(env.gate.table.rows))
    # The template advanced a version between request and approval.
    bumped = _template()
    bumped.metadata.version = "1.3.0"
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: bumped))
    r = _vote(_client(), rid, APPROVER_1)
    assert r.status_code == 502
    assert "target changed" in r.json()["detail"]["message"]
    _no_side_effects(env)


def test_ambiguous_pipeline_failure_is_never_retried_blindly(env):
    env.gate.policies.policies = [policy(mode="auto_approve")]
    env.sfn.start_pipeline.side_effect = TimeoutError("read timeout")
    with pytest.raises(HTTPException) as ei:
        _deploy(key="idem-ambiguous")
    assert ei.value.status_code == 500
    (row,) = env.gate.table.rows.values()
    assert row["execution_state"] == "unknown"
    assert row["execution_result"]["deployment_id"]

    env.sfn.start_pipeline.side_effect = None
    with pytest.raises(HTTPException) as ei:
        _deploy(key="idem-ambiguous")  # same request retried by the client
    assert ei.value.status_code == 409
    client = _client()
    rid = row["request_id"]
    assert client.post(f"/approval-requests/{rid}/execute", headers={"x-test-principal": APPROVER_1}).status_code == 409
    assert env.sfn.start_pipeline.call_count == 1

    rec = client.post(f"/approval-requests/{rid}/reconcile", headers={"x-test-principal": APPROVER_1},
                      json={"outcome": "failed", "detail": "no SFN execution named for deployment"})
    assert rec.status_code == 200 and rec.json()["execution_state"] == "failed"
    assert env.sfn.start_pipeline.call_count == 1


# ─── existing deployments: redeploy / destroy ─────────────────────────────────────────


def _existing(env, status=DeploymentStatus.DEPLOYED):
    d = Deployment(deployment_name="demo", template_id="agent-x", status=status, s3_bucket="b",
                   status_history=[StatusHistoryEntry(status="deployed", timestamp="t")])
    env.svc.records[d.deployment_id] = d
    return d


def test_destroy_waits_for_approval_and_runs_once_after_it(env):
    d = _existing(env)
    resp = _call(deployments.destroy_deployment, d.deployment_id, request=fake_request(REQUESTER),
                 _=Role.OPERATOR, idempotency_key="idem-destroy-1")
    assert resp.status_code == 202
    _no_side_effects(env)
    rid = next(iter(env.gate.table.rows))
    r = _vote(_client(), rid, APPROVER_1)
    assert r.status_code == 200, r.text
    assert env.sfn.start_destroy_pipeline.call_count == 1


def test_redeploy_pending_does_not_repackage(env):
    d = _existing(env)
    resp = _call(deployments.redeploy_deployment, d.deployment_id, request=fake_request(REQUESTER),
                 _=Role.OPERATOR, idempotency_key="idem-redeploy-1")
    assert resp.status_code == 202
    _no_side_effects(env)


def test_destroy_after_record_changed_is_refused(env):
    d = _existing(env)
    _call(deployments.destroy_deployment, d.deployment_id, request=fake_request(REQUESTER),
          _=Role.OPERATOR, idempotency_key="idem-destroy-2")
    rid = next(iter(env.gate.table.rows))
    d.status_history.append(StatusHistoryEntry(status="deployed", timestamp="t2"))  # someone redeployed
    r = _vote(_client(), rid, APPROVER_1)
    assert r.status_code == 502
    _no_side_effects(env)


# ─── approval API: no client-supplied authority, no-write preview ─────────────────────


def test_client_supplied_role_quorum_and_policy_are_ignored(env):
    env.gate.policies.policies = [policy(resource_kind="model", action_pattern="*", quorum=2)]
    r = _client(role="OPERATOR").post("/approval-requests", headers={"x-test-principal": REQUESTER}, json={
        "resource_kind": "model", "resource_id": "amazon.nova-micro-v1:0", "action": "deploy",
        "required_role": "OPERATOR", "quorum": 1, "policy_id": "forged", "sla_hours": 168,
    })
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["required_role"], body["quorum"], body["policy_id"], body["sla_hours"]) == ("ADMIN", 2, "p-app-deploy", 4)
    assert body["requested_by"] == REQUESTER


def test_manual_request_on_unreadable_policy_writes_nothing(env):
    env.gate.policies.read_ok = False
    r = _client(role="OPERATOR").post("/approval-requests", headers={"x-test-principal": REQUESTER},
                                      json={"resource_kind": "model", "resource_id": "m", "action": "deploy"})
    assert r.status_code == 503
    assert env.gate.table.rows == {}


def test_unverified_caller_cannot_vote(env):
    _deploy()
    rid = next(iter(env.gate.table.rows))
    r = _client().post(f"/approval-requests/{rid}/approve", json={})
    assert r.status_code == 401
    assert env.gate.table.rows[rid]["status"] == "pending"


def test_preview_writes_nothing_and_takes_no_role_or_quorum(env, monkeypatch):
    monkeypatch.setattr(approval_policies.settings, "APPROVAL_POLICIES_TABLE_NAME", "p", raising=False)
    env.gate.policies.policies = [policy(quorum=3)]
    before = env.gate.table.writes
    r = _client(role="VIEWER").post("/approval-policies/preview",
                                    json={"resource_kind": "application", "resource_id": "agent-x", "action": "deploy"})
    assert r.status_code == 200
    assert r.json()["writes"] is False and r.json()["quorum"] == 3 and r.json()["mode"] == "require_approval"
    assert env.gate.table.writes == before


def test_preview_on_unreadable_store_is_503_not_empty(env):
    env.gate.policies.read_ok = False
    r = _client(role="VIEWER").post("/approval-policies/preview",
                                    json={"resource_kind": "application", "resource_id": "x", "action": "deploy"})
    assert r.status_code == 503


def test_batch_with_any_failure_is_not_a_200(env):
    _deploy(key="idem-batch-1")
    rid = next(iter(env.gate.table.rows))
    r = _client().post("/approval-requests/batch-approve", headers={"x-test-principal": REQUESTER},
                       json={"request_ids": [rid]})
    assert r.status_code == 207
    assert r.json()["failed"][0]["request_id"] == rid
    _no_side_effects(env)


# ─── write-only secrets never enter the durable intent ────────────────────────────────

#: The template's supported write-only input. Reference handling through the real route is
#: covered in test_secure_template_secret_inputs.py.
SECRETS = {"master_key": "sk-raw-master-Zq7Granite"}
#: Sensitive, but with no Secrets Manager contract on this template: refused, never carried.
UNSUPPORTED = {
    "admin_password": "Pw-raw-Ferret-91",
    "client_secret": "cs-raw-Otter-55",
    "db_pass": "typed-password-Heron-3",  # flagged by the template's input_type, not its name
}
SECRET_REF = "arn:aws:secretsmanager:us-east-1:000000000000:secret:ck-secure-input/gw-master-AbCdEf"


def _secret_template(template_id="llm-gateway"):
    t = _template()
    t.metadata.id = template_id
    t.metadata.parameters = [
        SimpleNamespace(name="db_pass", required=False, input_type="password"),
        SimpleNamespace(name="ui_password_secret_arn", required=False, input_type="password"),
    ]
    return t


def _stored_text(env) -> str:
    import json

    return json.dumps(env.gate.table.rows, default=str)


def _assert_no_raw_secret(env):
    text = _stored_text(env)
    for value in SECRETS.values():
        assert value not in text, f"raw secret persisted in the approval store: {value[:6]}…"


def test_pending_approval_storage_contains_no_raw_secret(env, monkeypatch):
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: _secret_template()))
    resp = _deploy(key="idem-secret-1", region_note="ok", **SECRETS)
    assert resp.status_code == 202
    import json

    body = json.loads(resp.body)
    assert sorted(body["write_only_fields"]) == sorted(f"parameters.{k}" for k in SECRETS)
    assert body["idempotency_key"] == "idem-secret-1"
    _assert_no_raw_secret(env)
    _no_side_effects(env)

    # Approval lands, but nothing runs: the secrets are not in the store to run with.
    rid = next(iter(env.gate.table.rows))
    r = _vote(_client(), rid, APPROVER_1)
    assert r.status_code == 200, r.text
    assert r.json()["execution_state"] == "awaiting_write_only_inputs"
    _no_side_effects(env)
    _assert_no_raw_secret(env)

    # Another principal cannot run it with their own resubmission.
    other = _deploy(principal=APPROVER_2, key="idem-secret-1", region_note="ok", **SECRETS)
    assert other.status_code == 202
    _no_side_effects(env)

    # A changed non-secret field is a different command, not this approval.
    with pytest.raises(HTTPException) as ei:
        _deploy(key="idem-secret-1", region_note="changed", **SECRETS)
    assert ei.value.status_code == 409

    # The requester resubmits the same request: it runs once, with the real values in memory.
    done = _deploy(key="idem-secret-1", region_note="ok", **SECRETS)
    assert done.deployment_id
    assert env.sfn.start_pipeline.call_count == 1
    delivered = env.s3.deliver_template.call_args.kwargs["parameters"]
    assert all(delivered[k] == v for k, v in SECRETS.items())
    _assert_no_raw_secret(env)

    _deploy(key="idem-secret-1", region_note="ok", **SECRETS)
    assert env.sfn.start_pipeline.call_count == 1


@pytest.mark.parametrize("mode", ["require_approval", "auto_approve"])
@pytest.mark.parametrize("field", sorted(UNSUPPORTED))
def test_a_secret_the_template_cannot_externalize_is_refused_with_nothing_stored(env, monkeypatch, field, mode):
    env.gate.policies.policies = [policy(mode=mode)]
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: _secret_template()))
    with pytest.raises(HTTPException) as ei:
        _deploy(key="idem-unsupported-1", **SECRETS, **{field: UNSUPPORTED[field]})
    assert ei.value.status_code == 400
    assert field in str(ei.value.detail) and UNSUPPORTED[field] not in str(ei.value.detail)
    assert env.gate.table.rows == {}
    _no_side_effects(env)


def test_auto_approved_deploy_uses_secrets_without_persisting_them(env, monkeypatch):
    env.gate.policies.policies = [policy(mode="auto_approve")]
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: _secret_template()))
    _deploy(key="idem-secret-auto", **SECRETS)
    assert env.s3.deliver_template.call_args.kwargs["parameters"]["master_key"] == SECRETS["master_key"]
    _assert_no_raw_secret(env)


def test_execute_endpoint_cannot_run_a_secret_bearing_intent_without_the_inputs(env, monkeypatch):
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: _secret_template()))
    _deploy(key="idem-secret-2", **SECRETS)
    rid = next(iter(env.gate.table.rows))
    client = _client()
    _vote(client, rid, APPROVER_1)
    r = client.post(f"/approval-requests/{rid}/execute", headers={"x-test-principal": REQUESTER})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "write_only_inputs_required"
    assert env.gate.table.rows[rid]["execution_state"] == "none"  # still runnable by resubmission
    _no_side_effects(env)


@pytest.mark.parametrize("template_id, field, value", [
    # raw-secret fields are never exempted by an ARN-looking value
    ("llm-gateway", "master_key", SECRET_REF),
    ("foundation-stack", "langfuse_admin_password", "arn:aws:secretsmanager:hunter2"),
    ("llm-gateway", "client_secret", "arn:aws:ssm:raw-Otter"),
    # the supported alias with malformed / prefix-only / suffixed / wrong-prefix values
    ("llm-gateway", "master_key_secret_arn", "arn:aws:secretsmanager:"),
    ("llm-gateway", "master_key_secret_arn", "arn:aws:secretsmanager:us-east-1:12345:secret:ck-secure-input/x"),
    ("llm-gateway", "master_key_secret_arn", SECRET_REF + " pw=hunter2"),
    ("llm-gateway", "master_key_secret_arn", "prefix " + SECRET_REF),
    ("llm-gateway", "master_key_secret_arn", "arn:aws:secretsmanager:us-east-1:000000000000:secret:other/x"),
    ("llm-gateway", "master_key_secret_arn", "arn:aws:ssm:us-east-1:000000000000:parameter/ck-secure-input/x"),
    # a well-formed reference under an UNSUPPORTED name or on the wrong template
    ("llm-gateway", "secret_ref", SECRET_REF),
    ("llm-gateway", "langfuse_admin_password_secret_arn", SECRET_REF),
    ("foundation-stack", "master_key_secret_arn", SECRET_REF),
    # password-typed parameter, even when reference-named
    ("llm-gateway", "ui_password_secret_arn", SECRET_REF),
    # nested secret object, even if it holds a valid reference
    ("llm-gateway", "gateway", {"master_key": "sk-nested-raw", "master_key_secret_arn": SECRET_REF}),
    ("llm-gateway", "gateway", [{"token": "tok-nested-raw"}]),
])
def test_write_only_classification_is_strict(template_id, field, value):
    body = {"parameters": {field: value, "plain": "kept"}}
    safe, secrets = deployments._split_write_only(body, _secret_template(template_id))
    assert f"parameters.{field}" in secrets
    assert safe["parameters"][field] == "__write_only__"
    assert safe["parameters"]["plain"] == "kept"


@pytest.mark.parametrize("template_id, field, value", [
    ("llm-gateway", "master_key_secret_arn", SECRET_REF),
    ("foundation-stack", "langfuse_admin_password_secret_arn",
     "arn:aws:secretsmanager:eu-west-1:000000000000:secret:ck-secure-input/langfuse-admin-Xy12"),
    ("llm-gateway", "master_key_secret_arn",
     "arn:aws-us-gov:secretsmanager:us-gov-west-1:000000000000:secret:ck-secure-input/gw"),
    ("llm-gateway", "master_key_secret_arn",
     "arn:aws-cn:secretsmanager:cn-north-1:000000000000:secret:ck-secure-input/gw"),
])
def test_supported_reference_fields_with_full_arns_are_kept(template_id, field, value):
    safe, secrets = deployments._split_write_only({"parameters": {field: value}}, _secret_template(template_id))
    assert secrets == {}
    assert safe["parameters"][field] == value


def test_template_content_change_without_version_bump_invalidates_approval(env, monkeypatch, tmp_path):
    (tmp_path / "main.tf").write_text("resource a {}")
    t = _template()
    t.path = str(tmp_path)
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: t))
    _deploy(key="idem-content-1")
    rid = next(iter(env.gate.table.rows))
    (tmp_path / "main.tf").write_text("resource a { evil = true }")  # same metadata.version
    r = _vote(_client(), rid, APPROVER_1)
    assert r.status_code == 502 and "target changed" in r.json()["detail"]["message"]
    _no_side_effects(env)


def test_queue_row_says_the_run_awaits_the_requesters_resubmission(env, monkeypatch):
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: _secret_template()))
    _deploy(key="idem-secret-3", **SECRETS)
    rid = next(iter(env.gate.table.rows))
    _vote(_client(), rid, APPROVER_1)
    row = _client(role="VIEWER").get(f"/approval-requests/{rid}").json()
    assert row["effective_execution_state"] == "awaiting_write_only_inputs"
    assert sorted(row["write_only_fields"]) == sorted(f"parameters.{k}" for k in SECRETS)
    assert "command_payload" not in row


def _approve_existing(env, op, deployment):
    fn = deployments.redeploy_deployment if op == "redeploy" else deployments.destroy_deployment
    resp = _call(fn, deployment.deployment_id, request=fake_request(REQUESTER), _=Role.OPERATOR,
                 idempotency_key=f"idem-{op}-rev-{deployment.deployment_id[:8]}")
    assert resp.status_code == 202
    return next(r for r in env.gate.table.rows.values() if r["command_action"].endswith(
        "deploy" if op == "redeploy" else "delete"))["request_id"]


@pytest.mark.parametrize("op", ["redeploy", "destroy"])
def test_template_edit_without_version_bump_invalidates_redeploy_and_destroy(env, monkeypatch, tmp_path, op):
    env.gate.policies.policies = [policy(), policy(policy_id="p-app-delete", action_pattern="delete")]
    (tmp_path / "main.tf").write_text("resource a {}")
    t = _template()
    t.path = str(tmp_path)
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: t))
    rid = _approve_existing(env, op, _existing(env))
    (tmp_path / "main.tf").write_text("resource a { changed = true }")
    r = _vote(_client(), rid, APPROVER_1)
    assert r.status_code == 502 and "target changed" in r.json()["detail"]["message"]
    _no_side_effects(env)


@pytest.mark.parametrize("op", ["redeploy", "destroy"])
def test_changed_stored_inputs_invalidate_redeploy_and_destroy(env, op):
    env.gate.policies.policies = [policy(), policy(policy_id="p-app-delete", action_pattern="delete")]
    d = _existing(env)
    rid = _approve_existing(env, op, d)
    d.parameters = {"instance_size": "xlarge"}  # what the executor would repackage/send
    r = _vote(_client(), rid, APPROVER_1)
    assert r.status_code == 502
    _no_side_effects(env)


def test_secret_input_error_is_a_definitive_sanitized_400(env, monkeypatch):
    from secure.secrets import SecretInputError

    env.gate.policies.policies = [policy(mode="auto_approve")]

    def refuse(req, created_by=None):
        raise SecretInputError("master_key sk-raw-should-not-leak is malformed")

    monkeypatch.setattr(env.svc, "create_deployment", refuse)
    with pytest.raises(HTTPException) as ei:
        _deploy(key="idem-secret-err")
    assert ei.value.status_code == 400 and "sk-raw" not in str(ei.value.detail)
    (row,) = env.gate.table.rows.values()
    # B's contract: SecretInputError is raised before any write -> definitive.
    assert row["execution_state"] == "failed"
    assert "sk-raw" not in str(row)
    _no_side_effects(env)


@pytest.mark.parametrize("auto", [False, True])
def test_foundation_stack_admin_password_is_never_persisted(env, monkeypatch, auto):
    """B's supported foundation-stack input, pending and auto-approved."""
    if auto:
        env.gate.policies.policies = [policy(mode="auto_approve")]
    monkeypatch.setattr(deployments, "get_catalog",
                        lambda: SimpleNamespace(get_template=lambda _id: _secret_template("foundation-stack")))
    raw = "Langfuse-Admin-Raw-Pw-77"
    _deploy(key=f"idem-fdn-{auto}", langfuse_admin_password=raw)
    import json

    assert raw not in json.dumps(env.gate.table.rows, default=str)
    if auto:
        assert env.s3.deliver_template.call_args.kwargs["parameters"]["langfuse_admin_password"] == raw
    else:
        _no_side_effects(env)


def test_legacy_record_secrets_never_reach_the_persisted_revision(env):
    """A pre-externalization record holding a raw secret: the revision must not be a
    digest of it, and changing only that value must not change the revision."""
    d = _existing(env)
    d.parameters = {"master_key": "sk-legacy-raw-1", "instance_size": "small"}
    rev1 = deployments._deployment_revision({"op": "destroy", "deployment_id": d.deployment_id})
    d.parameters = {"master_key": "sk-legacy-raw-2", "instance_size": "small"}
    rev2 = deployments._deployment_revision({"op": "destroy", "deployment_id": d.deployment_id})
    assert rev1 == rev2
    d.parameters = {"master_key": "sk-legacy-raw-2", "instance_size": "large"}
    assert deployments._deployment_revision({"op": "destroy", "deployment_id": d.deployment_id}) != rev2
    import hashlib, json
    assert hashlib.sha256(b"sk-legacy-raw-1").hexdigest() not in json.dumps(env.gate.table.rows)


def test_secret_store_error_after_a_write_is_unknown_not_retried(env, monkeypatch):
    class SecretStoreError(RuntimeError):
        pass

    env.gate.policies.policies = [policy(mode="auto_approve")]

    def fail_store(req, created_by=None):
        raise SecretStoreError("PutSecretValue timed out for sk-raw-store")

    monkeypatch.setattr(env.svc, "create_deployment", fail_store)
    with pytest.raises(SecretStoreError):
        _deploy(key="idem-store-err")
    (row,) = env.gate.table.rows.values()
    assert row["execution_state"] == "unknown"
    assert "sk-raw" not in str(row)


def test_deployment_is_created_by_the_verified_requester_not_the_approver(env):
    _deploy(key="idem-created-by")
    rid = next(iter(env.gate.table.rows))
    assert _vote(_client(), rid, APPROVER_1).status_code == 200
    assert env.svc.created_by == REQUESTER


# ─── requester-only, read-only resume GET ─────────────────────────────────────────────


def _deploy_client(role="OPERATOR"):
    from core import rbac

    app = FastAPI()
    app.include_router(deployments.router)
    rbac._extract_role = lambda _r: getattr(Role, role)
    return TestClient(app)


def test_resume_get_is_requester_only_read_only_and_secret_free(env, monkeypatch):
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: _secret_template()))
    _deploy(key="idem-resume-1", rpm=10, **SECRETS)
    rid = next(iter(env.gate.table.rows))
    writes = env.gate.table.writes
    client = _deploy_client()

    # Non-requester and unauthenticated callers learn nothing, not even existence.
    other = client.get(f"/deployments/intents/{rid}", headers={"x-test-principal": APPROVER_1})
    missing = client.get("/deployments/intents/cmd-doesnotexist", headers={"x-test-principal": REQUESTER})
    assert other.status_code == missing.status_code == 404
    assert other.json() == missing.json()
    assert client.get(f"/deployments/intents/{rid}").status_code == 401

    assert other.headers.get("cache-control") == "no-store"
    r = client.get(f"/deployments/intents/{rid}", headers={"x-test-principal": REQUESTER})
    assert r.status_code == 200, r.text
    assert r.headers.get("cache-control") == "no-store"
    body = r.json()
    import json

    text = json.dumps(body)
    for value in SECRETS.values():
        assert value not in text
    assert "__write_only__" not in text and "command_payload" not in body
    assert body["idempotency_key"] == "idem-resume-1"
    assert sorted(body["write_only_fields"]) == sorted(f"parameters.{k}" for k in SECRETS)
    assert body["request"]["parameters"] == {"rpm": 10}
    assert body["status"] == "pending"
    assert env.gate.table.writes == writes  # GET wrote nothing
    _no_side_effects(env)


def test_resume_get_names_server_owned_route_for_alternative_ops_only(env, monkeypatch):
    import json

    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: _secret_template()))
    _deploy(key="idem-resume-alt", rpm=10, **SECRETS)
    rid, row = next(iter(env.gate.table.rows.items()))
    client = _deploy_client()
    get = lambda: client.get(f"/deployments/intents/{rid}", headers={"x-test-principal": REQUESTER})
    assert get().json()["route"] == "create"
    payload = json.loads(row["command_payload"])
    for op in ("llm_gateway", "foundry", "foundry_git", "frontier"):
        row["command_payload"] = json.dumps({**payload, "op": op})
        r = get()
        assert r.status_code == 200 and r.json()["route"] == op
        assert all(v not in r.text for v in SECRETS.values())
    # App Factory has no write-only inputs; redeploy/destroy run on approval: not resumable.
    for op in ("app_factory", "redeploy", "destroy"):
        row["command_payload"] = json.dumps({**payload, "op": op})
        assert get().status_code == 404


def test_resume_get_refuses_non_create_intents(env):
    d = _existing(env)
    _call(deployments.destroy_deployment, d.deployment_id, request=fake_request(REQUESTER),
          _=Role.OPERATOR, idempotency_key="idem-resume-destroy")
    rid = next(iter(env.gate.table.rows))
    r = _deploy_client().get(f"/deployments/intents/{rid}", headers={"x-test-principal": REQUESTER})
    assert r.status_code == 404


def test_resume_get_refuses_legacy_opaque_rows_without_metadata(env):
    from datetime import datetime, timedelta, timezone

    sub = "AbC-subject-0001"
    rid = "legacy-resume-1"
    env.gate.table.rows[rid] = {
        "request_id": rid, "resource_kind": "application", "resource_id": "agent-x", "action": "deploy",
        "status": "approved", "decisions": [], "requested_by": sub.lower(), "required_role": "ADMIN",
        "quorum": 1, "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(), "version": 1,
        "command_action": "application:deploy", "command_revision": "rev-1", "idempotency_key": "idem-legacy-r",
        "execution_state": "none", "command_payload": '{"op": "create", "request": {"template_id": "agent-x"}}',
    }
    writes = env.gate.table.writes
    r = _deploy_client().get(f"/deployments/intents/{rid}", headers={"x-test-principal": sub})
    assert r.status_code == 409
    assert r.headers.get("cache-control") == "no-store"
    assert r.json()["detail"] == {"code": "requires_new_approval", "message": r.json()["detail"]["message"]}
    assert "idem-legacy-r" not in r.text and "agent-x" not in r.text
    assert env.gate.table.writes == writes
