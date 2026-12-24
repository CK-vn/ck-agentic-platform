"""F1: every active deploy route is admitted only through a claimed approval lease.

Drives the REAL route handlers and the REAL DeploymentService / gateway-key provisioner.
Only the AWS boundary (`core.aws_clients.client/resource`) and catalogs are fakes, and
every write-shaped AWS call is recorded: Secrets Manager create, S3 bucket/object,
DynamoDB put/update, Step Functions/CodeBuild start. Deny, unreadable policy, pending
and expired approval must leave that record empty; direct calls of the execution
helpers without a claimed lease must fail before the first side effect.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_gate_fakes import install_gate, policy

from api.routes import app_factory, applications, approval_requests, deployments, frontier_agents, llm_gateway
from core import aws_clients, rbac
from core.rbac import Role
from secure import commands, deploy_admission

pytestmark = pytest.mark.usefixtures("released_gateway_image", "lease_always_free",  # stand-in deployment table
                                     "every_template_builds")

REQUESTER = "alice@example.com"
APPROVER = "bob@example.com"
RAW_MASTER = "sk-raw-master-F1-Zq7Granite"
WRITE_CALLS = {"create_bucket", "put_object", "create_secret", "put_secret_value", "start_execution", "start_build",
               "put_item", "update_item", "delete_item"}


class _Client:
    def __init__(self, world, service):
        self.world, self.service = world, service

    def __getattr__(self, name):
        def call(*a, **kw):
            self.world.calls.append((self.service, name))
            if name == "start_execution":
                self.world.sfn_inputs.append(json.loads(kw["input"]))
            return {
                "create_secret": {"ARN": "arn:aws:secretsmanager:us-east-1:000000000000:secret:ck-secure-input/x"},
                "get_caller_identity": {"Account": "000000000000"},
                "start_execution": {"executionArn": "arn:aws:states:us-east-1:000000000000:execution:x:1"},
                "list_resources": {"ResourceDescriptions": []},
                "get_branch": {"branch": {"commitId": self.world.commit}},
            }.get(name, {})
        return call


class _Table:
    def __init__(self, world, name):
        self.world, self.name = world, name

    def put_item(self, **kw):
        self.world.calls.append((f"ddb:{self.name}", "put_item"))
        return {}

    def update_item(self, **kw):
        self.world.calls.append((f"ddb:{self.name}", "update_item"))
        return {}

    def get_item(self, Key, **kw):  # noqa: N803
        if str(Key.get("pk", "")).startswith("SUBMISSION#"):
            return {"Item": {"pk": Key["pk"], "use_case_name": "Loan Helper", "prompt": "build it"}}
        return {}

    def scan(self, **kw):
        return {"Items": []}

    def query(self, **kw):
        return {"Items": []}


class World:
    def __init__(self):
        self.calls = []
        self.sfn_inputs = []
        self.commit = "c0ffee01" * 5

    def writes(self):
        return [c for c in self.calls if c[1] in WRITE_CALLS]


@pytest.fixture
def world(monkeypatch, tmp_path):
    w = World()
    (tmp_path / "nope" / "terraform").mkdir(parents=True)
    monkeypatch.setattr(deployments.settings, "FRONTIER_AGENTS_PATH", str(tmp_path / "frontier"), raising=False)
    gate = install_gate(monkeypatch, [policy(sla_hours=4)])
    w.gate = gate
    monkeypatch.setattr(aws_clients, "client", lambda service, *a, **k: _Client(w, service))
    monkeypatch.setattr(aws_clients, "resource", lambda service, *a, **k: SimpleNamespace(Table=lambda n: _Table(w, n)))
    monkeypatch.setattr(aws_clients, "process_cached", lambda key, build: build())
    # Other suites swap module-level `settings` objects; pin the real one on every route.
    from core.config import settings as real_settings

    for mod in (applications, app_factory, frontier_agents, llm_gateway, deployments):
        monkeypatch.setattr(mod, "settings", real_settings)
    monkeypatch.setattr(deployments.settings, "STATE_MACHINE_ARN", "arn:aws:states:us-east-1:000000000000:stateMachine:x")
    monkeypatch.setattr(deployments.settings, "DEPLOYMENTS_TABLE_NAME", "deployments", raising=False)
    monkeypatch.setattr(deployments.settings, "APP_FACTORY_TABLE_NAME", "app-factory", raising=False)
    uc = SimpleNamespace(supported_frameworks=["langchain_langgraph"], supported_patterns=["agentcore"])
    monkeypatch.setattr(applications, "get_foundry_catalog", lambda: SimpleNamespace(get_use_case=lambda n: uc))
    monkeypatch.setattr(frontier_agents, "_find_agent",
                        lambda agent_id: {"id": agent_id, "supported_iac_types": ["terraform"], "iac_path": "nope"})
    from services.llm_gateway_provisioning import LLMGatewayProvisioningService

    def find(self):
        w.calls.append(("litellm", "find_active_gateway"))
        return None
    monkeypatch.setattr(LLMGatewayProvisioningService, "find_active_gateway", find)
    monkeypatch.setattr(approval_requests, "_table", lambda: gate.table)
    monkeypatch.setattr(approval_requests, "_invalidate_model_spine", lambda *a, **k: None)
    monkeypatch.setattr(rbac, "_extract_role", lambda _r: Role.ADMIN)
    app = FastAPI()
    for mod in (applications, app_factory, frontier_agents, llm_gateway, approval_requests):
        app.include_router(mod.router)
    w.client = TestClient(app, raise_server_exceptions=False)
    return w


# App Factory has no row: it refuses before the gate (test_secure_app_factory_deploy_disabled.py).
ROUTES = {
    "llm_gateway": ("/llm-gateway/deploy", {"project_name": "gw", "master_key": RAW_MASTER}),
    "foundry": ("/applications/foundry/deploy", {"deployment_name": "d1", "use_case_name": "kyc"}),
    "foundry_git": ("/applications/foundry/deploy-from-git",
                    {"deployment_name": "d2", "use_case_name": "kyc", "codecommit_repo": "repo"}),
    "frontier": ("/frontier-agents/deploy", {"deployment_name": "d3", "agent_id": "aws-security"}),
}


def _post(w, name, principal=REQUESTER, key=None):
    path, body = ROUTES[name]
    headers = {"x-test-principal": principal, "Idempotency-Key": key or f"idem-f1-{name}-0001"}
    return w.client.post(path, json=body, headers=headers)


@pytest.mark.parametrize("name", list(ROUTES))
def test_deny_makes_no_side_effect(world, name):
    world.gate.policies.policies = [policy(mode="deny")]
    r = _post(world, name)
    assert r.status_code == 403, r.text
    assert world.writes() == [] and world.gate.table.rows == {}


@pytest.mark.parametrize("name", list(ROUTES))
def test_unreadable_policy_makes_no_side_effect(world, name):
    world.gate.policies.read_ok = False
    r = _post(world, name)
    assert r.status_code == 503, r.text
    assert world.writes() == [] and world.gate.table.rows == {}


@pytest.mark.parametrize("name", list(ROUTES))
def test_pending_approval_makes_no_side_effect_and_stores_no_secret(world, name):
    r = _post(world, name)
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "pending_approval"
    assert world.writes() == []
    assert ("litellm", "find_active_gateway") not in world.calls  # no key provisioning either
    (row,) = world.gate.table.rows.values()
    assert row["command_action"] == "application:deploy" and row["requested_by"] == REQUESTER
    assert RAW_MASTER not in str(row)


@pytest.mark.parametrize("name", list(ROUTES))
def test_expired_approval_makes_no_side_effect(world, name):
    _post(world, name)
    (rid,) = list(world.gate.table.rows)
    world.gate.table.rows[rid]["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    r = world.client.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "expired"
    assert world.writes() == []
    # and a direct dispatch of the expired intent cannot run either
    with pytest.raises(commands.CommandError):
        commands.dispatch(rid)
    assert world.writes() == []


def test_approved_gateway_deploy_runs_once_with_secret_only_in_secrets_manager(world):
    world.gate.policies.policies = [policy(mode="auto_approve")]
    r = _post(world, "llm_gateway")
    assert r.status_code == 200, r.text
    assert ("s3", "create_bucket") in world.calls and ("secretsmanager", "create_secret") in world.calls
    again = _post(world, "llm_gateway")  # replay of the same command never re-runs it
    assert again.status_code in (200, 409)  # 409 here: the fake deployments table cannot read the row back
    assert [c for c in world.calls if c == ("s3", "create_bucket")] == [("s3", "create_bucket")]
    assert RAW_MASTER not in str(world.gate.table.rows)


# ─── direct helpers without a claimed lease ───────────────────────────────────────────


def test_shared_service_refuses_without_a_lease(world):
    from models.deployment import DeploymentCreate
    from services.deployment_service import DeploymentService

    svc = DeploymentService(table_name="deployments", region="us-east-1")
    with pytest.raises(deploy_admission.NotAdmitted):
        svc.create_deployment(DeploymentCreate(deployment_name="x", template_id="llm-gateway", iac_type="terraform",
                                               parameters={"master_key": RAW_MASTER}), created_by=REQUESTER)
    assert world.writes() == []


def test_approved_git_deploy_hands_codebuild_the_approved_commit_not_the_branch(world):
    r = _post(world, "foundry_git")
    (rid,) = list(world.gate.table.rows)
    r = world.client.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})
    assert r.status_code == 200, r.text
    (sfn,) = world.sfn_inputs
    assert sfn["codecommit_commit"] == "c0ffee01" * 5 and sfn["codecommit_branch"] == "main"


@pytest.mark.parametrize("commit", ["", "c0ffee01", "C0FFEE01" * 5, "main", ("c0ffee01" * 5) + "\nmain"])
def test_git_deploy_refuses_a_branch_that_does_not_resolve_to_a_full_commit(world, commit):
    world.commit = commit
    r = _post(world, "foundry_git")
    assert r.status_code == 503
    assert world.gate.table.rows == {} and world.writes() == [] and world.sfn_inputs == []


def test_gateway_key_provisioning_refuses_without_a_lease(world):
    from services.llm_gateway_provisioning import LLMGatewayProvisioningService

    svc = LLMGatewayProvisioningService(region="us-east-1", deployments_table_name="deployments")
    with pytest.raises(deploy_admission.NotAdmitted):
        svc.provision_virtual_key(use_case_name="kyc", framework="strands", deployment_id="d")
    assert world.calls == [] or ("litellm", "find_active_gateway") not in world.calls


#: An approved snapshot with everything to provision: only the missing lease may stop it.
PLATFORM = {"foundation": {"langfuse_host": "https://lf.example.com", "langfuse_secret_name": "lf"},
            "gateway": {"endpoint": "https://gw.example.com", "master_key_secret_arn": "m"}, "references": {}}


@pytest.mark.parametrize("call", [
    lambda: applications._deploy_foundry_now(applications.FoundryDeployRequest(deployment_name="d", use_case_name="kyc"), REQUESTER, PLATFORM),
    lambda: applications._deploy_foundry_from_git_now(applications.FoundryDeployFromGitRequest(
        deployment_name="d", use_case_name="kyc", codecommit_repo="r"), REQUESTER, PLATFORM, approved_commit="c0ffee01" * 5),
    lambda: frontier_agents._deploy_frontier_now(frontier_agents.FrontierAgentDeployRequest(
        deployment_name="d", agent_id="aws-security"), REQUESTER),
    lambda: llm_gateway._deploy_gateway_now(llm_gateway.DeployRequest(master_key=RAW_MASTER), REQUESTER),
    lambda: deployments._destroy_now("dep-1"),
])
def test_route_execution_helpers_refuse_without_a_lease(world, call):
    with pytest.raises(deploy_admission.NotAdmitted):
        call()
    assert world.writes() == []
    assert ("litellm", "find_active_gateway") not in world.calls


def test_forged_or_stale_admission_is_refused(world):
    # A forged context naming no real claimed row.
    token = deploy_admission._current.set(deploy_admission._Admission("cmd-forged", "lease-x", deploy_admission.ACTION_DEPLOY))
    try:
        with pytest.raises(deploy_admission.NotAdmitted):
            deploy_admission.require()
    finally:
        deploy_admission._current.reset(token)
    # A real approved intent whose execution was already claimed by ANOTHER lease.
    world.gate.policies.policies = [policy(mode="auto_approve")]
    intent = commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "application:deploy", "llm-gateway",
                                      "rev-1", "idem-f1-stale-0001", payload={"op": "llm_gateway"})
    world.gate.table.rows[intent.intent_id].update(execution_state="claimed", lease_id="the-real-lease")
    token = deploy_admission._current.set(deploy_admission._Admission(intent.intent_id, "a-guessed-lease", deploy_admission.ACTION_DEPLOY))
    try:
        with pytest.raises(deploy_admission.NotAdmitted):
            deploy_admission.require()
    finally:
        deploy_admission._current.reset(token)
    assert world.writes() == []


# ─── review fixes: rollout admission, post-write recheck, bound deployments ───────────


def _claimed(world, action, payload, *, target="t", revision="rev-1", lease="lease-1", rid="cmd-x"):
    world.gate.table.rows[rid] = {
        "request_id": rid, "status": "approved", "execution_state": "claimed", "lease_id": lease,
        "command_action": action, "command_revision": revision, "resource_id": target,
        "command_payload": __import__("json").dumps(payload), "requested_by": REQUESTER,
        "identity_semantics_version": 2, "version": 1,
    }
    return commands.ExecutionLease(intent_id=rid, lease_id=lease, action=action, target=target, revision=revision,
                                   requested_by=REQUESTER, payload=payload, claimed_at="t")


def _existing_dep():
    from models.deployment import Deployment, DeploymentStatus

    return Deployment(deployment_id="gw-1", deployment_name="gw", template_id="llm-gateway", status=DeploymentStatus.DEPLOYED,
                      s3_bucket="b", state_root="gateway")


def _template():
    return SimpleNamespace(metadata=SimpleNamespace(id="llm-gateway"), path="/nope",
                           get_deployment_pattern=lambda iac: SimpleNamespace(path="iac/terraform"))


def test_redeploy_now_without_a_claim_writes_nothing(world):
    with pytest.raises(deploy_admission.NotAdmitted):
        deployments.redeploy_now(_existing_dep(), _template())
    assert world.writes() == []


def test_guardrail_rollout_is_admitted_only_for_its_claimed_deployment(world, monkeypatch):
    payload = {"op": "rollout", "integration_id": "sec-1", "deployment_id": "gw-1"}
    lease = _claimed(world, "guardrail:deploy", payload, target="sec-1")
    delivered = []
    monkeypatch.setattr(deployments, "get_s3_svc", lambda: SimpleNamespace(
        deliver_template=lambda **kw: delivered.append(kw["deployment_id"]) or "k"))
    monkeypatch.setattr(deployments, "get_pipeline_svc", lambda: SimpleNamespace(start_pipeline=lambda d, t, lease=None: "arn:x"))
    monkeypatch.setattr(deployments, "get_deploy_svc", lambda: SimpleNamespace(
        table=SimpleNamespace(put_item=lambda **k: None), _to_item=lambda d: {}))
    with deploy_admission.rollout(lease, "gw-1"):
        deployments.redeploy_now(_existing_dep(), _template())  # the approved rollout works
    assert delivered == ["gw-1"]

    other = _existing_dep()
    other.deployment_id = "someone-else"
    with pytest.raises(commands.DefinitiveFailure):  # before any effect: definitive
        with deploy_admission.rollout(lease, "gw-1"):
            deployments.redeploy_now(other, _template())
    with pytest.raises(commands.DefinitiveFailure):  # a lease for another deployment
        with deploy_admission.rollout(lease, "someone-else"):
            pass
    with pytest.raises(commands.DefinitiveFailure):  # forged lease id
        forged = commands.ExecutionLease(**{**lease.__dict__, "lease_id": "guessed"})
        with deploy_admission.rollout(forged, "gw-1"):
            pass
    with pytest.raises(commands.DefinitiveFailure):  # a rollout lease cannot create deployments
        with deploy_admission.rollout(lease, "gw-1"):
            llm_gateway._deploy_gateway_now(llm_gateway.DeployRequest(master_key=RAW_MASTER), REQUESTER)
    assert delivered == ["gw-1"] and world.writes() == []


def test_guardrail_rollout_does_not_archive_a_raw_secret_again(world, monkeypatch):
    """A rollout repackages the stored parameters without the redeploy route's preflight."""
    lease = _claimed(world, "guardrail:deploy", {"op": "rollout", "integration_id": "sec-1", "deployment_id": "gw-1"}, target="sec-1")
    delivered = []
    monkeypatch.setattr(deployments, "get_s3_svc", lambda: SimpleNamespace(deliver_template=lambda **kw: delivered.append(kw)))
    legacy = _existing_dep()
    legacy.parameters = {"master_key": RAW_MASTER}
    with pytest.raises(commands.DefinitiveFailure) as ei:
        with deploy_admission.rollout(lease, "gw-1"):
            deployments.redeploy_now(legacy, _template())
    assert "legacy_raw_secret" in str(ei.value) and RAW_MASTER not in str(ei.value)
    assert delivered == [] and world.writes() == [] and world.sfn_inputs == []


def test_a_create_lease_cannot_touch_an_existing_deployment(world):
    lease = _claimed(world, "application:deploy", {"op": "llm_gateway", "request": {}})
    token = deploy_admission._current.set(deploy_admission._Admission(lease.intent_id, lease.lease_id, lease.action,
                                                                      revision=lease.revision))
    try:
        with pytest.raises(deploy_admission.NotAdmitted):
            deployments.redeploy_now(_existing_dep(), _template())
        with pytest.raises(deploy_admission.NotAdmitted):
            deployments._destroy_now("gw-1")
    finally:
        deploy_admission._current.reset(token)
    assert world.writes() == []


def test_a_failed_recheck_after_an_earlier_write_is_unknown_not_no_write(world, monkeypatch):
    world.gate.policies.policies = [policy(mode="auto_approve")]
    wrote = []

    def execute(lease):
        deploy_admission.require((deploy_admission.ACTION_DEPLOY,))
        wrote.append("first write")
        world.gate.table.get_item = lambda **kw: (_ for _ in ()).throw(TimeoutError("store outage"))
        deploy_admission.require((deploy_admission.ACTION_DEPLOY,))  # durable recheck fails
        wrote.append("second write")
        return {}

    deploy_admission.register_op("test_sequential", execute, lambda payload: "rev-seq")
    try:
        intent = commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "application:deploy", "x",
                                          "rev-seq", "idem-f1-seq-0001", payload={"op": "test_sequential"})
        with pytest.raises(Exception) as ei:
            commands.dispatch(intent.intent_id)
        assert not isinstance(ei.value, commands.DefinitiveFailure)
        assert wrote == ["first write"]
        del world.gate.table.get_item  # restore the real method
        assert world.gate.table.rows[intent.intent_id]["execution_state"] != "failed"
    finally:
        deploy_admission._OPS.pop("test_sequential", None)



# ─── stale approvals: changed content / moved branch -> zero effects ──────────────────


def test_foundry_git_approval_is_pinned_to_the_commit(world):
    r = _post(world, "foundry_git")
    assert r.status_code == 202
    (rid,) = list(world.gate.table.rows)
    assert world.gate.table.rows[rid]["command_payload"].count("c0ffee01" * 5) == 1
    world.commit = "deadbeef" * 5  # someone pushed to the branch after the request
    r = world.client.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})
    assert r.status_code == 502 and "target changed" in r.text
    assert world.writes() == [] and ("litellm", "find_active_gateway") not in world.calls


def test_foundry_s3_approval_binds_the_packaged_sources(world, monkeypatch, tmp_path):
    from core.config import settings

    iac = tmp_path / "iac"
    (iac / "agentcore").mkdir(parents=True)
    (iac / "agentcore" / "main.tf").write_text("resource a {}")
    monkeypatch.setattr(settings, "FOUNDRY_IAC_PATH", str(iac), raising=False)
    assert _post(world, "foundry").status_code == 202
    (rid,) = list(world.gate.table.rows)
    (iac / "agentcore" / "main.tf").write_text("resource a { evil = true }")
    r = world.client.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})
    assert r.status_code == 502 and "target changed" in r.text
    assert world.writes() == []


def test_frontier_approval_binds_the_iac_directory(world, tmp_path):
    assert _post(world, "frontier").status_code == 202
    (rid,) = list(world.gate.table.rows)
    (tmp_path / "nope" / "terraform" / "main.tf").write_text("changed")
    r = world.client.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})
    assert r.status_code == 502 and world.writes() == []


def test_server_execution_config_is_bound(world, monkeypatch):
    from core.config import settings

    assert _post(world, "frontier").status_code == 202  # no write-only inputs: the vote dispatches
    (rid,) = list(world.gate.table.rows)
    monkeypatch.setattr(settings, "STATE_MACHINE_ARN", "arn:aws:states:us-east-1:000000000000:stateMachine:other")
    r = world.client.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})
    assert r.status_code == 502 and world.writes() == []
