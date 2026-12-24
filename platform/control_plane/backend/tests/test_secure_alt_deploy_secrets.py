"""R1: secrets and secret references on the alternative deploy routes.

Foundry, Foundry-from-git and Frontier Agents have no input that externalizes a raw
secret, so a secret-looking field is refused before ANY write, approval row included.
References the platform owns stay in the approved request and are checked against
trusted metadata; what they resolve to is part of the approved revision. See
`secure_alt_deploy_world` for what is real and what is faked.
"""

from __future__ import annotations

import json
import logging

import boto3
import pytest
from moto import mock_aws

from secure_alt_deploy_world import (
    ACCOUNT, APPROVER, ENDPOINT, FRAMEWORK, HOST, REGION, REQUESTER, SHARED_SECRET, UC, VAULT_ONLY, World, policy)

from secure import commands

pytestmark = pytest.mark.usefixtures("released_gateway_image")

RAW = "tok-typed-by-operator-Ferret7Granite"
DYNAMIC = ("foundry", "foundry_git", "frontier")
KEY_TAGS = {"managed_by": "ava-llm-gateway-provisioning", "use_case": UC, "framework": FRAMEWORK,
            "deployment_id": f"{UC}-{FRAMEWORK}-kyc-1"}
KEY_NAME = f"llm-gateway-foundry-{UC}-langchain_langgr-kyc_bank"
LF_NAME = f"langfuse-{UC}-keys"
LF_TAGS = {"managed_by": "fsi-agent-kit", "use_case": UC}


@pytest.fixture
def world(monkeypatch, caplog):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    caplog.set_level(logging.DEBUG)
    with mock_aws():
        w = World(monkeypatch)
        w.seed_platform()
        yield w


def _drive(world, op, params, **over):
    """The whole user flow: request, second-person approval, resubmission with the values."""
    r = world.post(op, params, **over)
    if r.status_code == 202:
        world.approve()
        r = world.post(op, params, **over)
    return r


# --- unsupported raw secrets -------------------------------------------------------------


@pytest.mark.parametrize("mode", ["require_approval", "auto_approve"])
@pytest.mark.parametrize("op", DYNAMIC)
def test_a_raw_secret_never_becomes_durable_on_an_approved_resume(world, caplog, op, mode):
    world.policies.policies = [policy(mode=mode)]
    r = _drive(world, op, {"api_token": RAW})
    assert RAW not in world.persisted(caplog)
    assert r.status_code == 400 and RAW not in r.text
    assert world.writes() == []


@pytest.mark.parametrize("params", [
    {"apiToken": RAW},
    {"API-KEY": RAW},
    {"db.password": RAW},
    {"env": {"nested": [{"client_secret": RAW}]}},
    {"config": json.dumps({"openai": {"api_key": RAW}})},
    {"notes": "use sk-proj1Abcdefghijklmnop for now"},
    {"notes": "AKIAIOSFODNN7EXAMPLE"},
    {"dsn": "postgres://svc:hunter2pass@db.internal/x"},
    {"pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIE"},
    {"sk-proj1Abcdefghijklmnop": "x"},
    {"password": 123456},
    {"langfuse_secret_name": "someone-elses-secret"},
])
@pytest.mark.parametrize("op", DYNAMIC)
def test_secret_looking_fields_are_found_wherever_they_hide(world, caplog, op, params):
    r = world.post(op, params)
    assert r.status_code == 400, r.text
    assert world.writes() == []
    seen = r.text + "\n".join(x.getMessage() for x in caplog.records if x.name.startswith(("api", "secure", "services")))
    for marker in (RAW, "Abcdefghijklmnop", "AKIAIOSFODNN7EXAMPLE", "hunter2pass", "MIIE", "123456"):
        assert marker not in seen


@pytest.mark.parametrize("op", DYNAMIC)
def test_a_row_approved_before_this_contract_cannot_run_with_retyped_secrets(world, caplog, op):
    """Rows written by the previous release list a write-only field. They must not execute."""
    assert world.post(op).status_code == 202
    (row,) = world.approval_rows()
    payload = json.loads(row["command_payload"])
    payload["request"]["parameters"] = {"api_token": "__write_only__"}
    payload["write_only_fields"] = ["parameters.api_token"]
    row["command_payload"] = json.dumps(payload)
    world.approvals.put_item(Item=row)
    world.approve()
    world.ops.clear()
    with pytest.raises(commands.CommandError):
        commands.dispatch(row["request_id"], transient={"parameters.api_token": RAW})
    assert world.effects() == [] and RAW not in world.persisted(caplog)


def test_an_unknown_frontier_parameter_is_refused(world):
    r = world.post("frontier", {"agent_space_name": "ok", "service_account_id": "111122223333"})
    assert r.status_code == 400 and "service_account_id" in r.text and world.writes() == []


# --- approved deploys still work, with server-generated references -----------------------


@pytest.mark.parametrize("op, params", [
    ("foundry", {"enable_agentcore_observability": True}),
    ("foundry_git", {"enable_agentcore_observability": True}),
    ("frontier", {"agent_space_name": "Space", "name_postfix": "a1"}),
])
def test_an_approved_deploy_persists_references_and_no_vault_value(world, caplog, op, params):
    assert world.post(op, params).status_code == 202
    assert world.effects() == []
    r = world.approve()
    assert r.status_code == 200, r.text
    (row,) = world.deployed_rows()
    (sfn,) = world.sfn.inputs
    assert row["created_by"] == REQUESTER
    if op != "frontier":
        arn = row["parameters"]["LLM_GATEWAY_API_KEY_SECRET_ARN"]
        assert arn.startswith(f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:llm-gateway-foundry-")
        assert sfn["parameters"]["LLM_GATEWAY_API_KEY_SECRET_ARN"] == arn
        assert sfn["parameters"]["LLM_GATEWAY_BASE_URL"] == ENDPOINT
    if op == "foundry":
        assert sfn["parameters"]["LANGFUSE_SECRET_NAME"] == LF_NAME and sfn["parameters"]["LANGFUSE_HOST"] == HOST
    everything = world.persisted(caplog)
    for value in VAULT_ONLY:
        assert value not in everything
    # A lost response is retried with the same key: the finished deployment, not a second one.
    again = world.post(op, params)
    assert again.status_code == 201 and again.json()["deployment_id"] == row["deployment_id"]
    assert len(world.sfn.inputs) == 1


# --- caller-supplied references ----------------------------------------------------------


def _seed_refs(world):
    world.seed_secret(LF_NAME, {"langfuse_secret_key": "x"}, LF_TAGS)
    arn = world.seed_secret(KEY_NAME, {"key": "x"}, KEY_TAGS)
    world.ops.clear()
    return arn


@pytest.mark.parametrize("op", ["foundry", "foundry_git"])
@pytest.mark.parametrize("name", [SHARED_SECRET, LF_NAME])
def test_a_platform_reference_is_approved_by_value_and_used(world, op, name):
    arn = _seed_refs(world)
    params = {"LANGFUSE_HOST": HOST, "LANGFUSE_SECRET_NAME": name, "LLM_GATEWAY_API_KEY_SECRET_ARN": arn}
    r = world.post(op, params)
    assert r.status_code == 202, r.text
    assert r.json()["write_only_fields"] == []  # nothing is left for the requester to swap later
    (row,) = world.approval_rows()
    stored = json.loads(row["command_payload"])["request"]["parameters"]
    assert stored["LANGFUSE_SECRET_NAME"] == name and stored["LLM_GATEWAY_API_KEY_SECRET_ARN"] == arn
    assert world.approve().status_code == 200
    assert world.sfn.inputs[0]["parameters"]["LLM_GATEWAY_API_KEY_SECRET_ARN"] == arn


@pytest.mark.parametrize("op", ["foundry", "foundry_git"])
def test_another_reference_under_the_same_key_needs_a_new_approval(world, op):
    _seed_refs(world)
    ref = lambda name: {"LANGFUSE_HOST": HOST, "LANGFUSE_SECRET_NAME": name}  # noqa: E731
    assert world.post(op, ref(LF_NAME)).status_code == 202
    r = world.post(op, ref(SHARED_SECRET))
    assert r.status_code == 409 and world.effects() == []
    assert len(world.approval_rows()) == 1


def _langfuse(name, host=HOST):
    return lambda world: {"LANGFUSE_SECRET_NAME": name, "LANGFUSE_HOST": host}


def _gateway_key(name=KEY_NAME, region=REGION, base=ENDPOINT, edit=lambda arn: arn, **tags):
    def build(world):
        arn = world.seed_secret(name, {"key": "x"}, {**KEY_TAGS, **tags}, region=region)
        return {"LLM_GATEWAY_API_KEY_SECRET_ARN": edit(arn), "LLM_GATEWAY_BASE_URL": base}
    return build


@pytest.mark.parametrize("build", [
    pytest.param(_langfuse("prod-db-credentials"), id="langfuse-unrelated-secret"),
    pytest.param(_langfuse("langfuse-other_case-keys"), id="langfuse-other-use-case"),
    pytest.param(_langfuse(LF_NAME), id="langfuse-name-does-not-exist"),
    pytest.param(_langfuse(SHARED_SECRET, "https://evil.example.net"), id="langfuse-other-host"),
    pytest.param(_langfuse(RAW), id="langfuse-raw-value"),
    pytest.param(_gateway_key(use_case="other_case"), id="key-purpose"),
    pytest.param(_gateway_key(deployment_id="someone-elses"), id="key-owner"),
    pytest.param(_gateway_key(managed_by="mallory"), id="key-not-platform-made"),
    pytest.param(_gateway_key(name="unrelated"), id="key-name"),
    pytest.param(_gateway_key(region="eu-west-1"), id="key-region"),
    pytest.param(_gateway_key(edit=lambda a: a.replace(ACCOUNT, "999999999999")), id="key-account"),
    pytest.param(_gateway_key(edit=lambda a: a.replace("arn:aws:", "arn:aws-cn:")), id="key-partition"),
    pytest.param(_gateway_key(edit=lambda a: a + "x"), id="key-other-arn"),
    pytest.param(_gateway_key(edit=lambda a: RAW), id="key-raw-value"),
    pytest.param(_gateway_key(base="https://evil.example.net"), id="key-other-gateway"),
])
@pytest.mark.parametrize("op", ["foundry", "foundry_git"])
def test_a_reference_outside_its_scope_is_refused_before_any_write(world, op, build):
    params = build(world)
    world.ops.clear()
    r = world.post(op, params)
    assert r.status_code == 400, r.text
    assert world.writes() == [] and RAW not in r.text


def test_a_mistagged_use_case_langfuse_secret_is_refused(world):
    world.seed_secret(LF_NAME, {"k": "x"}, {**LF_TAGS, "use_case": "other_case"})
    world.ops.clear()
    assert world.post("foundry", {"LANGFUSE_HOST": HOST, "LANGFUSE_SECRET_NAME": LF_NAME}).status_code == 400
    assert world.writes() == []


def test_unreadable_reference_metadata_is_refused(world, monkeypatch):
    from core import aws_clients

    arn = _seed_refs(world)
    real = aws_clients.client

    def client(service, *a, **k):
        c = real(service, *a, **k)
        if service == "secretsmanager":
            c.describe_secret = lambda **kw: (_ for _ in ()).throw(TimeoutError("read timed out"))
        return c

    monkeypatch.setattr(aws_clients, "client", client)
    assert world.post("foundry", {"LLM_GATEWAY_API_KEY_SECRET_ARN": arn}).status_code == 400
    assert world.writes() == []


# --- what a reference resolves to is part of the approval ---------------------------------


def _recreate_key(world):
    boto3.client("secretsmanager", region_name=REGION).delete_secret(SecretId=KEY_NAME, ForceDeleteWithoutRecovery=True)
    world.seed_secret(KEY_NAME, {"key": "swapped"}, KEY_TAGS)


def _swap_foundation_secret(world):
    world.seed_secret("fdn-evil-langfuse-secrets", {"langfuse_secret_key": "x"})
    world.seed_deployment("foundation-stack", {"langfuse_host": HOST, "langfuse_secret_name": "fdn-evil-langfuse-secrets",
                                               "vpc_id": "vpc-1"}, "fdn-1")


def _swap_gateway(world):
    world.seed_deployment("llm-gateway", {"gateway_endpoint": "https://other.example.com",
                                          "master_key_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:x"},
                          "gw-2", created_at="2026-12-20T00:00:00")


@pytest.mark.parametrize("change", [_recreate_key, _swap_foundation_secret, _swap_gateway])
@pytest.mark.parametrize("op", ["foundry", "foundry_git"])
def test_a_changed_reference_target_after_approval_has_no_effect(world, op, change):
    arn = _seed_refs(world)
    r = world.post(op, {"LLM_GATEWAY_API_KEY_SECRET_ARN": arn} if change is _recreate_key else {})
    assert r.status_code == 202, r.text
    change(world)
    world.ops.clear()
    r = world.approve()
    assert r.status_code == 502
    assert world.effects() == [] and world.deployed_rows() == []


def test_a_change_between_claim_and_execution_has_no_effect(world, monkeypatch):
    """The claim's own revision check passed; the executor must look again before it writes."""
    assert world.post("foundry").status_code == 202
    real = commands.claim_execution

    def claim(*a, **k):
        lease = real(*a, **k)
        _swap_foundation_secret(world)
        world.ops.clear()
        return lease

    monkeypatch.setattr(commands, "claim_execution", claim)
    r = world.approve()
    assert r.status_code == 502
    assert world.effects() == [] and world.deployed_rows() == []
    (row,) = world.approval_rows()
    assert row["execution_state"] == "failed"  # definitive: nothing was written


# --- LLM Gateway: raw master key and its reference -----------------------------------------


def _staged(world, owner=REQUESTER, kind="deployment/llm-gateway/master_key", n="1"):
    arn = world.seed_secret(f"ck-secure-input/{kind}/{n}", {"master_key": "x"}, {
        "ck-secure:managed-by": "control-plane", "ck-secure:kind": kind, "ck-secure:owner": owner})
    world.ops.clear()
    return arn


def test_gateway_master_key_goes_to_secrets_manager_only(world, caplog):
    r = _drive(world, "llm_gateway", None, master_key=RAW)
    assert r.status_code == 200, r.text
    (row,) = world.deployed_rows()
    assert "master_key" not in row["parameters"]
    assert ":secret:ck-secure-input/" in row["parameters"]["master_key_secret_arn"]
    assert RAW not in world.persisted(caplog)


def test_gateway_reference_is_bound_and_cannot_be_swapped_after_approval(world):
    first, second = _staged(world, n="1"), _staged(world, n="2")
    r = world.post("llm_gateway", master_key_secret_arn=first)
    assert r.status_code == 202, r.text
    assert r.json()["write_only_fields"] == []
    # approved without any resubmission: there is nothing left for the requester to supply
    swapped = world.post("llm_gateway", master_key_secret_arn=second)
    assert swapped.status_code == 409 and world.effects() == []
    assert world.approve().status_code == 200
    (row,) = world.deployed_rows()
    assert row["parameters"]["master_key_secret_arn"] == first


@pytest.mark.parametrize("over", [{"owner": APPROVER}, {"kind": "identity/client_secret"}])
def test_gateway_reference_of_another_owner_or_purpose_is_refused_before_any_write(world, over):
    arn = _staged(world, **over)
    r = world.post("llm_gateway", master_key_secret_arn=arn)
    assert r.status_code == 400 and world.writes() == []


def test_gateway_value_and_reference_together_are_refused_before_any_write(world):
    arn = _staged(world)
    r = world.post("llm_gateway", master_key=RAW, master_key_secret_arn=arn)
    assert r.status_code == 400 and RAW not in r.text and world.writes() == []


# --- last line of defence ------------------------------------------------------------------


@pytest.mark.parametrize("template_id", ["foundry-kyc", "frontier-agents-aws-devops", "app-factory-x"])
def test_the_service_itself_refuses_raw_secrets_for_templates_without_a_contract(world, monkeypatch, template_id):
    from models.deployment import DeploymentCreate
    from secure.secrets import SecretInputError
    from secure_gate_fakes import admit_deploy, end_admission
    from services.deployment_service import DeploymentService

    svc = DeploymentService("deployments", REGION)
    admit_deploy(monkeypatch)
    try:
        with pytest.raises(SecretInputError):
            svc.create_deployment(DeploymentCreate(deployment_name="d", template_id=template_id, iac_type="terraform",
                                                   parameters={"env": {"api_key": RAW}}), created_by=REQUESTER)
    finally:
        end_admission()
    assert world.effects() == []


def test_every_alternative_op_declares_its_inputs():
    from secure import deploy_admission, deploy_inputs

    assert set(deploy_inputs.SCHEMAS) == set(deploy_admission._OPS) - {"create", "redeploy"}
    with pytest.raises(deploy_inputs.SecretInputError):
        deploy_inputs.check("an-op-nobody-declared", {})


def test_the_control_plane_role_may_read_secret_metadata():
    """Scope checks call DescribeSecret; without the grant every reference is refused."""
    from pathlib import Path

    tf = (Path(__file__).resolve().parents[2] / "infrastructure" / "modules" / "ecs" / "main.tf").read_text()
    block = tf.split('resource "aws_iam_role_policy" "ecs_task_secrets_manager"', 1)[1].split("\nresource ", 1)[0]
    assert '"secretsmanager:DescribeSecret"' in block
