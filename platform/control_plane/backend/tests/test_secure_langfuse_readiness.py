"""A Foundry deploy that traces to Langfuse uses its use case's own project keys, or does not run.

There is no shared project to fall back to, and the backend creates none: an operator stores
`langfuse-<use_case>-keys`. Not ready means 503 `langfuse_project_not_ready` before an approval,
a deployment record, a gateway key or a build exists.
"""

from __future__ import annotations

import json
import logging

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from secure_alt_deploy_world import APPROVER, HOST, LF_KEY, REGION, SHARED_SECRET, UC, VAULT_ONLY, World
from test_secure_template_secret_inputs import _catalog, _create

from core import aws_clients
from secure import commands

OPS = ("foundry", "foundry_git")
LF_NAME = f"langfuse-{UC}-keys"
KEYS = {"langfuse_public_key": "pk-lf-project", "langfuse_secret_key": LF_KEY}
TAGS = {"managed_by": "fsi-agent-kit", "use_case": UC}


@pytest.fixture
def world(monkeypatch, caplog):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    caplog.set_level(logging.DEBUG)
    with mock_aws():
        yield World(monkeypatch)


def _sm():
    return boto3.client("secretsmanager", region_name=REGION)


def _secret_string(text):
    _sm().put_secret_value(SecretId=LF_NAME, SecretString=text)


def _refusing(monkeypatch, operation):
    """Secrets Manager refuses `operation` on the project secret."""
    real = aws_clients.client

    def client(service, *a, **k):
        c = real(service, *a, **k)
        if service == "secretsmanager":
            method = getattr(c, operation)

            def refuse(**kw):
                if "langfuse-" in str(kw.get("SecretId")):
                    raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, operation)
                return method(**kw)

            setattr(c, operation, refuse)
        return c

    monkeypatch.setattr(aws_clients, "client", client)


def _missing(world, monkeypatch):
    world.seed_platform(projects=())


def _foreign(tags):
    def arrange(world, monkeypatch):
        world.seed_platform(projects=())
        world.seed_project(tags=tags)
    return arrange


def _holding(text):
    def arrange(world, monkeypatch):
        world.seed_platform()
        _secret_string(text)
    return arrange


def _denied(operation):
    def arrange(world, monkeypatch):
        world.seed_platform()
        _refusing(monkeypatch, operation)
    return arrange


def _scheduled_for_deletion(world, monkeypatch):
    world.seed_platform()
    _sm().delete_secret(SecretId=LF_NAME)


NOT_READY = {
    "missing": _missing,
    "deleted": _scheduled_for_deletion,
    "untagged": _foreign({}),
    "other-use-case": _foreign({**TAGS, "use_case": "other_case"}),
    "other-manager": _foreign({**TAGS, "managed_by": "someone-else"}),
    "not-json": _holding("sk-lf-raw"),
    "not-an-object": _holding('["pk", "sk"]'),
    "no-secret-key": _holding('{"langfuse_public_key": "pk-lf-x"}'),
    "empty-key": _holding('{"langfuse_public_key": "pk-lf-x", "langfuse_secret_key": "  "}'),
    "key-not-text": _holding('{"langfuse_public_key": "pk-lf-x", "langfuse_secret_key": 7}'),
    "describe-denied": _denied("describe_secret"),
    "read-denied": _denied("get_secret_value"),
}


def _body(op):
    """A git deploy chooses Langfuse in its parameters; a quick deploy gets it from the foundation."""
    return {"LANGFUSE_HOST": HOST} if op == "foundry_git" else None


def _refused(r):
    assert r.status_code == 503, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "langfuse_project_not_ready" and detail["retryable"] is True, detail
    assert LF_NAME in detail["message"]
    for value in VAULT_ONLY:
        assert value not in r.text


def _secret_calls(world, operation):
    return [b for s, o, b in world.ops if (s, o) == ("secretsmanager", operation)]


def _asked_about(world, name):
    """Requests to Secrets Manager that name `name`. (The approval row records it as a foundation fact.)"""
    return [o for s, o, b in world.ops if s == "secretsmanager" and name in b]


@pytest.mark.parametrize("arrange", NOT_READY.values(), ids=NOT_READY)
@pytest.mark.parametrize("op", OPS)
def test_unready_project_credentials_refuse_before_anything_exists(world, monkeypatch, caplog, op, arrange):
    arrange(world, monkeypatch)
    world.ops.clear()
    _refused(world.post(op, _body(op)))
    assert world.writes() == [] and world.approval_rows() == [] and world.deployed_rows() == []
    assert not _asked_about(world, SHARED_SECRET)
    for value in VAULT_ONLY:
        assert value not in world.persisted(caplog)


@pytest.mark.parametrize("op", OPS)
def test_a_ready_project_is_the_only_credential_the_deploy_gets(world, caplog, op):
    world.seed_platform()
    assert world.post(op, _body(op)).status_code == 202
    (approval,) = world.approval_rows()
    references = json.loads(approval["command_payload"])["server"]["platform"]["references"]
    assert references["LANGFUSE_SECRET_NAME"].startswith(f"arn:aws:secretsmanager:{REGION}:")
    assert f":secret:{LF_NAME}-" in references["LANGFUSE_SECRET_NAME"]
    assert world.approve().status_code == 200
    (sfn,), (row,) = world.sfn.inputs, world.deployed_rows()
    assert sfn["parameters"]["LANGFUSE_SECRET_NAME"] == LF_NAME
    assert sfn["parameters"]["LANGFUSE_HOST"] == HOST
    if op == "foundry":
        assert sfn["parameters"]["ENABLE_TRACING"] == "true"
    assert SHARED_SECRET not in json.dumps([sfn, row], default=str)
    # Nothing is created in Secrets Manager for Langfuse, and the shared secret is never read.
    assert not any("langfuse" in b for b in _secret_calls(world, "CreateSecret"))
    assert not _asked_about(world, SHARED_SECRET)
    for value in VAULT_ONLY:
        assert value not in world.persisted(caplog)


@pytest.mark.parametrize("foundation", [None, {"vpc_id": "vpc-1"}], ids=["no-foundation", "foundation-without-langfuse"])
@pytest.mark.parametrize("op", OPS)
def test_a_platform_without_langfuse_needs_no_project(world, op, foundation):
    if foundation:
        world.seed_deployment("foundation-stack", foundation, "fdn-1")
    assert world.post(op).status_code == 202
    assert world.approve().status_code == 200
    assert world.sfn.inputs[0]["parameters"]["LANGFUSE_SECRET_NAME"] == ""


def test_a_git_deploy_that_does_not_choose_langfuse_needs_no_project(world):
    world.seed_platform(projects=())
    assert world.post("foundry_git", {"enable_agentcore_observability": True}).status_code == 202
    assert world.approve().status_code == 200
    params = world.sfn.inputs[0]["parameters"]
    assert params["LANGFUSE_SECRET_NAME"] == params["LANGFUSE_HOST"] == ""
    assert params["ENABLE_TRACING"] == "true"


@pytest.mark.parametrize("asked", ["false", ""])
def test_a_quick_deploy_cannot_switch_the_foundations_tracing_off(world, asked):
    """As before this change: with a Langfuse foundation the platform sets tracing. So it is
    refused without a project, and never deployed with tracing silently off."""
    world.seed_platform(projects=())
    _refused(world.post("foundry", {"ENABLE_TRACING": asked}))
    assert world.writes() == []


@pytest.mark.parametrize("op", OPS)
def test_another_langfuse_host_is_refused_even_without_a_secret_name(world, op):
    world.seed_platform()
    world.ops.clear()
    r = world.post(op, {"LANGFUSE_HOST": "https://evil.example.net"})
    assert r.status_code == 400, r.text
    assert world.writes() == []


# --- while the approval is pending, and when it runs ------------------------------------------


def _execute(world):
    rid = world.approval_rows()[0]["request_id"]
    return world.http.post(f"/approval-requests/{rid}/execute", headers={"x-test-principal": APPROVER})


@pytest.mark.parametrize("op", OPS)
def test_keys_that_break_while_pending_pause_the_approval_until_they_are_back(world, op):
    world.seed_platform()
    assert world.post(op, _body(op)).status_code == 202
    _secret_string("{}")
    world.ops.clear()
    r = world.approve()
    assert r.status_code == 502 and LF_NAME in r.text, r.text
    _refused(_execute(world))
    assert world.effects() == [] and world.deployed_rows() == []
    # Not spent: the same approval runs once the SAME secret is complete again.
    _secret_string(json.dumps(KEYS))
    assert _execute(world).status_code == 200
    assert world.sfn.inputs[0]["parameters"]["LANGFUSE_SECRET_NAME"] == LF_NAME


@pytest.mark.parametrize("op", OPS)
def test_a_project_secret_replaced_while_pending_needs_a_new_approval(world, op):
    world.seed_platform()
    assert world.post(op, _body(op)).status_code == 202
    _sm().delete_secret(SecretId=LF_NAME, ForceDeleteWithoutRecovery=True)
    world.seed_project()
    world.ops.clear()
    assert world.approve().status_code == 502
    assert world.effects() == [] and world.deployed_rows() == []


@pytest.mark.parametrize("op", OPS)
def test_keys_that_break_after_the_claim_stop_the_execution(world, monkeypatch, op):
    world.seed_platform()
    assert world.post(op, _body(op)).status_code == 202
    real = commands.claim_execution

    def claim(*a, **k):
        lease = real(*a, **k)
        _secret_string("{}")
        world.ops.clear()
        return lease

    monkeypatch.setattr(commands, "claim_execution", claim)
    assert world.approve().status_code == 502
    assert world.effects() == [] and world.deployed_rows() == []
    (row,) = world.approval_rows()
    assert row["execution_state"] == "failed"  # definitive: nothing was written


# --- catalog templates that depend on the foundation ------------------------------------------


def _dependent_catalog(monkeypatch, tmp_path):
    _catalog(monkeypatch, tmp_path, {"iac/terraform/main.tf": 'variable "vpc_id" {}\n'}, dependencies=["foundation-stack"])


def test_a_dependent_template_without_its_own_project_is_refused_before_anything_exists(world, monkeypatch, tmp_path):
    world.seed_platform(projects=(UC,))
    _dependent_catalog(monkeypatch, tmp_path)
    world.ops.clear()
    r = _create(world, "t1")
    assert r.status_code == 503 and r.json()["detail"]["code"] == "langfuse_project_not_ready", r.text
    assert "langfuse-tpl-1-keys" in r.text
    assert world.writes() == [] and world.approval_rows() == [] and world.deployed_rows() == []
