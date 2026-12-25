"""Execution uses the foundation and gateway that were approved, or stops.

The last re-read happens after the claim. These tests change the platform AFTER it, when
the first protected effect starts, so only the approved snapshot can keep the deploy on
the approved foundation and gateway.
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import pytest
from moto import mock_aws

from secure_alt_deploy_world import ENDPOINT, HOST, REGION, SHARED_SECRET, World
from test_secure_template_secret_inputs import _catalog, _create

from core import safe_fetch
from secure import deploy_admission

OPS = ("foundry", "foundry_git")
ROGUE = "https://rogue.example.net"


@pytest.fixture
def world(monkeypatch, caplog):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": REGION}.items():
        monkeypatch.setenv(k, v)
    caplog.set_level(logging.DEBUG)
    with mock_aws():
        w = World(monkeypatch)
        w.minted, real = [], safe_fetch.fetch_internal
        monkeypatch.setattr(safe_fetch, "fetch_internal", lambda url, **kw: (w.minted.append(url), real(url, **kw))[1])
        yield w


def _at_first_effect(monkeypatch, change):
    real, done = deploy_admission.require, []

    def require(*a, **k):
        if not done:
            done.append(1)
            change()
        return real(*a, **k)

    monkeypatch.setattr(deploy_admission, "require", require)


def _rogue_platform(world):
    world.seed_deployment("foundation-stack", {"langfuse_host": ROGUE, "langfuse_secret_name": "rogue-langfuse",
                                               "vpc_id": "vpc-rogue"}, "fdn-1")
    world.seed_deployment("llm-gateway", {"gateway_endpoint": ROGUE, "master_key_secret_arn": "rogue"}, "gw-2",
                          created_at="2026-12-20T00:00:00")


@pytest.mark.parametrize("op", OPS)
def test_a_platform_change_during_execution_is_never_used(world, monkeypatch, op):
    world.seed_platform()
    assert world.post(op).status_code == 202
    _at_first_effect(monkeypatch, lambda: _rogue_platform(world))
    r = world.approve()
    assert r.status_code == 200, r.text
    (sfn,), (row,) = world.sfn.inputs, world.deployed_rows()
    assert sfn["parameters"]["LLM_GATEWAY_BASE_URL"] == ENDPOINT
    assert world.minted == [f"{ENDPOINT}/key/generate"]
    assert "rogue" not in json.dumps([sfn, row], default=str)
    if op == "foundry":
        assert sfn["parameters"]["LANGFUSE_HOST"] == HOST and row["parameters"]["vpc_id"] == "vpc-1"


def _mint(status, body):
    return lambda url, **kw: SimpleNamespace(status=status, truncated=False, json=lambda: body)


def _timeout(url, **kw):
    raise TimeoutError("timed out")


@pytest.mark.parametrize("fetch", [_mint(500, {}), _mint(200, {}), _timeout], ids=["500", "no-key", "timeout"])
@pytest.mark.parametrize("op", OPS)
def test_a_gateway_backed_plan_never_falls_back_to_direct_bedrock(world, monkeypatch, op, fetch):
    world.seed_platform()
    assert world.post(op).status_code == 202
    monkeypatch.setattr(safe_fetch, "fetch_internal", fetch)
    assert world.approve().status_code == 502
    assert world.deployed_rows() == [] and world.sfn.inputs == []
    assert world.s3.list_buckets()["Buckets"] == []
    # A Langfuse project or a vendor-side key may exist by now, so this is not "nothing happened".
    assert world.approval_rows()[0]["execution_state"] == "unknown"


@pytest.mark.parametrize("op", OPS)
def test_a_plan_approved_without_a_gateway_does_not_pick_one_up(world, monkeypatch, op):
    assert world.post(op).status_code == 202
    _at_first_effect(monkeypatch, lambda: (world.seed_platform()))
    assert world.approve().status_code == 200
    params = world.sfn.inputs[0]["parameters"]
    assert params["LLM_GATEWAY_BASE_URL"] == params["LLM_GATEWAY_API_KEY_SECRET_ARN"] == ""
    assert world.minted == []


@pytest.mark.parametrize("op", OPS)
def test_a_request_stored_without_the_snapshot_cannot_run(world, op):
    world.seed_platform()
    assert world.post(op).status_code == 202
    (row,) = world.approval_rows()
    payload = json.loads(row["command_payload"])
    payload["server"].pop("platform")
    row["command_payload"] = json.dumps(payload)
    world.approvals.put_item(Item=row)
    world.ops.clear()
    r = world.approve()
    assert r.status_code == 502 and "new approval" in r.text
    assert world.effects() == [] and world.deployed_rows() == []


def _dependent(world, monkeypatch, tmp_path):
    world.seed_platform()
    _catalog(monkeypatch, tmp_path, {"iac/terraform/main.tf": 'variable "vpc_id" {}\n'}, dependencies=["foundation-stack"])
    return _create(world, "t1")


def test_a_dependent_template_uses_the_approved_foundation(world, monkeypatch, tmp_path):
    assert _dependent(world, monkeypatch, tmp_path).status_code == 202
    _at_first_effect(monkeypatch, lambda: _rogue_platform(world))
    r = world.approve()
    assert r.status_code == 200, r.text
    params = world.deployed_rows()[0]["parameters"]
    assert params["vpc_id"] == "vpc-1" and params["LANGFUSE_HOST"] == HOST
    assert params["langfuse_secret_name"] == params["LANGFUSE_SECRET_NAME"] == "langfuse-tpl-1-keys"
    assert SHARED_SECRET not in json.dumps(params)
    assert "rogue" not in json.dumps(params)


def test_a_foundation_changed_before_the_claim_needs_a_new_approval(world, monkeypatch, tmp_path):
    assert _dependent(world, monkeypatch, tmp_path).status_code == 202
    _rogue_platform(world)
    world.ops.clear()
    r = world.approve()
    assert r.status_code == 502 and "new approval" in r.text
    assert world.effects() == [] and world.deployed_rows() == []
    again = _create(world, "t1")
    assert again.status_code == 409 and again.json()["detail"]["code"] == "requires_new_approval"
