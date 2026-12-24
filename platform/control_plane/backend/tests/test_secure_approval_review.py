"""F5: an approver sees what they approve, built by the server from the bound payload.

Real list and detail routes. The review names the parameters, the commit and where model
calls go. It never carries a credential, never the raw payload, and is only for someone
who could vote on the row.
"""

from __future__ import annotations

import json

import pytest

from secure_alt_deploy_world import ACCOUNT, APPROVER, ENDPOINT, HOST, REQUESTER, policy
from test_secure_alt_deploy_secrets import world  # noqa: F401 - fixture

from core import rbac
from core.rbac import Role
from secure import commands

RAW = "sk-live-Ferret7Granite0009"


def _role(monkeypatch, role):
    monkeypatch.setattr(rbac, "_extract_role", lambda _r: role)


def _views(world, rid):
    """The same row from the list and the detail route."""
    h = {"x-test-principal": APPROVER}
    one = world.http.get(f"/approval-requests/{rid}", headers=h)
    many = world.http.get("/approval-requests/list", headers=h)
    assert one.status_code == many.status_code == 200, (one.text, many.text)
    return one.json(), next(r for r in many.json()["requests"] if r["request_id"] == rid)


def _review(world, r):
    assert r.status_code == 202, r.text
    one, many = _views(world, r.json()["approval_request_id"])
    assert one["review"] == many["review"]
    assert "command_payload" not in one and "command_payload" not in many
    return one["review"]


def _named(items):
    return {i["name"]: i for i in items}


def _no_gateway(world):
    row = world.deployments.get_item(Key={"pk": "DEPLOY#gw-1", "sk": "META"})["Item"]
    world.deployments.put_item(Item={**row, "status": "destroyed", "outputs": {}})


def test_a_gateway_backed_foundry_deploy_is_described(world):  # noqa: F811
    r = world.post("foundry", {"tenant": "visible-marker", "enable_agentcore_observability": True})
    review = _review(world, r)
    assert review["operation"] == "foundry"
    params = _named(review["parameters"])
    assert params["tenant"]["value"] == "visible-marker" and params["enable_agentcore_observability"]["value"] == "true"
    fields = _named(review["fields"])
    assert fields["deployment_name"]["value"] == "kyc-1" and fields["aws_region"]["value"] == "us-east-1"
    assert review["model_access"]["mode"] == "llm-gateway"
    assert review["model_access"]["gateway_deployment_id"] == "gw-1" and review["model_access"]["endpoint"] == ENDPOINT
    assert _named(review["platform"])["langfuse_host"]["value"] == HOST
    row = world.approval_rows()[0]
    assert review["revision"] == row["command_revision"] and review["source"]["kind"] == "platform-files"
    assert review["warnings"] == []


@pytest.mark.parametrize("op", ["foundry", "foundry_git"])
def test_direct_bedrock_is_called_out(world, op):  # noqa: F811
    _no_gateway(world)
    review = _review(world, world.post(op))
    assert review["model_access"]["mode"] == "direct-bedrock"
    assert any("direct" in w.lower() and "Bedrock" in w for w in review["warnings"])


def test_a_git_deploy_names_the_commit(world):  # noqa: F811
    review = _review(world, world.post("foundry_git"))
    assert review["source"] == {"kind": "git-commit", "repository": "r", "branch": "main", "commit": "c0ffee01" * 5}


def test_a_template_and_a_gateway_deploy_are_described(world, monkeypatch, tmp_path, released_gateway_image):  # noqa: F811
    from test_secure_template_secret_inputs import _catalog, _create

    review = _review(world, world.post("llm_gateway", master_key=RAW, enabled_models=["claude-a", "claude-b"]))
    assert review["write_only_inputs"] == ["master_key"] and RAW not in json.dumps(review)
    fields = _named(review["fields"])
    assert fields["enabled_models[1]"]["value"] == "claude-b" and "value" not in fields["master_key"]
    _catalog(monkeypatch, tmp_path, {"iac/terraform/main.tf": 'variable "vpc_id" {}\n'}, dependencies=["foundation-stack"])
    r = _create(world, "t1")
    review = _review(world, r)
    assert review["operation"] == "create" and _named(review["platform"])["vpc_id"]["value"] == "vpc-1"
    assert review["model_access"]["mode"] == "template-defined"


def test_an_existing_deployment_operation_names_its_target(world):  # noqa: F811
    world.policies.policies = [policy(action_pattern="*")]
    r = world.http.post("/deployments/gw-1/destroy",
                        headers={"x-test-principal": REQUESTER, "Idempotency-Key": "idem-del-gw-0001"})
    if r.status_code == 404:  # the world has no template catalog entry for it
        pytest.skip(r.text)
    review = _review(world, r)
    assert review["operation"] == "destroy" and review["source"] == {"kind": "existing-deployment", "deployment_id": "gw-1"}


# --- redaction ------------------------------------------------------------------------------


def _stored(world, payload, **row):
    """A row as stored, whatever wrote it: the review must not trust the payload."""
    intent = commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "application:deploy", "foundry-x", "rev",
                                      "idem-stored-0001", payload=payload)
    if row:
        world.approvals.put_item(Item={**world.approvals.get_item(Key={"request_id": intent.intent_id})["Item"], **row})
    return _views(world, intent.intent_id)


@pytest.mark.parametrize("params", [
    {"api_token": RAW}, {"note": f"use {RAW}"}, {"nested": {"db": {"password": "Ferret7Granite"}}},
    {"list": [{"clientSecret": "Ferret7Granite"}]}, {"json": '{"password": "Ferret7Granite"}'},
    {"url": "https://admin:Ferret7Granite@db.example.com"}, {RAW: "x"},
    {"pem": "-----BEGIN RSA PRIVATE KEY-----\nFerret7Granite"},
])
def test_a_credential_in_the_payload_is_never_shown(world, params):  # noqa: F811
    one, many = _stored(world, {"op": "foundry", "request": {"deployment_name": "d", "parameters": params},
                                "server": {"platform": {"foundation": params, "gateway": None, "references": {}}}})
    for view in (one, many):
        text = json.dumps(view)
        assert "Ferret7Granite" not in text and RAW not in text
        assert view["review"]["parameters"] and view["review"]["platform"]


def test_unlisted_payload_content_is_named_not_shown(world):  # noqa: F811
    one, _ = _stored(world, {"op": "foundry", "request": {"deployment_name": "d", "surprise": "Marble-content", "parameters": {}},
                             "internal": "Basalt-content", "server": {"platform": {"foundation": {}, "gateway": {
                                 "endpoint": ENDPOINT, "deployment_id": "gw-1", "master_key_secret_arn": "arn:Opal-content"}}}})
    text = json.dumps(one)
    assert not any(v in text for v in ("Marble-content", "Basalt-content", "Opal-content"))
    assert "surprise" in one["review"]["not_shown"]


def test_a_reference_is_shown_without_the_account_number(world):  # noqa: F811
    arn = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:team/langfuse-AbCdEf"
    one, _ = _stored(world, {"op": "create", "request": {"template_id": "llm-gateway", "target_account_id": ACCOUNT,
                                                         "parameters": {"langfuse_secret_key_secret_arn": arn}}})
    shown = _named(one["review"]["parameters"])["langfuse_secret_key_secret_arn"]["value"]
    assert "team/langfuse-AbCdEf" in shown and ACCOUNT not in json.dumps(one["review"])
    assert _named(one["review"]["fields"])["target_account_id"]["value"].endswith(ACCOUNT[-4:])


def test_text_cannot_hide_or_reorder_what_is_approved(world):  # noqa: F811
    value = "safe\u202egnp.exe\n\x1b[31m" + "x" * 5000 + "TAIL"
    one, _ = _stored(world, {"op": "foundry", "request": {"parameters": {"note": value, **{f"p{i}": i for i in range(400)}}}})
    review = one["review"]
    note = _named(review["parameters"])["note"]
    assert note["value"].isprintable() and note["truncated"] is True and len(note["value"]) < 2000
    assert review["omitted"] > 0 and len(review["parameters"]) <= 200
    assert any("not shown" in w for w in review["warnings"])


@pytest.mark.parametrize("raw", ["{not json", "[]", '"text"', '{"op": 7, "request": []}', '{"op": "foundry", "server": 3}'])
def test_an_unreadable_payload_is_reported_and_does_not_break_the_queue(world, raw):  # noqa: F811
    one, many = _stored(world, {"op": "foundry", "request": {}}, command_payload=raw)
    for view in (one, many):
        assert view["review"]["warnings"] and view["request_id"]


def test_an_old_row_without_routing_says_so(world):  # noqa: F811
    one, _ = _stored(world, {"op": "foundry", "request": {"parameters": {}},
                             "server": {"platform": {"foundation": {}, "gateway": None, "references": {}}}})
    assert one["review"]["model_access"]["mode"] == "not-recorded" and one["review"]["warnings"]


def test_an_app_factory_row_says_it_cannot_run(world):  # noqa: F811
    one, _ = _stored(world, {"op": "app_factory", "request": {"submission_id": "s-1"}})
    assert any("App Factory deployment is turned off" in w for w in one["review"]["warnings"])


def test_another_kind_of_command_does_not_get_a_deploy_review(world):  # noqa: F811
    world.policies.policies = [policy(resource_kind="*", action_pattern="*")]
    intent = commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "guardrail:update", "g-1", "rev",
                                      "idem-guardrail-0001", payload={"op": "update", "definition": "Marble-content"})
    one, many = _views(world, intent.intent_id)
    assert "review" not in one and "review" not in many and "Marble-content" not in json.dumps([one, many])


# --- who sees it ----------------------------------------------------------------------------


@pytest.mark.parametrize("role", [Role.VIEWER, Role.OPERATOR])
def test_someone_who_cannot_vote_sees_the_row_but_not_the_review(world, monkeypatch, role):  # noqa: F811
    r = world.post("foundry", {"tenant": "visible-marker"})
    _role(monkeypatch, role)
    for view in _views(world, r.json()["approval_request_id"]):
        assert "review" not in view and view["review_requires_role"] == "ADMIN"
        assert view["resource_label"] == "kyc-1"  # browsing the queue still works
        assert "visible-marker" not in json.dumps(view) and ENDPOINT not in json.dumps(view)


def test_a_policy_that_accepts_operator_votes_still_needs_the_route_role(world, monkeypatch):  # noqa: F811
    """The vote routes require ADMIN whatever the row says, so the review does too."""
    world.policies.policies = [policy(required_role="OPERATOR")]
    r = world.post("foundry", {"tenant": "visible-marker"})
    _role(monkeypatch, Role.OPERATOR)
    one, _ = _views(world, r.json()["approval_request_id"])
    assert "review" not in one
    _role(monkeypatch, Role.ADMIN)
    one, _ = _views(world, r.json()["approval_request_id"])
    assert one["review"]["operation"] == "foundry"
