"""N7: the approver of a gateway deploy sees the image, of a destroy what is lost and where, and
of a guardrail rollout what it applies. Each fact is bound: if it changes, nothing runs.
"""

from __future__ import annotations

import json

import pytest

from secure_alt_deploy_world import ACCOUNT, APPROVER, REQUESTER, policy
from secure_gateway_key_world import HEADERS, change, deploy, deploy_world, record, world  # noqa: F401
from test_secure_approval_review import RAW, _named, _role, _views

from core.rbac import Role
from secure import commands, guardrails, litellm_pin

#: Twelve digits in a row, which must not be taken for an account number.
DIGEST = "sha256:" + "123456789012" + "ab" * 26
REPOSITORY = "ck-secure-litellm-overlay"


@pytest.fixture(autouse=True)
def image(world, released_gateway_image, monkeypatch):  # noqa: F811
    released = [litellm_pin.ReleasedOverlay(REPOSITORY, "v1-ck-test", DIGEST)]
    monkeypatch.setattr(guardrails, "expected_image", lambda *a, **k: released[0])
    return released


def _ask(world, path, key="idem-facts-0001"):  # noqa: F811
    world.policies.policies = [policy(resource_kind="*", action_pattern="*")]
    r = world.http.post(f"/deployments/{path}", headers={**HEADERS, "Idempotency-Key": key})
    assert r.status_code == 202, r.text
    return r.json()["approval_request_id"]


def _review(world, rid):  # noqa: F811
    one, many = _views(world, rid)
    assert one["review"] == many["review"]
    return one["review"]


def _approve(world, rid):  # noqa: F811
    return world.http.post(f"/approval-requests/{rid}/approve", json={}, headers={"x-test-principal": APPROVER})


def _gateway(world):  # noqa: F811
    """The world's gateway, as a record a redeploy accepts."""
    world.deployments.update_item(
        Key={"pk": "DEPLOY#gw-1", "sk": "META"}, UpdateExpression="SET deployment_name = :n, iac_type = :t, aws_region = :r",
        ExpressionAttributeValues={":n": "gateway-1", ":t": "terraform", ":r": "us-east-1"})


IMAGE = {"repository": REPOSITORY, "digest": DIGEST, "source_tag": "v1-ck-test"}


@pytest.mark.parametrize("op", ["create", "llm_gateway"])
def test_a_new_gateway_names_the_image_it_will_run(world, op):  # noqa: F811
    world.policies.policies = [policy()]
    over = {"template_id": "llm-gateway"} if op == "create" else {}
    r = world.post(op, {"project_name": "gw-new"} if op == "create" else {}, **over)
    assert r.status_code == 202, r.text
    review = _review(world, r.json()["approval_request_id"])
    assert review["gateway_image"] == IMAGE and review["warnings"] == [] and "gateway_image" not in review["not_shown"]


def test_a_gateway_redeploy_names_the_image_and_the_deployment(world):  # noqa: F811
    _gateway(world)
    review = _review(world, _ask(world, "gw-1/redeploy"))
    assert review["gateway_image"] == IMAGE
    assert _named(review["target"])["deployment_name"]["value"] == "gateway-1"


@pytest.mark.parametrize("op", ["create", "llm_gateway", "redeploy"])
def test_another_released_image_needs_another_approval(world, image, op):  # noqa: F811
    _gateway(world)
    if op == "redeploy":
        rid = _ask(world, "gw-1/redeploy")
    else:
        world.policies.policies = [policy()]
        r = world.post(op, {"project_name": "gw-new"} if op == "create" else {},
                       **({"template_id": "llm-gateway"} if op == "create" else {}))
        rid = r.json()["approval_request_id"]
    before = world.deployments.scan()["Items"]
    image[0] = image[0]._replace(digest="sha256:" + "cd" * 32)
    _approve(world, rid)
    if op == "llm_gateway":  # its raw master key is never stored, so the requester runs it
        r = world.post(op)
        assert r.status_code == 409, r.text
    assert world.sfn.inputs == [] and world.deployments.scan()["Items"] == before


def test_a_gateway_row_without_an_image_says_so_and_does_not_run(world):  # noqa: F811
    _gateway(world)
    world.policies.policies = [policy(resource_kind="*", action_pattern="*")]
    from api.routes import deployments

    payload = {"op": "redeploy", "deployment_id": "gw-1"}
    intent = commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "application:deploy", "llm-gateway",
                                      deployments._deployment_revision(payload), "idem-old-row-0001", payload=payload)
    review = _review(world, intent.intent_id)
    assert any("does not record what it acts on" in w for w in review["warnings"])
    _approve(world, intent.intent_id)
    assert world.sfn.inputs == []


def _destroy_request(world, **fields):  # noqa: F811
    a = deploy(world, "kyc-eu")
    change(world, a, status="deployed", aws_region="us-west-2", target_account_id=ACCOUNT, **fields)
    world.sfn.inputs.clear()
    return a, _ask(world, f"{a}/destroy")


def test_a_destroy_shows_what_where_and_what_is_lost(world):  # noqa: F811
    a, rid = _destroy_request(world)
    review = _review(world, rid)
    shown = {n: i["value"] for n, i in _named(review["target"]).items()}
    assert shown["deployment_name"] == "kyc-eu" and shown["aws_region"] == "us-west-2" and shown["status"] == "deployed"
    assert shown["template_id"].startswith("foundry-") and shown["use_case_name"] == shown["template_id"][len("foundry-"):]
    assert shown["target_account_id"].endswith(ACCOUNT[-4:]) and ACCOUNT not in json.dumps(review)
    (warning,) = review["warnings"]
    assert "every version of every object" in warning and "cannot be undone" in warning
    assert review["not_shown"] == [] and review["source"]["deployment_id"] == a


def test_a_destroy_of_a_record_that_changed_does_not_run(world):  # noqa: F811
    a, rid = _destroy_request(world)
    change(world, a, deployment_name="something-else")  # the name is on screen, and nothing else reads it
    _approve(world, rid)
    assert world.sfn.inputs == [] and record(world, a)["status"] == "deployed"


def test_an_unchanged_destroy_runs(world):  # noqa: F811
    a, rid = _destroy_request(world)
    r = _approve(world, rid)
    assert r.status_code == 200 and len(world.sfn.inputs) == 1 and record(world, a)["status"] == "destroying", r.text


def test_the_teardown_named_is_the_one_the_build_runs(tmp_path):
    from types import SimpleNamespace

    from models.deployment import Deployment
    from secure import approval_review
    from services import teardown

    def named(template_id):
        d = Deployment(deployment_id="d", deployment_name="d", template_id=template_id, aws_region="us-east-1", iac_type="terraform",
                       status="deployed", created_at="2026-12-24T00:00:00", updated_at="2026-12-24T00:00:00")
        return teardown.method(d, SimpleNamespace(path=str(tmp_path)))

    assert named("foundry-kyc") == "foundry-stages" and named("t") == "terraform"
    (tmp_path / "destroy.sh").write_text("#")
    assert named("t") == "destroy-script"
    assert set(approval_review._DATA_LOSS) == {"foundry-stages", "terraform", "destroy-script"}
    assert all("every version of every" in w and "cannot be undone" in w for w in approval_review._DATA_LOSS.values())


# --- guardrails -----------------------------------------------------------------------------

BINDING = {"scope": "global", "scope_id": "*", "guardrail_id": "gr1abc", "numeric_version": 3, "mode": "enforce",
           "input_enabled": True, "output_enabled": True, "revision": 4}
ROLLOUT = {"op": "rollout", "integration_id": "litellm-1", "expected_version": 2, "deployment_id": "gw-1", "binding": BINDING,
           "image_repository": REPOSITORY, "image_tag": "v1-ck-test", "image_digest": DIGEST}


def _guardrail(world, payload):  # noqa: F811
    world.policies.policies = [policy(resource_kind="*", action_pattern="*")]
    return commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "guardrail:deploy", "litellm-1", "rev",
                                    "idem-rollout-0001", payload=payload).intent_id


def test_a_guardrail_rollout_is_described(world):  # noqa: F811
    review = _review(world, _guardrail(world, ROLLOUT))
    fields = {n: i["value"] for n, i in _named(review["fields"]).items()}
    assert fields == {"integration_id": "litellm-1", "guardrail_id": "gr1abc", "numeric_version": "3", "mode": "enforce",
                      "scope": "global", "input_enabled": "true", "output_enabled": "true", "revision": "4"}
    assert review["gateway_image"] == IMAGE and review["source"] == {"kind": "existing-deployment", "deployment_id": "gw-1"}
    assert review["not_shown"] == [] and any("redeploys the gateway" in w for w in review["warnings"])


def test_a_binding_and_observe_mode_say_what_they_do_not_do(world):  # noqa: F811
    review = _review(world, _guardrail(world, {"op": "bind", "integration_id": "litellm-1", "expected_version": 2,
                                               "binding": {**BINDING, "mode": "observe"}}))
    text = " ".join(review["warnings"])
    assert "only records" in text and "blocks nothing" in text and review["gateway_image"] == {}


def test_a_rollout_is_redacted_and_names_what_it_leaves_out(world):  # noqa: F811
    review = _review(world, _guardrail(world, {**ROLLOUT, "surprise": "Marble-content", "integration_id": RAW,
                                               "binding": {**BINDING, "extra": "Basalt-content"}, "image_digest": "latest"}))
    text = json.dumps(review)
    assert not any(v in text for v in ("Marble-content", "Basalt-content", RAW)) and review["not_shown"] == ["extra", "surprise"]
    assert any("does not record which gateway image" in w for w in review["warnings"])


@pytest.mark.parametrize("role", [Role.VIEWER, Role.OPERATOR])
def test_only_someone_who_can_vote_sees_these_facts(world, monkeypatch, role):  # noqa: F811
    _, destroy = _destroy_request(world)
    rollout = _guardrail(world, ROLLOUT)
    _role(monkeypatch, role)
    for rid in (destroy, rollout):
        for view in _views(world, rid):
            assert "review" not in view and view["review_requires_role"] == "ADMIN"
            assert not any(v in json.dumps(view) for v in (DIGEST, "us-west-2", "every version"))
