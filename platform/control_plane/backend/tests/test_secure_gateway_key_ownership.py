"""F4: one deployment, one gateway key, one owner.

The key's secret is named by a hash of the full identity and tagged with it. Reuse and
revocation both prove the owner, the purpose and the gateway first. A key that cannot be
proven is left alone: not reused, not revoked, not overwritten, not deleted.
"""

from __future__ import annotations

import json

import pytest

from secure_alt_deploy_world import ENDPOINT, FRAMEWORK, MASTER, REGION, REQUESTER, UC
from secure_gateway_key_world import (change, confirm_teardown, deploy_world, key_row, keys, record, sm, sweep,  # noqa: F401
                                      world)
import secure_gateway_key_world as gk

OPS = ("foundry", "foundry_git")
OTHER = "https://gateway-two.example.com"
LEGACY_NAME = f"llm-gateway-foundry-{UC}-langchain_langgr-kyc_bank"


def deploy(world, name, op="foundry", **over):
    return record(world, gk.deploy(world, name, op, **over))


def update(world, row, **fields):
    world.deployments.put_item(Item={**row, **fields})


def start_destroy(world, row):
    change(world, row["deployment_id"], status="deployed")
    r = world.http.post(f"/deployments/{row['deployment_id']}/destroy",
                        headers={"x-test-principal": REQUESTER, "Idempotency-Key": f"idem-del-{row['deployment_id']}"[:60]})
    assert r.status_code in (200, 202), r.text
    if r.status_code == 202:
        a = world.approve(r.json()["approval_request_id"])
        assert a.status_code == 200, a.text
    assert world.sfn.inputs[-1]["action"] == "destroy"


def destroy(world, row):
    """The real destroy, then the schedule; the key goes only after the confirmed teardown."""
    calls, held = len(world.lite.calls), sorted(keys())
    start_destroy(world, row)
    sweep()
    # A teardown that has only started, and may still fail, leaves the key alone.
    assert len(world.lite.calls) == calls and sorted(keys()) == held
    confirm_teardown(world, row["deployment_id"])
    sweep(), sweep()
    return record(world, row["deployment_id"])


def assert_kept_once(row):
    notes = [h for h in row["status_history"] if "gateway key was not revoked" in str(h.get("message"))]
    assert [h["status"] for h in notes] == ["destroyed"]


def secret_arn(row):
    return row["parameters"]["LLM_GATEWAY_API_KEY_SECRET_ARN"]


def deleted(world):
    return world.lite.deleted


def note(row):
    return " ".join(str(h.get("message")) for h in row["status_history"])


@pytest.mark.parametrize("second", ["team-b", "team-a"], ids=["other-name", "same-name"])
@pytest.mark.parametrize("op", OPS)
def test_each_deployment_of_a_use_case_gets_its_own_key(world, op, second):
    a = deploy(world, "team-a", op)
    change(world, a["deployment_id"], status="failed")  # one Terraform state: only one of them is live
    b = deploy(world, second, op)
    assert secret_arn(a) != secret_arn(b) and len(keys()) == 2
    values = {v["key"] for v, _ in keys().values()}
    assert len(values) == 2 and len(world.lite.calls) == 2
    assert {t["deployment_id"] for _, t in keys().values()} == {a["deployment_id"], b["deployment_id"]}
    for value, tags in keys().values():
        assert value["deployment_id"] == tags["deployment_id"]
        assert tags["purpose"] == "foundry-virtual-key" and tags["gateway_deployment_id"] == "gw-1"
        assert tags["gateway_endpoint"] == value["gateway_endpoint"] == ENDPOINT


@pytest.mark.parametrize("second", ["team-b", "team-a"], ids=["other-name", "same-name"])
def test_destroying_one_deployment_leaves_the_others_key(world, second):
    a = deploy(world, "team-a")
    update(world, a, status="failed")  # both share one Terraform state: only a lone live one is destroyed
    b = deploy(world, second)
    mine = next(v["key"] for v, t in keys().values() if t["deployment_id"] == b["deployment_id"])
    destroy(world, b)
    assert [t["deployment_id"] for _, t in keys().values()] == [a["deployment_id"]]
    assert deleted(world) == [(f"{ENDPOINT}/key/delete", [mine])]


def _replace_gateway(world, status="destroyed"):
    old = world.deployments.get_item(Key={"pk": "DEPLOY#gw-1", "sk": "META"})["Item"]
    update(world, old, status=status, **({"outputs": {}} if status != "deployed" else {}))
    master = world.seed_secret("ck-gw-master-2", {"master_key": "sk-master-two-Opal0005"})
    world.seed_deployment("llm-gateway", {"gateway_endpoint": OTHER, "master_key_secret_arn": master}, "gw-2",
                          created_at="2026-12-20T00:00:00")


def test_a_replaced_gateway_issues_its_own_key(world):
    a = deploy(world, "team-a")
    _replace_gateway(world)
    b = deploy(world, "team-a")
    assert secret_arn(a) != secret_arn(b)
    assert world.sfn.inputs[-1]["parameters"]["LLM_GATEWAY_BASE_URL"] == OTHER
    assert world.lite.calls[-1][1] == f"{OTHER}/key/generate"


def test_a_key_of_a_destroyed_gateway_is_never_sent_to_its_replacement(world):
    a = deploy(world, "team-a")
    _replace_gateway(world)
    destroy(world, a)
    assert deleted(world) == [] and keys() == {}  # the key died with its gateway; the secret is removed


@pytest.mark.parametrize("state", [
    {"status": "pending", "outputs": {}}, {"status": "failed", "outputs": {}},
    {"outputs": {"gateway_endpoint": OTHER, "master_key_secret_arn": "arn:x"}},
], ids=["pending", "failed", "moved"])
def test_a_key_whose_gateway_cannot_revoke_it_is_kept_and_reported(world, state):
    a = deploy(world, "team-a")
    row = world.deployments.get_item(Key={"pk": "DEPLOY#gw-1", "sk": "META"})["Item"]
    update(world, row, **state)
    after = destroy(world, a)
    assert deleted(world) == [] and len(keys()) == 1
    assert "not revoked yet" in note(after)


def test_a_refused_revocation_keeps_the_secret(world):
    """Without the secret nobody could revoke the still-spendable key later."""
    a = deploy(world, "team-a")
    world.lite.fault("/key/delete", 500)
    after = destroy(world, a)
    assert len(deleted(world)) == 1 and len(keys()) == 1
    assert "not revoked yet" in note(after)


def _legacy(world, name="team-a", **tags):
    """A deployment and the shared key it got before keys had one owner."""
    arn = world.seed_secret(LEGACY_NAME, {"key": "sk-legacy-shared-0001", "gateway_endpoint": ENDPOINT}, {
        "managed_by": "ava-llm-gateway-provisioning", "use_case": UC, "framework": FRAMEWORK,
        "deployment_id": f"{UC}-{FRAMEWORK}-{name}", **tags})
    return arn


def test_a_legacy_shared_key_is_never_adopted(world):
    arn = _legacy(world)
    a = deploy(world, "team-a")
    assert secret_arn(a) != arn and len(world.lite.calls) == 1
    assert keys()[LEGACY_NAME][0]["key"] == "sk-legacy-shared-0001"


@pytest.mark.parametrize("owner", ["team-a", "team-b"])
def test_destroying_a_legacy_deployment_leaves_the_shared_key(world, owner):
    """Even the tagged owner: other deployments may be running on the same key."""
    a = deploy(world, "team-a")
    arn = _legacy(world, owner)
    update(world, a, parameters={**a["parameters"], "LLM_GATEWAY_API_KEY_SECRET_ARN": arn})
    world.deployments.delete_item(Key={"pk": a["pk"], "sk": "GWKEY"})  # issued before key rows existed
    after = destroy(world, a)
    assert deleted(world) == [] and LEGACY_NAME in keys()
    assert_kept_once(after)
    assert "sk-legacy" not in json.dumps(after, default=str)


def test_a_record_pointing_at_another_deployments_key_cannot_revoke_it(world):
    a = deploy(world, "team-a")
    update(world, a, status="failed")
    b = deploy(world, "team-b")
    update(world, b, parameters={**b["parameters"], "LLM_GATEWAY_API_KEY_SECRET_ARN": secret_arn(a)})
    after = destroy(world, b)
    assert deleted(world) == [] and len(keys()) == 2
    assert_kept_once(after)


@pytest.mark.parametrize("tag", ["managed_by", "purpose", "use_case", "framework", "deployment_id",
                                 "gateway_deployment_id", "gateway_endpoint"])
def test_a_key_with_one_wrong_tag_is_not_revoked(world, tag):
    a = deploy(world, "team-a")
    sm().tag_resource(SecretId=secret_arn(a), Tags=[{"Key": tag, "Value": "someone-elses"}])
    destroy(world, a)
    assert deleted(world) == [] and len(keys()) == 1


def test_a_deployment_without_a_gateway_key_revokes_nothing(world):
    gateway = world.deployments.get_item(Key={"pk": "DEPLOY#gw-1", "sk": "META"})["Item"]
    update(world, gateway, status="destroyed")
    a = deploy(world, "team-a")
    after = destroy(world, a)
    assert world.lite.calls == [] and key_row(world, a["deployment_id"]) is None and "gateway key" not in note(after)


def test_a_record_that_lost_its_reference_still_gives_its_own_key_back(world):
    a = deploy(world, "team-a")
    update(world, a, parameters={k: v for k, v in a["parameters"].items() if not k.startswith("LLM_GATEWAY")})
    destroy(world, a)
    assert len(deleted(world)) == 1 and keys() == {}


# --- composed with teardown: only after `destroyed`, once ----------------------------------


def test_a_teardown_of_state_a_live_deployment_shares_is_refused_and_keeps_both_keys(world):
    a = deploy(world, "team-a")
    update(world, a, status="failed")
    b = deploy(world, "team-b")
    update(world, b, status="deployed")
    change(world, a["deployment_id"], status="deployed")  # records from before only one could be live
    r = world.http.post(f"/deployments/{b['deployment_id']}/destroy",
                        headers={"x-test-principal": REQUESTER, "Idempotency-Key": "idem-del-shared-1"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "destroy_shared_state", r.text
    sweep()
    assert deleted(world) == [] and len(keys()) == 2


# --- the service itself: reuse of an existing secret --------------------------------------


@pytest.fixture
def service(world, monkeypatch):
    from secure import deploy_admission
    from services.llm_gateway_provisioning import LLMGatewayProvisioningService

    monkeypatch.setattr(deploy_admission, "require", lambda *a, **k: None)
    gateway = LLMGatewayProvisioningService(region=REGION, deployments_table_name="deployments").read_active_gateway()
    return LLMGatewayProvisioningService(region=REGION, deployments_table_name="deployments", approved_gateway=gateway)


ME = {"use_case_name": UC, "framework": FRAMEWORK, "deployment_id": "dep-0001"}


def test_the_owner_reuses_its_key(world, service):
    first = service.provision_virtual_key(**ME)
    assert service.provision_virtual_key(**ME) == first and len(world.lite.calls) == 1


@pytest.mark.parametrize("tag", ["managed_by", "purpose", "use_case", "framework", "deployment_id",
                                 "gateway_deployment_id", "gateway_endpoint"])
def test_a_key_with_one_wrong_tag_is_not_reused_or_overwritten(world, service, tag):
    from services.llm_gateway_provisioning import KeyOwnershipError

    first = service.provision_virtual_key(**ME)
    before = sm().get_secret_value(SecretId=first["virtual_key_secret_arn"])["SecretString"]
    sm().tag_resource(SecretId=first["virtual_key_secret_arn"], Tags=[{"Key": tag, "Value": "someone-elses"}])
    with pytest.raises(KeyOwnershipError):
        service.provision_virtual_key(**ME)
    assert sm().get_secret_value(SecretId=first["virtual_key_secret_arn"])["SecretString"] == before
    assert len(world.lite.calls) == 1


@pytest.mark.parametrize("change", [{"deployment_id": "dep-0002"}, {"gateway_endpoint": OTHER}, {"key": ""}])
def test_a_stored_document_that_disagrees_is_not_reused(world, service, change):
    from services.llm_gateway_provisioning import KeyOwnershipError

    arn = service.provision_virtual_key(**ME)["virtual_key_secret_arn"]
    doc = json.loads(sm().get_secret_value(SecretId=arn)["SecretString"])
    sm().put_secret_value(SecretId=arn, SecretString=json.dumps({**doc, **change}))
    with pytest.raises(KeyOwnershipError):
        service.provision_virtual_key(**ME)
    assert len(world.lite.calls) == 1


def test_unreadable_metadata_is_not_an_absent_key(world, service, monkeypatch):
    from services.llm_gateway_provisioning import KeyOwnershipError

    monkeypatch.setattr(service._sm, "describe_secret", lambda **kw: (_ for _ in ()).throw(TimeoutError()))
    with pytest.raises(KeyOwnershipError):
        service.provision_virtual_key(**ME)
    assert world.lite.calls == []


def test_a_key_that_could_not_be_stored_is_revoked_not_left_spendable(world, service, monkeypatch):
    monkeypatch.setattr(service._sm, "create_secret", lambda **kw: (_ for _ in ()).throw(TimeoutError()))
    assert service.provision_virtual_key(**ME) is None
    assert deleted(world) == [(f"{ENDPOINT}/key/delete", ["sk-virtual-0001"])] and keys() == {}


def test_a_failure_that_cannot_be_reached_from_the_gateway_leaves_a_row_to_finish_it(world, service, monkeypatch):
    monkeypatch.setattr(service._sm, "create_secret", lambda **kw: (_ for _ in ()).throw(TimeoutError()))
    world.lite.fault("/key/delete", 500)
    assert service.provision_virtual_key(**ME) is None
    assert len(world.lite.keys) == 1 and key_row(world, ME["deployment_id"])["key_state"] == "held"
    world.clock.advance(hours=2)
    assert sweep()[1]["keys"] == {"revoked": 1} and world.lite.keys == {}


def test_a_deploy_whose_record_cannot_be_created_revokes_its_key(world, monkeypatch):
    from services.deployment_service import DeploymentService

    monkeypatch.setattr(DeploymentService, "create_deployment", lambda *a, **k: (_ for _ in ()).throw(TimeoutError("ddb")))
    r = world.post("foundry", key="idem-orphan-0001")
    assert r.status_code >= 500 and world.deployed_rows() == []
    assert len(deleted(world)) == 1 and keys() == {}


def test_the_name_is_unique_for_the_whole_identity():
    from services.llm_gateway_provisioning import virtual_key_secret_name as name

    base = ("kyc", "strands", "d" * 60 + "1", "gw-1")
    variants = {name(*base), name("kyc", "strands", "d" * 60 + "2", "gw-1"), name("kyc", "strands", base[2], "gw-2"),
                name("kyc", "langgraph", base[2], "gw-1"), name("k" * 40 + "1", "strands", base[2], "gw-1"),
                name("k" * 40 + "2", "strands", base[2], "gw-1"), name("a/b", "strands", base[2], "gw-1"),
                name("a-b", "strands", base[2], "gw-1")}
    assert len(variants) == 8
    assert all(n.startswith("llm-gateway-foundry-") and len(n) < 128 for n in variants)  # the IAM prefix


@pytest.mark.parametrize("op", OPS)
def test_a_requester_cannot_supply_a_key(world, op):
    a = deploy(world, "team-a")
    world.ops.clear()
    starts = len(world.sfn.inputs)
    r = world.post(op, {"LLM_GATEWAY_API_KEY_SECRET_ARN": secret_arn(a)}, key="idem-supplied-key-1")
    assert r.status_code == 400 and len(world.sfn.inputs) == starts
    assert MASTER not in r.text
