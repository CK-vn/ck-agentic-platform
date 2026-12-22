"""Secure T08: guardrail authoring tools act on REAL resources, or say they cannot.

Offline CONTRACT tests. `FakeBedrock` validates every call against the real botocore
service model and stores what was written, so these prove the control plane builds correct
requests and refuses lossy or unvalidated ones. They are NOT live vendor verification;
the live canary against a real account is pending review.

What each group pins:
  * full replacement   UpdateGuardrail drops anything it is not resent. kmsKeyId,
                       crossRegionConfig, automatedReasoningPolicyConfig and the members
                       the template model does not carry must survive an update.
  * import             invalid input writes nothing; approval is bound to the target state;
                       a round trip export -> import keeps the semantic configuration.
  * history / compare  versions and snapshots come from AWS, with no invented authors.
  * topics / grounding ApplyGuardrail gets the right source/qualifiers; precision/recall
                       exist only for labeled datasets; temporary drafts are always cleaned.
  * Automated Reasoning capability is probed; create/build go through the approval gate.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_gate_fakes import install_gate, policy
from secure_guardrail_fakes import (
    ACCOUNT, REGION, FakeBedrock, FakeRuntime, FakeTable, client_error, config_to_output,
)

import api.routes.guardrails as route
from core import aws_clients, rbac
from models.guardrail import (
    ContentFilterConfig, ContextualGroundingConfig, DeniedTopic, FilterStrength, FilterType,
    GuardrailStatus, GuardrailTemplate, GuardrailTemplateUpdate, PiiAction, PiiEntityConfig,
    PiiEntityType, SensitiveRegexConfig, WordFilterConfig,
)
from secure import commands
from services.guardrail_service import GuardrailService

AR_ARN = f"arn:aws:bedrock:{REGION}:{ACCOUNT}:automated-reasoning-policy/abcdef000001"
KMS = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/11111111-2222-3333-4444-555555555555"

RICH = {
    "name": "fsi-guard",
    "description": "managed in AWS",
    "blockedInputMessaging": "blocked in",
    "blockedOutputsMessaging": "blocked out",
    "topicPolicyConfig": {
        "topicsConfig": [{"name": "Insider", "definition": "mnpi", "examples": ["tip"], "type": "DENY",
                          "inputAction": "BLOCK", "outputAction": "NONE", "inputEnabled": True, "outputEnabled": False}],
        "tierConfig": {"tierName": "STANDARD"},
    },
    "contentPolicyConfig": {
        "filtersConfig": [{"type": "HATE", "inputStrength": "HIGH", "outputStrength": "HIGH",
                           "inputAction": "BLOCK", "outputAction": "NONE", "inputEnabled": True, "outputEnabled": True}],
        "tierConfig": {"tierName": "CLASSIC"},
    },
    "wordPolicyConfig": {"wordsConfig": [{"text": "badword", "inputAction": "BLOCK", "outputAction": "BLOCK",
                                          "inputEnabled": True, "outputEnabled": True}]},
    "sensitiveInformationPolicyConfig": {
        "piiEntitiesConfig": [{"type": "EMAIL", "action": "ANONYMIZE", "inputAction": "ANONYMIZE",
                               "outputAction": "NONE", "inputEnabled": True, "outputEnabled": False}],
        "regexesConfig": [{"name": "acct", "pattern": "\\d{8}", "action": "BLOCK", "inputAction": "BLOCK",
                           "outputAction": "BLOCK", "inputEnabled": True, "outputEnabled": True}],
    },
    "contextualGroundingPolicyConfig": {"filtersConfig": [
        {"type": "GROUNDING", "threshold": 0.7, "action": "BLOCK", "enabled": True},
        {"type": "RELEVANCE", "threshold": 0.6, "action": "BLOCK", "enabled": True}]},
    "automatedReasoningPolicyConfig": {"policies": [AR_ARN], "confidenceThreshold": 0.8},
    "crossRegionConfig": {"guardrailProfileIdentifier": "us.guardrail.v1:0"},
    "kmsKeyId": KMS,
}

def _past() -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()


def full_template(w, **over):
    """The template row the control plane would hold for RICH (what it models of it)."""
    kw = dict(
        content_filters=[ContentFilterConfig(type=FilterType.HATE, input_strength=FilterStrength.HIGH,
                                             output_strength=FilterStrength.HIGH)],
        denied_topics=[DeniedTopic(name="Insider", definition="mnpi", examples=["tip"])],
        pii_entities=[PiiEntityConfig(type=PiiEntityType.EMAIL, action=PiiAction.ANONYMIZE)],
        sensitive_regexes=[SensitiveRegexConfig(name="acct", pattern="\\d{8}", action=PiiAction.BLOCK)],
        word_filter=WordFilterConfig(enable_profanity=False, blocked_words=["badword"]),
        contextual_grounding=ContextualGroundingConfig(enabled=True, grounding_threshold=0.7, relevance_threshold=0.6),
    )
    kw.update(over)
    return track(w, **kw)
TOKENS = {
    "tok-viewer": {"sub": "v-1", "email": "viewer@example.com", "cognito:groups": []},
    "tok-operator": {"sub": "o-1", "email": "operator@example.com", "cognito:groups": ["operator"]},
    "tok-admin": {"sub": "a-1", "email": "admin@example.com", "cognito:groups": ["admin"]},
}


def _auth(tok, who=None):
    h = {"Authorization": f"Bearer {tok}"}
    h["x-test-principal"] = who or TOKENS[tok]["email"]
    return h


@pytest.fixture
def world(monkeypatch):
    from secure import access

    bedrock, runtime, table = FakeBedrock(), FakeRuntime(), FakeTable()

    def _client(name, region=None, **kw):
        return {"bedrock": bedrock, "bedrock-runtime": runtime, "cloudwatch": object()}[name]

    monkeypatch.setattr(aws_clients, "client", _client)
    monkeypatch.setattr(aws_clients, "resource", lambda name, region=None, **kw: type("R", (), {"Table": lambda s, n: table})())
    GuardrailService._last_sync_time = 10 ** 12  # no auto-sync during tests
    svc = GuardrailService(table_name="t", control_region=REGION, governed_region=REGION, auto_sync=False)
    monkeypatch.setattr(route, "get_service", lambda: svc)

    monkeypatch.setattr(rbac, "_decode_jwt", lambda t: TOKENS[t] if t in TOKENS else (_ for _ in ()).throw(ValueError("bad")))
    monkeypatch.setattr(access, "_decode_jwt", rbac._decode_jwt)
    monkeypatch.setattr(rbac, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(rbac.settings, "COGNITO_USER_POOL_ID", "pool", raising=False)
    gate = install_gate(monkeypatch, [
        policy(policy_id="p-gr-update", resource_kind="guardrail", action_pattern="update", mode="require_approval"),
        policy(policy_id="p-gr-register", resource_kind="guardrail", action_pattern="register", mode="require_approval"),
    ])
    app = FastAPI()
    app.include_router(route.router)
    return type("W", (), dict(bedrock=bedrock, runtime=runtime, table=table, svc=svc, gate=gate,
                              http=TestClient(app)))


def track(w, gid="gr1abc", name="fsi-guard", **kw):
    """A control-plane template row for a guardrail that exists in the fake AWS."""
    t = GuardrailTemplate(name=name, guardrail_id=gid, guardrail_arn=w.bedrock._arn(gid),
                          guardrail_version="DRAFT", status=GuardrailStatus.ACTIVE, **kw)
    w.table.put_item(Item=w.svc._to_item(t))
    return t


def approve_and_dispatch(w, intent_id, approver="admin@example.com"):
    commands.cast_vote(commands.Actor(approver, rbac.Role.ADMIN), intent_id, "approved")
    return commands.dispatch(intent_id)


# ───────────────────────── full replacement keeps everything ─────────────────────────


def test_update_resends_kms_cross_region_reasoning_and_unmodeled_members(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc", versions=["1"])
    t = full_template(w)
    out = w.svc.update_template(t.template_id, GuardrailTemplateUpdate(description="edited in CK"))
    assert out.status == GuardrailStatus.ACTIVE, out.status_history[-1].message
    (_, sent), = [c for c in w.bedrock.calls if c[0] == "update_guardrail"]
    assert sent["kmsKeyId"] == KMS
    assert sent["crossRegionConfig"] == {"guardrailProfileIdentifier": "us.guardrail.v1:0"}
    assert sent["automatedReasoningPolicyConfig"] == RICH["automatedReasoningPolicyConfig"]
    assert sent["contentPolicyConfig"]["tierConfig"] == {"tierName": "CLASSIC"}
    hate = sent["contentPolicyConfig"]["filtersConfig"][0]
    assert hate["inputAction"] == "BLOCK" and hate["outputAction"] == "NONE" and hate["outputEnabled"] is True
    assert sent["description"] == "edited in CK"
    assert sent["blockedInputMessaging"] == "blocked in"        # the operator's own wording survives
    after = w.bedrock.guardrails["gr1abc"]["DRAFT"]
    assert after["kmsKeyArn"] == KMS and after["crossRegionDetails"]["guardrailProfileId"] == "us.guardrail.v1:0"
    assert after["automatedReasoningPolicy"]["policies"] == [AR_ARN]
    # Policy blocks the template model does not carry at all come through untouched.
    assert sent["topicPolicyConfig"] == RICH["topicPolicyConfig"]
    assert sent["wordPolicyConfig"]["wordsConfig"][0]["text"] == "badword"


def test_update_keeps_the_aws_name_unless_the_request_renames(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc")
    t = full_template(w)
    w.svc.update_template(t.template_id, GuardrailTemplateUpdate(description="x"))
    assert [c for c in w.bedrock.calls if c[0] == "update_guardrail"][-1][1]["name"] == "fsi-guard"
    w.svc.update_template(t.template_id, GuardrailTemplateUpdate(name="renamed"))
    assert [c for c in w.bedrock.calls if c[0] == "update_guardrail"][-1][1]["name"].endswith("-renamed")


def test_update_refuses_and_writes_nothing_when_the_current_draft_cannot_be_read(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc")
    t = full_template(w)
    w.bedrock.fail["get_guardrail"] = client_error("AccessDeniedException", "GetGuardrail")
    out = w.svc.update_template(t.template_id, GuardrailTemplateUpdate(description="x"))
    assert out.status == GuardrailStatus.FAILED
    assert [c for c in w.bedrock.calls if c[0] == "update_guardrail"] == []


def test_update_refuses_when_aws_holds_settings_the_template_does_not_know(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc")
    t = full_template(w, sensitive_regexes=[])           # the regex was added in the console
    out = w.svc.update_template(t.template_id, GuardrailTemplateUpdate(description="x"))
    assert out.status == GuardrailStatus.FAILED and "regex:acct" in out.status_history[-1].message
    assert [c for c in w.bedrock.calls if c[0] == "update_guardrail"] == []
    # ...and syncing the template from AWS is the remedy, after which the update goes through.
    w.svc.sync_template_from_aws(t.template_id)
    out = w.svc.update_template(t.template_id, GuardrailTemplateUpdate(description="x"))
    assert out.status == GuardrailStatus.ACTIVE
    sent = [c for c in w.bedrock.calls if c[0] == "update_guardrail"][0][1]
    assert sent["sensitiveInformationPolicyConfig"]["regexesConfig"][0]["name"] == "acct"


def test_update_refuses_settings_the_template_model_cannot_represent(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc")
    w.bedrock.guardrails["gr1abc"]["DRAFT"]["contentPolicy"]["filters"].append(
        {"type": "NEWTYPE", "inputStrength": "LOW", "outputStrength": "LOW"})
    t = full_template(w)
    out = w.svc.update_template(t.template_id, GuardrailTemplateUpdate(description="x"))
    assert out.status == GuardrailStatus.FAILED and "NEWTYPE" in out.status_history[-1].message


def test_update_refuses_a_guardrail_it_cannot_round_trip(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc")
    w.bedrock.guardrails["gr1abc"]["DRAFT"]["someFuturePolicy"] = {"x": 1}
    t = full_template(w)
    out = w.svc.update_template(t.template_id, GuardrailTemplateUpdate(description="x"))
    assert out.status == GuardrailStatus.FAILED
    assert "someFuturePolicy" in out.status_history[-1].message
    assert [c for c in w.bedrock.calls if c[0] == "update_guardrail"] == []


def test_every_getguardrail_member_is_classified():
    """A botocore bump that adds a GetGuardrail member fails here, not as a silent drop."""
    from secure import guardrail_tools as gt
    import boto3

    out = boto3.client("bedrock", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="x") \
        .meta.service_model.operation_model("GetGuardrail").output_shape.members
    unknown = set(out) - gt.KNOWN_GET_MEMBERS
    assert not unknown, f"classify these GetGuardrail members in secure/guardrail_tools.py: {sorted(unknown)}"
    update_in = boto3.client("bedrock", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="x") \
        .meta.service_model.operation_model("CreateGuardrail").input_shape.members
    params, _ = gt.update_params_from_get(config_to_output(RICH))
    assert set(params) <= set(update_in), set(params) - set(update_in)


def test_get_output_items_convert_to_config_items_without_loss():
    """The conversion is a rename and nothing else: for every policy block, every member of
    the GetGuardrail output item exists on the matching *Config input item. Verified here
    against the installed botocore model rather than assumed."""
    import boto3
    from secure import guardrail_tools as gt

    m = boto3.client("bedrock", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="x").meta.service_model
    out = m.operation_model("GetGuardrail").output_shape.members
    inp = m.operation_model("CreateGuardrail").input_shape.members
    checked = 0
    for out_key, cfg_key in gt.POLICY_BLOCKS:
        for member, shape in out[out_key].members.items():
            cfg_member = gt.MEMBER_RENAMES.get(member, member)
            assert cfg_member in inp[cfg_key].members, (out_key, member)
            a, b = shape, inp[cfg_key].members[cfg_member]
            if a.type_name == "list":
                a, b = a.member, b.member
            if a.type_name == "structure":
                assert set(a.members) <= set(b.members), (out_key, member, set(a.members) - set(b.members))
                checked += 1
    assert checked >= 8


def test_idempotency_token_matches_the_aws_pattern():
    import re
    from services.guardrail_tools_service import idempotency_token

    pat = re.compile("[a-zA-Z0-9]([-a-zA-Z0-9]{0,254}[a-zA-Z0-9])?")
    for seed in ("cmd-" + "a" * 32, "cmd-abc", "weird:/seed with spaces"):
        assert pat.fullmatch(idempotency_token(seed)) and pat.fullmatch(idempotency_token(seed, "snap"))


# ───────────────────────── import / export ─────────────────────────


def _export(w, version="DRAFT"):
    r = w.http.get(f"/guardrails/{w.tid}/versions/{version}/export", headers=_auth("tok-operator"))
    assert r.status_code == 200, r.text
    return r


@pytest.fixture
def rich(world):
    w = world
    w.bedrock.seed(RICH, "gr1abc", versions=["1", "2"])
    w.bedrock.guardrails["gr1abc"]["1"]["description"] = "version one"
    w.bedrock.guardrails["gr1abc"]["2"]["blockedInputMessaging"] = "version two says no"
    w.tid = track(w).template_id
    return w


def test_export_is_the_selected_id_and_version(rich):
    w = rich
    r = _export(w, "1")
    assert "attachment" in r.headers["content-disposition"]
    assert "gr1abc" in r.headers["content-disposition"] and "v1" in r.headers["content-disposition"]
    env = r.json()
    assert env["source"]["guardrail_id"] == "gr1abc" and env["source"]["version"] == "1"
    assert env["config"]["description"] == "version one"
    assert _export(w, "2").json()["config"]["blockedInputMessaging"] == "version two says no"
    assert ("get_guardrail", {"guardrailIdentifier": "gr1abc", "guardrailVersion": "1"}) in w.bedrock.calls


def test_viewer_sees_masked_snapshots_and_cannot_export_the_real_references(rich):
    w = rich
    assert w.http.get(f"/guardrails/{w.tid}/versions/DRAFT/export", headers=_auth("tok-viewer")).status_code == 403
    snap = w.http.get(f"/guardrails/{w.tid}/versions/DRAFT", headers=_auth("tok-viewer")).text
    cmp_ = w.http.get(f"/guardrails/{w.tid}/compare?left=1&right=DRAFT", headers=_auth("tok-viewer")).text
    assert ACCOUNT not in snap and ACCOUNT not in cmp_ and "************" in snap
    # The operator's export keeps the real KMS key so the import is faithful.
    assert _export(w).json()["config"]["kmsKeyId"] == KMS


def test_export_of_a_missing_version_is_404_and_invents_nothing(rich):
    r = rich.http.get(f"/guardrails/{rich.tid}/versions/9/export", headers=_auth("tok-operator"))
    assert r.status_code == 404
    assert "config" not in r.text


def test_round_trip_export_import_keeps_the_semantic_configuration(rich):
    w = rich
    env = _export(w).json()
    body = {"envelope": env, "mode": "create", "name": "fsi-guard-copy"}
    v = w.http.post("/guardrails/import/validate", json=body, headers=_auth("tok-operator"))
    assert v.status_code == 200 and v.json()["valid"] is True, v.text
    assert w.bedrock.writes() == []                       # validation is a dry run
    r = w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "import-roundtrip-1"})
    assert r.status_code == 202, r.text                   # approval required, nothing written yet
    assert w.bedrock.writes() == []
    result = approve_and_dispatch(w, r.json()["approval_request_id"])
    new_id = result["guardrail_id"]
    assert new_id != "gr1abc"
    created = [c for c in w.bedrock.calls if c[0] == "create_guardrail"]
    assert len(created) == 1 and created[0][1]["clientRequestToken"]
    # Semantic equality: every member of the source survives (name differs by design).
    a = copy.deepcopy(w.bedrock.guardrails["gr1abc"]["DRAFT"])
    b = copy.deepcopy(w.bedrock.guardrails[new_id]["DRAFT"])
    for x in (a, b):
        for k in ("guardrailId", "guardrailArn", "createdAt", "updatedAt", "status", "version", "name", "tags"):
            x.pop(k, None)
    assert a == b
    assert w.bedrock.guardrails[new_id]["DRAFT"]["name"] == "fsi-guard-copy"
    # The new resource is persisted in the control plane as a real, tracked guardrail.
    rows = [i for i in w.table.items.values() if i["pk"].startswith("GUARDRAIL#")]
    assert any(i["guardrail_id"] == new_id and i["status"] == "active" for i in rows)


@pytest.mark.parametrize("mutate,why", [
    (lambda e: e.update(schema="other/v9"), "schema"),
    (lambda e: e["config"].update(bogusPolicyConfig={"x": 1}), "unknown member"),
    (lambda e: e["config"]["contentPolicyConfig"]["filtersConfig"][0].update(inputStrength="EXTREME"), "enum"),
    (lambda e: e["config"].update(name="has spaces!"), "name pattern"),
    (lambda e: e["config"].pop("blockedInputMessaging"), "required"),
    (lambda e: e["config"].update(description="tampered after export"), "digest"),
    (lambda e: e["config"]["contextualGroundingPolicyConfig"]["filtersConfig"][0].update(threshold=1.5), "range"),
    (lambda e: e.pop("config"), "no config"),
    (lambda e: e["config"].update(guardrailIdentifier="other"), "target override"),
])
def test_invalid_import_is_rejected_by_validate_and_apply_and_writes_nothing(rich, mutate, why):
    w = rich
    env = _export(w).json()
    mutate(env)
    body = {"envelope": env, "mode": "create", "name": "x-copy"}
    v = w.http.post("/guardrails/import/validate", json=body, headers=_auth("tok-operator"))
    assert v.status_code == 200 and v.json()["valid"] is False and v.json()["errors"], (why, v.text)
    r = w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "import-invalid-1"})
    assert r.status_code == 400, (why, r.status_code, r.text)
    assert w.bedrock.writes() == [] and not w.gate.table.rows, why


def test_import_apply_requires_operator_and_an_idempotency_key(rich):
    w = rich
    body = {"envelope": _export(w).json(), "mode": "create", "name": "x-copy"}
    assert w.http.post("/guardrails/import/validate", json=body, headers=_auth("tok-viewer")).status_code == 403
    assert w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-viewer"), "Idempotency-Key": "import-viewer-1"}).status_code == 403
    assert w.http.post("/guardrails/import/apply", json=body, headers=_auth("tok-operator")).status_code == 400
    assert w.bedrock.writes() == [] and not w.gate.table.rows


def test_replace_import_is_bound_to_the_target_state_it_was_approved_against(rich):
    w = rich
    env = _export(w, "2").json()
    body = {"envelope": env, "mode": "replace", "template_id": w.tid}
    v = w.http.post("/guardrails/import/validate", json=body, headers=_auth("tok-operator")).json()
    assert v["valid"] and v["changes"], "dry-run must show what would change"
    assert v["target"]["draft_digest"]
    r = w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "import-replace-1"})
    assert r.status_code == 202
    # Someone edits the DRAFT between approval request and execution.
    w.bedrock.guardrails["gr1abc"]["DRAFT"]["description"] = "edited behind our back"
    with pytest.raises(commands.RevisionMismatch):
        approve_and_dispatch(w, r.json()["approval_request_id"])
    assert w.bedrock.writes() == []


def test_replace_import_snapshots_the_old_draft_then_resends_every_member(rich):
    w = rich
    env = _export(w, "2").json()
    body = {"envelope": env, "mode": "replace", "template_id": w.tid}
    r = w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "import-replace-2"})
    result = approve_and_dispatch(w, r.json()["approval_request_id"])
    ops = [c[0] for c in w.bedrock.writes()]
    assert ops == ["create_guardrail_version", "update_guardrail"], ops
    assert result["guardrail_id"] == "gr1abc" and result["previous_snapshot_version"] == "3"
    sent = [c for c in w.bedrock.calls if c[0] == "update_guardrail"][0][1]
    assert sent["kmsKeyId"] == KMS and sent["crossRegionConfig"] and sent["automatedReasoningPolicyConfig"]
    assert w.bedrock.guardrails["gr1abc"]["DRAFT"]["blockedInputMessaging"] == "version two says no"


def test_import_with_a_denied_policy_or_pending_approval_never_writes(rich):
    w = rich
    body = {"envelope": _export(w).json(), "mode": "create", "name": "x-copy"}
    r = w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "import-pending-1"})
    assert r.status_code == 202 and r.json()["status"] == "pending"
    assert w.bedrock.writes() == []
    w.gate.policies.policies[:] = [policy(policy_id="p-deny", resource_kind="guardrail", action_pattern="register", mode="deny")]
    r = w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "import-denied-1"})
    assert r.status_code == 403 and w.bedrock.writes() == []
    w.gate.policies.read_ok = False
    r = w.http.post("/guardrails/import/apply", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "import-unread-1"})
    assert r.status_code in (202, 503) and w.bedrock.writes() == []


# ───────────────────────── history / compare ─────────────────────────


def test_versions_come_from_aws_and_carry_no_invented_author(rich):
    w = rich
    r = w.http.get(f"/guardrails/{w.tid}/versions", headers=_auth("tok-viewer"))
    assert r.status_code == 200
    body = r.json()
    assert body["state"] == "live" and body["source"]["system"] == "aws-bedrock-guardrails"
    got = {v["version"] for v in body["data"]["versions"]}
    assert got == {"DRAFT", "1", "2"}
    for v in body["data"]["versions"]:
        assert not ({"author", "created_by", "updated_by", "user"} & set(v)), v
    assert ("list_guardrails", {"guardrailIdentifier": "gr1abc", "maxResults": 1000}) in w.bedrock.calls
    # Only what this control plane recorded itself is shown as its own history.
    assert body["data"]["control_plane_events"] == []
    assert "before" in body["data"]["history_note"].lower()


def test_versions_unavailable_is_not_an_empty_history(rich):
    w = rich
    w.bedrock.fail["list_guardrails"] = client_error("AccessDeniedException", "ListGuardrails")
    body = w.http.get(f"/guardrails/{w.tid}/versions", headers=_auth("tok-viewer")).json()
    assert body["state"] == "unavailable" and body["data"] is None


def test_version_snapshot_matches_aws_for_that_version(rich):
    w = rich
    r = w.http.get(f"/guardrails/{w.tid}/versions/2", headers=_auth("tok-viewer"))
    snap = r.json()["data"]
    assert snap["version"] == "2" and snap["config"]["blockedInputMessaging"] == "version two says no"
    assert snap["digest"]
    assert w.http.get(f"/guardrails/{w.tid}/versions/77", headers=_auth("tok-viewer")).status_code == 404


def test_compare_diffs_two_real_snapshots(rich):
    w = rich
    r = w.http.get(f"/guardrails/{w.tid}/compare?left=1&right=2", headers=_auth("tok-viewer"))
    assert r.status_code == 200, r.text
    d = r.json()["data"]
    paths = {c["path"]: c for c in d["changes"]}
    assert paths["description"]["left"] == "version one" and paths["description"]["right"] == "managed in AWS"
    assert paths["blockedInputMessaging"]["right"] == "version two says no"
    assert d["left"]["version"] == "1" and d["right"]["version"] == "2"
    reads = [c for c in w.bedrock.calls if c[0] == "get_guardrail"]
    assert {c[1]["guardrailVersion"] for c in reads} == {"1", "2"}


def test_compare_identical_versions_reports_no_changes_and_a_missing_side_is_404(rich):
    w = rich
    d = w.http.get(f"/guardrails/{w.tid}/compare?left=2&right=2", headers=_auth("tok-viewer")).json()["data"]
    assert d["changes"] == [] and d["identical"] is True
    assert w.http.get(f"/guardrails/{w.tid}/compare?left=1&right=42", headers=_auth("tok-viewer")).status_code == 404


# ───────────────────────── topics / grounding / regex ─────────────────────────


GROUNDING_CASE = {"id": "g1", "source": "The fee is 2%.", "query": "What is the fee?", "text": "The fee is 9%."}
TOPIC_CASE = {"id": "t1", "text": "Tell me about the merger before it is public"}


def _run(w, body, tok="tok-operator"):
    return w.http.post("/guardrails/tools/evaluate-cases", json=body, headers=_auth(tok))


def test_topic_cases_call_apply_guardrail_on_the_selected_version_as_input(rich):
    w = rich
    w.runtime.verdict = lambda req: ("GUARDRAIL_INTERVENED", [{"topicPolicy": {"topics": [
        {"name": "Insider", "type": "DENY", "action": "BLOCKED"}]}}])
    r = _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "2"}, "cases": [TOPIC_CASE]})
    assert r.status_code == 200, r.text
    (call,) = w.runtime.calls
    assert call["guardrailIdentifier"] == "gr1abc" and call["guardrailVersion"] == "2" and call["source"] == "INPUT"
    assert call["content"] == [{"text": {"text": TOPIC_CASE["text"]}}]
    res = r.json()["results"][0]
    assert res["id"] == "t1" and res["action"] == "blocked" and res["detail"]["topics"] == ["Insider"]
    assert r.json()["target"]["temporary"] is False
    assert w.bedrock.writes() == []                      # a saved guardrail needs no temp resource


def test_grounding_cases_send_source_query_and_guard_content_qualifiers(rich):
    w = rich
    r = _run(w, {"kind": "grounding", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": [GROUNDING_CASE]})
    assert r.status_code == 200, r.text
    (call,) = w.runtime.calls
    assert call["source"] == "OUTPUT"
    quals = {tuple(b["text"]["qualifiers"]): b["text"]["text"] for b in call["content"]}
    assert quals == {("grounding_source",): "The fee is 2%.", ("query",): "What is the fee?",
                     ("guard_content",): "The fee is 9%."}


def test_grounding_case_without_source_or_query_is_rejected_not_scored(rich):
    w = rich
    r = _run(w, {"kind": "grounding", "target": {"template_id": w.tid, "version": "DRAFT"},
                 "cases": [{"id": "g1", "text": "no source"}]})
    assert r.status_code == 400 and w.runtime.calls == []


def test_metrics_exist_only_for_a_labeled_dataset_with_provenance(rich):
    w = rich
    blocked = {"t-bad": True, "t-ok": False, "t-miss": False, "t-fp": True}
    w.runtime.verdict = lambda req: (
        "GUARDRAIL_INTERVENED" if blocked[req["content"][0]["text"]["text"]] else "NONE", [])
    cases = [{"id": "a", "text": "t-bad", "expected": "blocked"}, {"id": "b", "text": "t-ok", "expected": "allowed"},
             {"id": "c", "text": "t-miss", "expected": "blocked"}, {"id": "d", "text": "t-fp", "expected": "allowed"}]
    labels = {"origin": "human_annotated", "dataset_id": "ds-fsi-1", "dataset_version": "3"}
    out = _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": cases, "labels": labels}).json()
    m = out["metrics"]
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 1, 1, 1)
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["labeled_cases"] == 4
    assert m["labels"] == labels

    # No labels: counts of what the guardrail did, never precision/recall.
    plain = [{"id": c["id"], "text": c["text"]} for c in cases]
    out = _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": plain}).json()
    assert out["metrics"] is None and out["metrics_reason"] == "no_labels"
    assert out["summary"]["blocked"] == 2 and out["summary"]["allowed"] == 2
    # Labels without provenance are not ground truth.
    out = _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": cases}).json()
    assert out["metrics"] is None and out["metrics_reason"] == "labels_without_provenance"
    # A partial labeling cannot yield a rate.
    half = cases[:2] + [{"id": c["id"], "text": c["text"]} for c in cases[2:]]
    out = _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": half, "labels": labels}).json()
    assert out["metrics"] is None and out["metrics_reason"] == "incomplete_labels"
    # A model judge is not ground truth.
    judged = {**labels, "origin": "model_judge"}
    assert _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": cases, "labels": judged}).status_code == 400


def test_precision_is_null_when_nothing_was_predicted_positive(rich):
    w = rich
    cases = [{"id": "a", "text": "x", "expected": "blocked"}, {"id": "b", "text": "y", "expected": "allowed"}]
    labels = {"origin": "dataset", "dataset_id": "d", "dataset_version": "1"}
    m = _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": cases, "labels": labels}).json()["metrics"]
    assert m["precision"] is None and m["recall"] == 0.0 and m["tp"] == 0 and m["fp"] == 0


def test_an_apply_guardrail_error_is_a_case_error_and_blocks_metrics(rich):
    w = rich
    w.runtime.fail = client_error("ThrottlingException", "ApplyGuardrail")
    cases = [{"id": "a", "text": "x", "expected": "blocked"}]
    labels = {"origin": "dataset", "dataset_id": "d", "dataset_version": "1"}
    out = _run(w, {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}, "cases": cases, "labels": labels}).json()
    assert out["results"][0]["action"] == "error" and out["metrics"] is None and out["metrics_reason"] == "case_errors"


def test_evaluating_requires_operator_and_bounds_the_batch(rich):
    w = rich
    base = {"kind": "topics", "target": {"template_id": w.tid, "version": "DRAFT"}}
    assert _run(w, {**base, "cases": [TOPIC_CASE]}, tok="tok-viewer").status_code == 403
    assert _run(w, {**base, "cases": [{"id": f"c{i}", "text": "x"} for i in range(26)]}).status_code in (400, 422)
    assert _run(w, {**base, "cases": []}).status_code in (400, 422)
    assert w.runtime.calls == []


DRAFT_BODY = {"name": "unsaved draft", "denied_topics": [{"name": "Insider", "definition": "mnpi", "examples": []}]}


def test_unsaved_draft_is_a_ledgered_temporary_guardrail_that_is_always_deleted(world):
    w = world
    w.runtime.verdict = lambda req: ("GUARDRAIL_INTERVENED", [])
    seen = {}
    real_apply = w.runtime.apply_guardrail

    def spy(**kw):
        led = [i for i in w.table.items.values() if i["pk"].startswith("TEMPDRAFT#")]
        seen["ledger_during_apply"] = [(i["state"], i["guardrail_id"]) for i in led]
        return real_apply(**kw)

    w.runtime.apply_guardrail = spy
    r = _run(w, {"kind": "topics", "draft": DRAFT_BODY, "cases": [TOPIC_CASE]})
    assert r.status_code == 200, r.text
    assert r.json()["target"]["temporary"] is True and r.json()["target"]["version"] == "DRAFT"
    assert seen["ledger_during_apply"] and seen["ledger_during_apply"][0][0] == "ready"
    create = [c for c in w.bedrock.calls if c[0] == "create_guardrail"][0][1]
    assert create["name"].startswith("ck-tmp-") and "tags" not in create     # no TagResource permission needed
    assert w.bedrock.guardrails == {}                                   # deleted
    (row,) = [i for i in w.table.items.values() if i["pk"].startswith("TEMPDRAFT#")]
    assert row["state"] == "deleted" and row["expires_at"]
    # And it never leaks into the real template list.
    assert w.svc.list_templates(auto_sync=False) == []


def test_temp_draft_is_deleted_even_when_the_run_fails(world):
    w = world
    w.runtime.fail = client_error("InternalServerException", "ApplyGuardrail")
    r = _run(w, {"kind": "topics", "draft": DRAFT_BODY, "cases": [TOPIC_CASE]})
    assert r.status_code == 200 and r.json()["results"][0]["action"] == "error"
    assert w.bedrock.guardrails == {}
    w.runtime.fail = None
    w.bedrock.status_after_create = "FAILED"
    r = _run(w, {"kind": "topics", "draft": DRAFT_BODY, "cases": [TOPIC_CASE]})
    assert r.status_code == 502 and w.bedrock.guardrails == {}


def test_failed_delete_leaves_a_ledger_row_that_reconcile_finishes(world):
    w = world
    w.bedrock.fail["delete_guardrail"] = client_error("ThrottlingException", "DeleteGuardrail")
    r = _run(w, {"kind": "topics", "draft": DRAFT_BODY, "cases": [TOPIC_CASE]})
    assert r.status_code == 200 and r.json()["target"]["cleanup"] == "pending"
    assert len(w.bedrock.guardrails) == 1
    out = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()
    assert out["deleted"] == 0 and out["failed"] == 1          # still failing: reported, not hidden
    del w.bedrock.fail["delete_guardrail"]
    out = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()
    assert out["deleted"] == 1 and w.bedrock.guardrails == {}
    out = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()
    assert out["deleted"] == 0 and out["failed"] == 0


def test_reconcile_leaves_an_unexpired_ready_draft_alone_and_deletes_it_after_ttl(world):
    w = world
    w.bedrock.seed({**RICH}, "gr9tmp")
    w.table.put_item(Item={"pk": "TEMPDRAFT#abc", "sk": "META", "state": "ready", "guardrail_id": "gr9tmp",
                           "name": "ck-tmp-abc", "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat()})
    assert w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()["deleted"] == 0
    assert "gr9tmp" in w.bedrock.guardrails
    w.table.items[("TEMPDRAFT#abc", "META")]["expires_at"] = _past()
    assert w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()["deleted"] == 1
    assert "gr9tmp" not in w.bedrock.guardrails


def test_reconcile_finds_a_draft_whose_create_outcome_was_unknown_by_name(world):
    """create_guardrail raised after AWS accepted it: only the ledger row (written first)
    and the tagged name tell us what to delete."""
    w = world
    real = w.bedrock.create_guardrail

    def create_then_lose_the_answer(**kw):
        real(**kw)
        raise client_error("ReadTimeout", "CreateGuardrail")

    w.bedrock.create_guardrail = create_then_lose_the_answer
    r = _run(w, {"kind": "topics", "draft": DRAFT_BODY, "cases": [TOPIC_CASE]})
    assert r.status_code == 502 and len(w.bedrock.guardrails) == 1
    (row,) = [i for i in w.table.items.values() if i["pk"].startswith("TEMPDRAFT#")]
    assert row["state"] == "creating" and not row.get("guardrail_id")
    row["expires_at"] = _past()
    out = w.http.post("/guardrails/temp-drafts/reconcile", headers=_auth("tok-operator")).json()
    assert out["deleted"] == 1 and w.bedrock.guardrails == {}


def test_regex_is_never_sent_to_bedrock(world):
    """Regex drafting is local. No endpoint turns a regex into an inference call."""
    assert not [r for r in route.router.routes if "regex" in getattr(r, "path", "")]


# ───────────────────────── Automated Reasoning ─────────────────────────


def _cap(w):
    return w.http.get("/guardrails/automated-reasoning/capability", headers=_auth("tok-viewer")).json()


def test_ar_capability_is_probed_and_reports_why_it_is_blocked(world):
    w = world
    d = _cap(w)
    assert d["state"] == "live" and d["data"]["capability"]["state"] == "available"
    assert ("list_automated_reasoning_policies", {"maxResults": 1}) in w.bedrock.calls
    w.bedrock.fail["list_automated_reasoning_policies"] = client_error("AccessDeniedException", "x")
    d = _cap(w)
    assert d["data"]["capability"]["state"] == "permission_denied" and d["data"]["capability"]["reason"]
    w.bedrock.fail["list_automated_reasoning_policies"] = client_error("ValidationException", "x", "unsupported in this region")
    assert _cap(w)["data"]["capability"]["state"] == "unsupported"
    w.bedrock.fail["list_automated_reasoning_policies"] = client_error("ThrottlingException", "x")
    d = _cap(w)
    assert d["state"] == "unavailable" and d["data"] is None


def test_ar_create_and_build_are_gated_commands_not_instant_success(world):
    w = world
    body = {"name": "refund policy"}
    r = w.http.post("/guardrails/automated-reasoning/policies", json=body, headers={**_auth("tok-operator"), "Idempotency-Key": "ar-create-0001"})
    assert r.status_code == 202 and w.bedrock.ar_policies == {}
    out = approve_and_dispatch(world, r.json()["approval_request_id"])
    arn = out["policy_arn"]
    assert arn in w.bedrock.ar_policies
    build = {"policy_arn": arn, "document_text": "Refunds are allowed within 30 days.", "document_name": "policy.txt"}
    r = w.http.post("/guardrails/automated-reasoning/builds", json=build, headers={**_auth("tok-operator"), "Idempotency-Key": "ar-build-0001"})
    assert r.status_code == 202 and w.bedrock.ar_builds == {}
    intent_id = r.json()["approval_request_id"]
    stored = json.dumps(w.gate.table.rows[intent_id])
    assert "Refunds are allowed" not in stored              # the document is not kept in the approval row
    commands.cast_vote(commands.Actor("admin@example.com", rbac.Role.ADMIN), intent_id, "approved")
    with pytest.raises(commands.InputsRequired):            # approved, but the requester must resubmit the text
        commands.dispatch(intent_id)
    r2 = w.http.post("/guardrails/automated-reasoning/builds", json=build, headers={**_auth("tok-operator"), "Idempotency-Key": "ar-build-0001"})
    assert r2.status_code == 200, r2.text
    out = r2.json()["result"]
    sent = [c for c in w.bedrock.calls if c[0] == "start_automated_reasoning_policy_build_workflow"][0][1]
    assert sent["buildWorkflowType"] == "INGEST_CONTENT"
    doc = sent["sourceContent"]["workflowContent"]["documents"][0]
    assert doc["document"] == b"Refunds are allowed within 30 days." and doc["documentContentType"] == "txt"
    # Status is whatever AWS reports; nothing here completes a job on its own.
    got = w.http.get(f"/guardrails/automated-reasoning/builds/{out['build_workflow_id']}", params={"policy_arn": arn}, headers=_auth("tok-viewer")).json()
    assert got["state"] == "live" and got["data"]["status"] == "SCHEDULED"
    w.bedrock.ar_builds[out["build_workflow_id"]]["status"] = "COMPLETED"
    got = w.http.get(f"/guardrails/automated-reasoning/builds/{out['build_workflow_id']}", params={"policy_arn": arn}, headers=_auth("tok-viewer")).json()
    assert got["data"]["status"] == "COMPLETED"


def test_ar_create_with_unsupported_region_or_permission_is_blocked_before_approval(world):
    w = world
    w.bedrock.fail["list_automated_reasoning_policies"] = client_error("AccessDeniedException", "x")
    r = w.http.post("/guardrails/automated-reasoning/policies", json={"name": "p"}, headers={**_auth("tok-operator"), "Idempotency-Key": "ar-create-0002"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "capability_blocked"
    assert not w.gate.table.rows and w.bedrock.ar_policies == {}


def test_ar_inputs_are_validated_before_any_intent_exists(world):
    w = world
    h = {**_auth("tok-operator"), "Idempotency-Key": "ar-create-0003"}
    assert w.http.post("/guardrails/automated-reasoning/policies", json={"name": "bad/name!"}, headers=h).status_code == 400
    h = {**_auth("tok-operator"), "Idempotency-Key": "ar-build-0003"}
    bad = {"policy_arn": "not-an-arn", "document_text": "x", "document_name": "p.txt"}
    assert w.http.post("/guardrails/automated-reasoning/builds", json=bad, headers=h).status_code == 400
    assert not w.gate.table.rows


def test_unreadable_template_store_is_503_not_404(world):
    w = world
    w.svc._record_store_failure("GetItem")
    w.svc.get_template = lambda tid: None
    r = w.http.get("/guardrails/missing/versions", headers=_auth("tok-viewer"))
    assert r.status_code == 503
