"""Secure T07 control-plane contract: versioned guardrail evaluation, runtime binding, legacy
delete gate. Offline: Bedrock, the registry store, SSM and the audit log are in-memory fakes.

The gateway inference path itself (blocked input never reaches the model, streaming, cache,
fail-closed, bypass headers/body) is proven against the pinned LiteLLM proxy in
templates/llm-gateway/runtime/test_secure_guardrail_enforcement.py. Nothing here is gateway
enforcement evidence: evaluate is a standalone ApplyGuardrail call and says so.
"""

from __future__ import annotations

import json
import re

import pytest
import yaml

from secure_fixtures import NOW, FakeStore, make_binding
from secure_guardrail_fakes import client_error
from secure_guardrail_world import RICH, TOKENS, _auth, build_world, track

from api.routes import secure_validation as sv
from core import rbac
from secure import commands, guardrails as sg
from secure.contracts import GuardrailBinding
from secure.registry import IntegrationRegistry, StoreError

GID = "gr1abc"
RELEASED = "sha256:" + "1a" * 32


class Runtime:
    """ApplyGuardrail with a scripted response per call."""

    def __init__(self, resp=None, fail=None):
        self.calls, self.resp, self.fail = [], resp or {"action": "NONE", "assessments": [], "outputs": []}, fail

    def apply_guardrail(self, **kw):
        self.calls.append(kw)
        if self.fail:
            raise self.fail
        return self.resp


BLOCK = {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "Sorry."}],
         "assessments": [{"topicPolicy": {"topics": [{"name": "Insider", "type": "DENY", "action": "BLOCKED"}]}}]}
ANON = {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "mail {EMAIL}"}],
        "assessments": [{"sensitiveInformationPolicy": {"piiEntities": [{"type": "EMAIL", "match": "a@b.co", "action": "ANONYMIZED"}]}}]}


@pytest.fixture
def world(monkeypatch):
    w = build_world(monkeypatch)
    w.bedrock.seed(RICH, gid=GID, versions=["1", "2", "3"])
    w.template = track(w, gid=GID)
    w.binding = make_binding()
    w.store = FakeStore(w.binding)
    w.registry = IntegrationRegistry(w.store, now=lambda: NOW)
    w.runtime = Runtime()
    monkeypatch.setattr(sv, "_registry", lambda: w.registry)
    monkeypatch.setattr(sg, "registry_provider", lambda: w.registry)
    monkeypatch.setattr(sg, "bedrock_provider", lambda region: w.bedrock)
    monkeypatch.setattr(sg, "service_provider", lambda: w.svc)
    monkeypatch.setattr(sv, "_runtime_client", lambda region: w.runtime)
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.routes.guardrails as route

    app = FastAPI()
    app.include_router(route.router)
    app.include_router(sv.router)
    w.http = TestClient(app)
    return w


def op(key=None):
    h = _auth("tok-operator")
    if key:
        h["Idempotency-Key"] = key
    return h


def approve(intent_id):
    commands.cast_vote(commands.Actor("admin@example.com", rbac.Role.ADMIN), intent_id, "approved")


# ----------------------------------------------------------------------------- normalize


@pytest.mark.parametrize("resp,outcome,code", [
    ({"action": "NONE", "assessments": []}, "allowed", None),
    (BLOCK, "blocked", None),
    (ANON, "anonymized", None),
    ({"action": "GUARDRAIL_INTERVENED", "assessments": [{"contentPolicy": {"filters": [{"type": "HATE", "action": "NONE", "detected": True}]}}]},
     "error", "unclassified_intervention"),
    ({"Output": {"__type": "com.amazon.coral#InternalException"}}, "error", "guardrail_exception_in_response"),
])
def test_outcomes_are_distinct_and_an_anonymization_is_not_a_block(resp, outcome, code):
    got, policies, text, err = sg.normalize(resp)
    assert (got, err) == (outcome, code)
    assert "a@b.co" not in json.dumps(policies)  # the match is never carried
    assert (text == "mail {EMAIL}") == (outcome == "anonymized")


# ----------------------------------------------------------------------------- evaluate


def evaluate(w, **body):
    return w.http.post("/secure/guardrails/evaluate", headers=op(),
                       json={"template_id": w.template.template_id, "version": "3", "text": "hello", **body})


def test_evaluate_returns_the_real_outcome_and_is_labeled_standalone(world):
    world.runtime.resp = ANON
    r = evaluate(world, text="mail a@b.co", is_test=False)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["outcome"] == "anonymized" and body["transformed_text"] == "mail {EMAIL}"
    assert body["path"] == "standalone_apply_guardrail" and body["gateway_enforcement_proof"] is False
    assert world.runtime.calls[0]["guardrailVersion"] == "3"
    events = [e for e in world.audit.events if "secure.guardrail.command" in e.action]
    assert [e.action.rsplit(".", 1)[1] for e in events] == ["requested", "succeeded"]
    assert all("a@b.co" not in (e.decision_context or "") for e in events)


def test_draft_is_test_only_and_nothing_is_sent_otherwise(world):
    assert evaluate(world, version="DRAFT", is_test=False).status_code == 400
    assert evaluate(world, version="latest").status_code == 400
    assert world.runtime.calls == []
    assert evaluate(world, version="DRAFT", is_test=True).status_code == 200


def test_bound_evaluation_refuses_a_version_the_integration_does_not_bind(world):
    world.store = FakeStore(make_binding(guardrail_bindings=[_gb(numeric_version=2, revision=4)]))
    world.registry = IntegrationRegistry(world.store, now=lambda: NOW)
    r = evaluate(world, version="3", binding_id=world.binding.id)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "version_not_bound"
    r = evaluate(world, version="2", binding_id=world.binding.id)
    assert r.status_code == 200 and r.json()["binding_revision"] == 4
    assert len(world.runtime.calls) == 1


def test_audit_unavailable_means_nothing_is_sent(world):
    world.audit.raise_on.add("requested")
    r = evaluate(world)
    assert r.status_code == 503 and world.runtime.calls == []


def test_a_failed_call_is_an_error_never_allowed(world):
    world.runtime.fail = client_error("ThrottlingException", "ApplyGuardrail")
    body = evaluate(world).json()
    assert body["outcome"] == "error" and body["error_code"] == "ThrottlingException"


def test_viewer_cannot_send_paid_traffic(world):
    r = world.http.post("/secure/guardrails/evaluate", headers=_auth("tok-viewer"),
                        json={"template_id": world.template.template_id, "version": "3", "text": "x"})
    assert r.status_code == 403 and world.runtime.calls == []


# ----------------------------------------------------------------------------- bind


def _gb(**kw):
    base = dict(scope="global", scope_id="*", guardrail_id=GID, numeric_version=3, mode="enforce",
                input_enabled=True, output_enabled=True, revision=1)
    return GuardrailBinding(**{**base, **kw})


def bind(w, key="bind-key-0001", **body):
    return w.http.post(f"/secure/integrations/{w.binding.id}/guardrail-binding", headers=op(key),
                       json={"template_id": w.template.template_id, "numeric_version": 3, **body})


@pytest.mark.parametrize("body,status", [
    ({"scope": "team"}, 422), ({"scope": "key"}, 422),
    ({"numeric_version": "DRAFT"}, 422), ({"numeric_version": 0}, 422),
    ({"team_id": "team-admins"}, 422), ({"mode": "off"}, 422),
    ({"numeric_version": 9}, 404),
])
def test_bind_refuses_scope_claims_draft_and_unknown_versions_before_any_intent(world, body, status):
    r = bind(world, **body)
    assert r.status_code == status, r.text
    assert world.gate.table.rows == {} and world.store.put_calls == []


def test_bind_is_pending_until_approved_then_writes_desired_state_once(world):
    r = bind(world)
    assert r.status_code == 202, r.text
    assert world.store.put_calls == []  # nothing written while pending
    intent = r.json()["approval_request_id"]
    approve(intent)
    r = bind(world)
    assert r.status_code == 200, r.text
    assert r.json()["result"]["rollout"] == "pending_redeploy"
    stored = world.registry.get_binding(world.binding.id)
    assert stored.binding_version == 2 and stored.guardrail_bindings[0].numeric_version == 3
    # Resubmitting now meets a moved target (binding_version 2): a conflict, never a second write.
    again = bind(world)
    assert again.status_code == 409 and len(world.store.put_calls) == 1


def test_a_registry_change_after_approval_requires_new_approval(world):
    r = bind(world)
    approve(r.json()["approval_request_id"])
    moved = world.registry.get_binding(world.binding.id).updated(binding_version=2)
    world.store.items[moved.id] = {"id": moved.id, "binding_json": moved.model_dump_json()}
    r = bind(world)
    assert r.status_code == 409 and world.store.put_calls == []


def test_rollback_to_an_older_version_gets_a_new_revision(world):
    world.store = FakeStore(make_binding(guardrail_bindings=[_gb(numeric_version=3, revision=5)]))
    world.registry = IntegrationRegistry(world.store, now=lambda: NOW)
    r = bind(world, numeric_version=2)
    assert r.status_code == 202
    row = world.gate.table.rows[r.json()["approval_request_id"]]
    assert json.loads(row["command_payload"])["binding"]["revision"] == 6  # never reuses r5's cache partition


# ----------------------------------------------------------------------------- effective binding


def _config(version="3", revision=1, mode="enforce"):
    return {"litellm_settings": {"allow_dynamic_callback_disabling": False},
            "guardrails": [{"guardrail_name": "ck-mandatory", "litellm_params": {
                "guardrail": sg.GUARDRAIL_CLASS, "mode": ["pre_call", "post_call"], "default_on": True,
                "guardrailIdentifier": GID, "guardrailVersion": version, "ck_binding_revision": revision, "ck_mode": mode}}]}


@pytest.mark.parametrize("desired,config,observed,state,enforcement", [
    (None, {}, None, "unbound", "unverified"),
    (_gb(), {}, 4, "invalid", "unverified"),
    (_gb(revision=2), _config(revision=1), 4, "pending", "unverified"),
    (_gb(), _config(), 3, "rollout_pending", "unverified"),
    (_gb(), _config(), 4, "configured", "unverified"),
    (_gb(mode="observe"), _config(mode="observe"), 4, "configured", "not_enforced"),
    (_gb(), _config(version="DRAFT"), 4, "invalid", "unverified"),
])
def test_effective_binding_compares_registry_runtime_config_and_rollout(desired, config, observed, state, enforcement):
    b = make_binding(guardrail_bindings=[desired] if desired else [], desired_revision=4, observed_revision=observed)
    eff = sg.effective_binding(b, config, 4)
    assert (eff["state"], eff["enforcement"]) == (state, enforcement)
    assert eff["enforcement"] != "enforced"  # declared is never reported as proven


# ----------------------------------------------------------------------------- legacy delete


def delete(w, key="delete-key-001"):
    return w.http.delete(f"/guardrails/{w.template.template_id}", headers=op(key))


def test_delete_of_a_bound_guardrail_is_refused_and_nothing_is_deleted(world):
    b = make_binding(guardrail_bindings=[_gb()])
    world.store.items[b.id] = {"id": b.id, "binding_json": b.model_dump_json()}
    r = delete(world)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "guardrail_bound"
    assert ("delete_guardrail", {"guardrailIdentifier": GID}) not in world.bedrock.calls and world.gate.table.rows == {}


def test_delete_fails_closed_when_bindings_cannot_be_read(world):
    world.store.fail = StoreError("store_unreachable")
    r = delete(world)
    assert r.status_code == 503 and GID in world.bedrock.guardrails


def test_unbound_delete_waits_for_approval_then_runs_once(world):
    r = delete(world)
    assert r.status_code == 202 and GID in world.bedrock.guardrails
    approve(r.json()["approval_request_id"])
    r = delete(world)
    assert r.status_code == 200 and r.json()["result"]["code"] == "deleted"
    assert GID not in world.bedrock.guardrails


# ----------------------------------------------------------------------------- govern check


def test_govern_check_refuses_draft_and_reports_anonymized_not_block(world):
    from services.govern_guardrail_check_service import GovernGuardrailCheckService, GuardrailNotReadyError

    svc = GovernGuardrailCheckService.__new__(GovernGuardrailCheckService)
    svc.audit, svc.guardrails, svc.runtime = world.audit, world.svc, Runtime(ANON)
    with pytest.raises(GuardrailNotReadyError):
        svc.check(world.template.template_id, "mail a@b.co")  # tracked at DRAFT
    t = world.template.model_copy(update={"guardrail_version": "3"})
    world.table.put_item(Item=world.svc._to_item(t))
    out = svc.check(t.template_id, "mail a@b.co")
    assert out["outcome"] == "anonymized"
    assert world.audit.events[-1].action == "anonymized"


# ============================================================================ legacy create / update / publish gate


CREATE_BODY = {"name": "new-guard", "denied_topics": [{"name": "Insider", "definition": "mnpi", "examples": []}]}


def create(w, key="create-key-001", body=None, tok="tok-operator"):
    h = {**_auth(tok), "Idempotency-Key": key}
    return w.http.post("/guardrails", json=body or CREATE_BODY, headers=h)


def bedrock_writes(w):
    return [c[0] for c in w.bedrock.writes()]


def test_legacy_create_is_pending_with_zero_aws_or_table_writes_then_runs_once(world):
    puts = world.table.puts
    r = create(world)
    assert r.status_code == 202, r.text
    assert bedrock_writes(world) == [] and world.table.puts == puts
    approve(r.json()["approval_request_id"])
    r = create(world)
    assert r.status_code == 200, r.text
    assert bedrock_writes(world) == ["create_guardrail"]
    tid = r.json()["result"]["template_id"]
    assert world.svc.get_template(tid).created_by == "operator@example.com"  # the verified requester
    again = create(world)  # replay: recorded result, never a second Bedrock create
    assert again.json().get("replayed") is True and bedrock_writes(world) == ["create_guardrail"]


def test_legacy_create_needs_an_idempotency_key(world):
    r = world.http.post("/guardrails", json=CREATE_BODY, headers=_auth("tok-operator"))
    assert r.status_code == 400 and bedrock_writes(world) == []


@pytest.mark.parametrize("failure", ["deny", "unreadable", "requested_audit", "started_audit", "expired"])
def test_legacy_create_failures_write_nothing(world, failure):
    from datetime import datetime, timedelta, timezone

    puts = world.table.puts
    if failure == "deny":
        world.gate.policies.policies[:] = [dict(p, mode="deny") if p["resource_kind"] == "guardrail" else p
                                           for p in world.gate.policies.policies]
        assert create(world).status_code == 403
    elif failure == "unreadable":
        world.gate.policies.read_ok = False
        assert create(world).status_code == 503
    elif failure == "requested_audit":
        world.audit.raise_on.add("requested")
        assert create(world).status_code == 503
        (row,) = world.gate.table.rows.values()
        assert row["status"] == "cancelled"  # withdrawn, not left pending
    elif failure == "started_audit":
        approve(create(world).json()["approval_request_id"])
        world.audit.raise_on.add("started")
        assert create(world).status_code == 503
    else:
        rid = create(world).json()["approval_request_id"]
        world.gate.table.rows[rid]["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        approve_failed = False
        try:
            approve(rid)
        except commands.CommandError:
            approve_failed = True
        assert approve_failed
        assert create(world).status_code in (403, 409, 410)
    assert bedrock_writes(world) == [] and world.table.puts == puts


def test_a_failed_bedrock_create_is_unknown_and_never_retried(world):
    world.bedrock.fail["create_guardrail"] = client_error("InternalServerException", "CreateGuardrail")
    approve(create(world).json()["approval_request_id"])
    r = create(world)
    assert r.status_code == 502 and r.json()["detail"]["code"] == "command_outcome_unknown"
    del world.bedrock.fail["create_guardrail"]
    assert create(world).status_code == 409  # unknown: reconcile, not run again
    assert bedrock_writes(world) == ["create_guardrail"]


def update(w, key="update-key-001", body=None):
    return w.http.put(f"/guardrails/{w.full.template_id}", json=body or {"description": "edited in CK"},
                      headers={**_auth("tok-operator"), "Idempotency-Key": key})


@pytest.fixture
def full(world):
    from secure_guardrail_world import full_template

    world.full = full_template(world)
    return world


def test_legacy_update_waits_for_approval_and_stays_lossless(full):
    w = full
    r = update(w)
    assert r.status_code == 202 and bedrock_writes(w) == []
    approve(r.json()["approval_request_id"])
    r = update(w)
    assert r.status_code == 200, r.text
    (_, sent), = [c for c in w.bedrock.calls if c[0] == "update_guardrail"]
    assert sent["description"] == "edited in CK"
    assert sent["kmsKeyId"] == RICH["kmsKeyId"] and sent["crossRegionConfig"] == RICH["crossRegionConfig"]
    assert sent["automatedReasoningPolicyConfig"] == RICH["automatedReasoningPolicyConfig"]


def test_a_draft_changed_after_approval_needs_a_new_approval(full):
    w = full
    approve(update(w).json()["approval_request_id"])
    w.bedrock.guardrails[GID]["DRAFT"]["description"] = "changed in the console"
    r = update(w)
    assert r.status_code == 409 and bedrock_writes(w) == []


def test_legacy_publish_is_gated_and_publishes_once(world):
    h = {**_auth("tok-operator"), "Idempotency-Key": "publish-key-01"}
    r = world.http.post(f"/guardrails/{world.template.template_id}/publish", headers=h)
    assert r.status_code == 202 and bedrock_writes(world) == []
    approve(r.json()["approval_request_id"])
    r = world.http.post(f"/guardrails/{world.template.template_id}/publish", headers=h)
    assert r.status_code == 200 and bedrock_writes(world) == ["create_guardrail_version"]
    assert r.json()["result"]["guardrail_version"] == "4"


def test_viewer_cannot_create_update_or_publish(world):
    h = {**_auth("tok-viewer"), "Idempotency-Key": "viewer-key-01"}
    assert world.http.post("/guardrails", json=CREATE_BODY, headers=h).status_code == 403
    assert world.http.post(f"/guardrails/{world.template.template_id}/publish", headers=h).status_code == 403
    assert world.gate.table.rows == {} and bedrock_writes(world) == []


# ============================================================================ rollout (apply the binding)

from pathlib import Path  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest.mock import MagicMock  # noqa: E402

from models.deployment import Deployment, DeploymentStatus, StatusHistoryEntry  # noqa: E402

TEMPLATE_DIR = Path(__file__).resolve().parents[2] / "templates" / "llm-gateway"


class DeploySvc:
    def __init__(self, *records):
        self.records = {d.deployment_id: d for d in records}
        self.table = MagicMock()
        self.table.put_item.side_effect = lambda Item: self.saved.append(Item)  # noqa: N803
        self.saved = []

    def get_deployment(self, deployment_id):
        return self.records.get(deployment_id)

    def _to_item(self, d):
        return {"pk": d.deployment_id, "parameters": dict(d.parameters), "status": str(d.status)}


def released_template(root, released=RELEASED, **pin):
    """The gateway template with a released image, whatever the committed record says today."""
    import shutil

    shutil.copytree(TEMPLATE_DIR / "runtime", root / "runtime")
    if pin:
        path = root / "runtime" / "litellm-upstream.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **pin}))
    try:
        tag = sg.expected_image_tag(str(root))
    except ValueError:
        tag = "none"
    (root / "litellm-overlay-release.json").write_text(json.dumps(
        {"repository": "ck-secure-litellm-overlay", "source_tag": tag, "digest": released}))
    return root


@pytest.fixture
def rollout(world, monkeypatch, tmp_path_factory, lease_always_free):
    from api.routes import deployments

    w = world
    b = make_binding(guardrail_bindings=[_gb(numeric_version=3, revision=2)])
    w.store.items[b.id] = {"id": b.id, "binding_json": b.model_dump_json()}
    w.binding = b
    w.dep = Deployment(deployment_id=b.gateway_id, deployment_name="gw", template_id="llm-gateway", iac_type="terraform",
                       aws_region=b.region, status=DeploymentStatus.DEPLOYED, s3_bucket="bucket", state_root="gateway",
                       parameters={"project_name": "gw", "litellm_version": "v1.106.6", "attach_guardrail_id": GID,
                                   "attach_guardrail_version": "DRAFT", "master_key_secret_arn": b.master_secret_arn},
                       status_history=[StatusHistoryEntry(status="deployed", timestamp="t")])
    w.deploy_svc = DeploySvc(w.dep)
    w.s3, w.sfn = MagicMock(), MagicMock()
    w.s3.deliver_template.return_value = "bundles/gw.zip"
    w.sfn.start_pipeline.return_value = "arn:aws:states:us-east-1:111111111111:execution:x:1"
    template = SimpleNamespace(metadata=SimpleNamespace(id="llm-gateway", version="1", type="infrastructure", parameters=[],
                                                        dependencies=None),
                               path=str(released_template(tmp_path_factory.mktemp("released"))), get_deployment_pattern=lambda iac: SimpleNamespace(path="iac/terraform"))
    monkeypatch.setattr(deployments, "get_deploy_svc", lambda: w.deploy_svc)
    monkeypatch.setattr(deployments, "get_s3_svc", lambda: w.s3)
    monkeypatch.setattr(deployments, "get_pipeline_svc", lambda: w.sfn)
    w.template = template
    monkeypatch.setattr(deployments, "get_catalog", lambda: SimpleNamespace(get_template=lambda _id: template))
    monkeypatch.setattr(deployments.settings, "STATE_MACHINE_ARN", "arn:aws:states:us-east-1:111111111111:stateMachine:x")
    return w


def roll(w, key="rollout-key-01", body=None):
    return w.http.post(f"/secure/integrations/{w.binding.id}/guardrail-binding/rollout", json=body or {},
                       headers={**_auth("tok-operator"), "Idempotency-Key": key})


def no_rollout_side_effects(w):
    w.s3.deliver_template.assert_not_called()
    w.sfn.start_pipeline.assert_not_called()
    assert w.deploy_svc.saved == []


def test_rollout_is_pending_with_zero_packaging_or_pipeline_calls(rollout):
    from secure import approval_review

    r = roll(rollout)
    assert r.status_code == 202, r.text
    review = approval_review._build(commands.get_intent(r.json()["approval_request_id"]).row)
    assert review["gateway_image"]["digest"] == RELEASED and review["not_shown"] == [] and review["operation"] == "guardrail_rollout"
    no_rollout_side_effects(rollout)


def test_approved_rollout_redeploys_once_with_server_derived_parameters_only(rollout):
    w = rollout
    approve(roll(w).json()["approval_request_id"])
    r = roll(w, body={"image": "evil:latest", "config_yaml": "guardrails: []", "service_arn": "arn:aws:ecs:x",
                      "attach_guardrail_version": "DRAFT"})
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    assert res["code"] == "rollout_started" and res["enforcement"] == "pending_readback"
    params = w.s3.deliver_template.call_args.kwargs["parameters"]
    assert params["attach_guardrail_id"] == GID and params["attach_guardrail_version"] == "3"
    assert params["guardrail_binding_revision"] == 2 and params["guardrail_mode"] == "enforce"
    assert params["require_mandatory_guardrail"] is True
    assert "image" not in params and "config_yaml" not in params and "service_arn" not in params
    assert w.sfn.start_pipeline.call_count == 1
    assert res["image_tag"] == sg.expected_image_tag(str(TEMPLATE_DIR), "v1.106.6") and res["image_digest"] == RELEASED
    assert w.store.put_calls == []  # the registry is not rewritten by a rollout


def test_rollout_without_a_desired_binding_is_refused(rollout):
    w = rollout
    b = w.binding.updated(guardrail_bindings=[])
    w.store.items[b.id] = {"id": b.id, "binding_json": b.model_dump_json()}
    r = roll(w)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "nothing_to_roll_out"
    assert w.gate.table.rows == {}
    no_rollout_side_effects(w)


def _repin(w, tmp_path, digest_of_image=RELEASED, **changes):
    """Point the catalog template at a copy whose upstream pin (or released image) differs."""
    w.template.path = str(released_template(tmp_path / "t", digest_of_image, **changes))


@pytest.mark.parametrize("change", ["binding", "deployment", "template_mismatch", "version_deleted", "upstream_digest", "released_image"])
def test_rollout_target_changed_after_approval_writes_nothing(rollout, tmp_path, change):
    w = rollout
    approve(roll(w).json()["approval_request_id"])
    if change == "binding":
        b = w.binding.updated(guardrail_bindings=[_gb(numeric_version=2, revision=3)], binding_version=w.binding.binding_version + 1)
        w.store.items[b.id] = {"id": b.id, "binding_json": b.model_dump_json()}
    elif change == "deployment":
        w.dep.status_history.append(StatusHistoryEntry(status="deployed", timestamp="t2"))
    elif change == "template_mismatch":
        w.dep.template_id = "agent-x"
    elif change == "upstream_digest":  # the approval named the image built from the previous digest
        before = sg.rollout_revision(w.binding.id)
        _repin(w, tmp_path, digest="sha256:" + "ab" * 32)
        assert sg.rollout_revision(w.binding.id) != before
    elif change == "released_image":  # same sources, another released image
        before = sg.rollout_revision(w.binding.id)
        _repin(w, tmp_path, "sha256:" + "2b" * 32)
        assert sg.rollout_revision(w.binding.id) != before
    else:
        del w.bedrock.guardrails[GID]["3"]
    r = roll(w)
    assert r.status_code in (404, 409), r.text
    no_rollout_side_effects(w)


@pytest.mark.parametrize("pin,version,code", [
    ({"digest": "v1.106.6"}, "v1.106.6", "runtime_pin_invalid"),
    ({}, "v1.106.5", "litellm_version_not_pinned"),
    ({"digest_of_image": ""}, "v1.106.6", "overlay_not_released"),
], ids=["mutable-pin", "deployment-of-another-release", "no-released-image"])
def test_a_rollout_without_a_reviewed_upstream_digest_is_refused(rollout, tmp_path, pin, version, code):
    w = rollout
    _repin(w, tmp_path, **pin)
    w.dep.parameters["litellm_version"] = version
    r = roll(w)
    assert r.status_code in (409, 503) and r.json()["detail"]["code"] == code
    assert w.gate.table.rows == {}
    no_rollout_side_effects(w)


def test_an_approval_from_before_the_digest_was_bound_does_not_run(rollout):
    w = rollout
    lease = SimpleNamespace(payload={"op": "rollout", "integration_id": w.binding.id, "expected_version": w.binding.binding_version,
                                     "deployment_id": w.binding.gateway_id, "binding": _gb(numeric_version=3, revision=2).model_dump(),
                                     "image_tag": sg.expected_image_tag(str(TEMPLATE_DIR))})
    from secure import guardrail_gate

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(guardrail_gate, "run", lambda _lease, *, is_test, details, work: work())
        with pytest.raises(commands.DefinitiveFailure) as e:
            sg._execute_rollout(lease)
    assert "requires_new_approval" in str(e.value)
    no_rollout_side_effects(w)


def test_a_failed_pipeline_start_is_unknown_and_never_retried(rollout):
    w = rollout
    w.sfn.start_pipeline.side_effect = RuntimeError("timeout")
    approve(roll(w).json()["approval_request_id"])
    r = roll(w)
    assert r.status_code == 502 and r.json()["detail"]["code"] == "command_outcome_unknown"
    assert roll(w).status_code == 409  # reconcile through the approval queue, never re-run
    assert w.sfn.start_pipeline.call_count == 1


def test_rollback_is_a_new_revision_and_keeps_the_mandatory_control(rollout):
    w = rollout
    b = w.binding.updated(guardrail_bindings=[_gb(numeric_version=2, revision=3)], binding_version=w.binding.binding_version + 1)
    w.store.items[b.id] = {"id": b.id, "binding_json": b.model_dump_json()}
    approve(roll(w).json()["approval_request_id"])
    assert roll(w).status_code == 200
    params = w.s3.deliver_template.call_args.kwargs["parameters"]
    assert (params["attach_guardrail_version"], params["guardrail_binding_revision"]) == ("2", 3)
    assert params["require_mandatory_guardrail"] is True


def test_image_tag_matches_the_terraform_formula_over_the_runtime_files():
    import hashlib

    rt = TEMPLATE_DIR / "runtime"
    files = ("Dockerfile", "ck_secure_guardrails.py", "ck_coding_decision_event.py",
             "ck_responses_parser.py", "ck_responses_wire.py", "ck_protected_readiness.py", "litellm-upstream.json")
    inner = "".join(hashlib.sha256((rt / f).read_bytes()).hexdigest() for f in files)
    assert sg.expected_image_tag(str(TEMPLATE_DIR), "v1.106.6") == f"v1.106.6-ck-{hashlib.sha256(inner.encode()).hexdigest()[:12]}"
    ecr = (TEMPLATE_DIR / "iac/terraform/modules/litellm/ecr.tf").read_text()
    assert all('filesha256("${local.runtime_dir}/%s")' % f in ecr for f in files)
    assert re.search(r'image_tag\s*= "\$\{local\.upstream\.version\}-ck-\$\{local\.runtime_sha\}"', ecr)


# ----------------------------------------------------------------------------- readback


class Ecs:
    def __init__(self, ref, state="COMPLETED", running=2, fail=False, created=NOW):
        self.ref, self.state, self.running, self.fail, self.created = ref, state, running, fail, created

    def describe_services(self, **kw):
        if self.fail:
            raise client_error("AccessDeniedException", "DescribeServices")
        return {"services": [{"deployments": [{"status": "PRIMARY", "taskDefinition": "td:1", "rolloutState": self.state,
                                               "runningCount": self.running, "desiredCount": 2, "createdAt": self.created}]}]}

    def describe_task_definition(self, **kw):
        return {"taskDefinition": {"containerDefinitions": [{"name": "litellm", "image": f"repo{self.ref}"}]}}


def readback(w, monkeypatch, ecs, config=None):
    from datetime import timedelta

    class Ssm:
        def get_parameter(self, Name):  # noqa: N803
            return {"Parameter": {"Type": "String", "Version": 4, "LastModifiedDate": NOW - timedelta(minutes=5),
                                  "Value": yaml.safe_dump(config or _config(version="3", revision=2))}}

    b = w.binding.updated(desired_revision=4, observed_revision=4)
    w.store.items[b.id] = {"id": b.id, "binding_json": b.model_dump_json()}
    monkeypatch.setattr(sv, "_ssm", lambda region: Ssm())
    monkeypatch.setattr(sv, "_ecs", lambda region: ecs)
    r = w.http.get(f"/secure/integrations/{b.id}/guardrail-binding", headers=_auth("tok-viewer"))
    assert r.status_code == 200 and r.json()["state"] == "live", r.text
    return r.json()["data"]


def test_readback_is_configured_only_when_config_image_and_rollout_all_match(rollout, monkeypatch):
    d = readback(rollout, monkeypatch, Ecs("@" + RELEASED))
    assert d["state"] == "configured" and d["enforcement"] == "unverified"
    assert d["runtime_image"]["image"] == "matches" and d["runtime_image"]["image_digest"] == d["expected_image_digest"] == RELEASED


@pytest.mark.parametrize("ecs,state", [
    (lambda tag: Ecs("@" + RELEASED, state="IN_PROGRESS"), "rollout_pending"),
    (lambda tag: Ecs("@" + RELEASED, running=1), "rollout_pending"),
    (lambda tag: Ecs("@" + RELEASED, state="FAILED"), "rollout_failed"),
    (lambda tag: Ecs(":v1.106.6"), "rollout_failed"),  # the stock image: no mandatory guardrail module
    (lambda tag: Ecs(":" + tag), "rollout_failed"),  # the predictable tag proves nothing (review F6)
    (lambda tag: Ecs(":" + tag + "@sha256:" + "ee" * 32), "rollout_failed"),  # another image under that tag
    (lambda tag: Ecs("@" + RELEASED, fail=True), "rollout_pending"),  # unreadable is never a match
], ids=["in-progress", "not-all-running", "failed", "stock-image", "expected-tag-only", "planted-digest", "ecs-unreadable"])
def test_readback_stays_pending_or_failed_until_confirmed(rollout, monkeypatch, ecs, state):
    tag = sg.expected_image_tag(str(TEMPLATE_DIR), "v1.106.6")
    d = readback(rollout, monkeypatch, ecs(tag))
    assert d["state"] == state and d["enforcement"] == "unverified"


def test_readback_before_the_config_changed_is_pending(rollout, monkeypatch):
    d = readback(rollout, monkeypatch, Ecs("@" + RELEASED), config=_config(version="2", revision=1))
    assert d["state"] == "pending" and d["template_parameters"]["attach_guardrail_version"] == "3"


# ----------------------------------------------------------------------------- the real redeploy archive


def _real_archive(parameters):
    """The bytes S3DeliveryService really uploads for the llm-gateway template (S3 replaced only)."""
    import io
    import zipfile

    from services.s3_delivery_service import S3DeliveryService
    from services.substitution_service import SubstitutionService
    from services.zip_service import ZipService

    svc = S3DeliveryService.__new__(S3DeliveryService)
    svc.s3, svc.substitution, svc.zipper = MagicMock(), SubstitutionService(), ZipService()
    key = svc.deliver_template(template_path=str(TEMPLATE_DIR), template_id="llm-gateway", deployment_id="gw-alpha",
                               iac_path="iac/terraform", parameters=parameters, s3_bucket="bucket")
    (call,) = svc.s3.put_object.call_args_list
    assert call.kwargs["Key"] == key
    return zipfile.ZipFile(io.BytesIO(call.kwargs["Body"]))


def test_redeploy_archive_carries_the_runtime_overlay_where_terraform_reads_it_and_the_numeric_binding(tmp_path):
    import json as _json
    import posixpath

    b = make_binding()
    params = {"project_name": "gw", "litellm_version": "v1.106.6", "master_key_secret_arn": b.master_secret_arn,
              "enabled_models": ["us.amazon.nova-pro-v1:0"],
              **sg.template_parameters(_gb(numeric_version=3, revision=7, mode="observe"))}
    z = _real_archive(params)
    names = set(z.namelist())
    # Terraform: local.runtime_dir = "${path.module}/../../../../runtime", path.module = iac/terraform/modules/litellm
    runtime_dir = posixpath.normpath(posixpath.join("iac/terraform/modules/litellm", "../../../../runtime"))
    assert runtime_dir == "runtime"
    for f in ("Dockerfile", "ck_secure_guardrails.py", "ck_coding_decision_event.py",
              "ck_responses_parser.py", "ck_responses_wire.py", "litellm-upstream.json"):
        assert f"{runtime_dir}/{f}" in names
        # Byte-identical to the repo, so the image tag Terraform hashes is the one readback expects.
        assert z.read(f"{runtime_dir}/{f}") == (TEMPLATE_DIR / "runtime" / f).read_bytes(), f"{f} rewritten by packaging"
    assert "iac/terraform/modules/litellm/ecr.tf" in names and "iac/terraform/modules/litellm/config.tf" in names

    # The released digest travels with the template too: it is what the deploy job runs.
    assert z.read("litellm-overlay-release.json") == (TEMPLATE_DIR / "litellm-overlay-release.json").read_bytes()

    z.extractall(tmp_path)
    assert sg.expected_image_tag(str(tmp_path), "v1.106.6") == sg.expected_image_tag(str(TEMPLATE_DIR), "v1.106.6")

    tfvars = _json.loads(z.read("iac/terraform/deploy.auto.tfvars.json"))
    assert tfvars["attach_guardrail_id"] == GID and tfvars["attach_guardrail_version"] == "3"
    assert tfvars["guardrail_binding_revision"] == 7 and tfvars["guardrail_mode"] == "observe"
    assert tfvars["require_mandatory_guardrail"] is True
    assert tfvars["master_key_secret_arn"] == b.master_secret_arn and "master_key" not in tfvars

    from secure.secrets import find_raw_secret_parameters

    # Every tfvars copy the archive carries (root + iac root) holds references only, no raw secret.
    copies = [n for n in names if n.endswith("deploy.auto.tfvars.json")]
    assert set(copies) == {"deploy.auto.tfvars.json", "iac/terraform/deploy.auto.tfvars.json"}
    for n in copies:
        assert find_raw_secret_parameters(_json.loads(z.read(n))) == [], n
