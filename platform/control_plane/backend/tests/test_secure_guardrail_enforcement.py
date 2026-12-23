"""Secure T07 control-plane contract: versioned guardrail evaluation, runtime binding, legacy
delete gate. Offline: Bedrock, the registry store, SSM and the audit log are in-memory fakes.

The gateway inference path itself (blocked input never reaches the model, streaming, cache,
fail-closed, bypass headers/body) is proven against the pinned LiteLLM proxy in
templates/llm-gateway/runtime/test_secure_guardrail_enforcement.py. Nothing here is gateway
enforcement evidence: evaluate is a standalone ApplyGuardrail call and says so.
"""

from __future__ import annotations

import json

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


def test_effective_binding_route_reads_the_gateway_config(world, monkeypatch):
    class Ssm:
        def get_parameter(self, Name):  # noqa: N803
            return {"Parameter": {"Type": "String", "Version": 4, "Value": yaml.safe_dump(_config())}}

    b = make_binding(guardrail_bindings=[_gb()], desired_revision=4, observed_revision=4)
    world.store.items[b.id] = {"id": b.id, "binding_json": b.model_dump_json()}
    monkeypatch.setattr(sv, "_ssm", lambda region: Ssm())
    r = world.http.get(f"/secure/integrations/{b.id}/guardrail-binding", headers=_auth("tok-viewer"))
    assert r.status_code == 200 and r.json()["state"] == "live"
    assert r.json()["data"]["state"] == "configured"
    assert r.json()["data"]["template_parameters"]["attach_guardrail_version"] == "3"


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


def test_publish_is_strictly_audited_before_bedrock(world):
    world.audit.raise_on.add("requested")
    r = world.http.post(f"/guardrails/{world.template.template_id}/publish", headers=op())
    assert r.status_code == 503
    assert not any(c[0] == "create_guardrail_version" for c in world.bedrock.calls)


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
