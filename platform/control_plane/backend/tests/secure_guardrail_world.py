"""Shared world for the guardrail tool tests (not a test module)."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_gate_fakes import install_gate, policy
from secure_guardrail_fakes import (
    ACCOUNT, REGION, FakeAudit, FakeSts, FakeBedrock, FakeRuntime, FakeTable, client_error, config_to_output,
)

import api.routes.guardrails as route
from core import aws_clients, rbac
from models.guardrail import (
    ContentFilterConfig, ContextualGroundingConfig, DeniedTopic, FilterStrength, FilterType,
    GuardrailStatus, GuardrailTemplate, PiiAction, PiiEntityConfig,
    PiiEntityType, SensitiveRegexConfig, WordFilterConfig,
)
from secure import commands, guardrail_gate as gate_mod
from services.guardrail_service import GuardrailService
from services.guardrail_tools_service import GuardrailToolsService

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


def build_world(monkeypatch):
    from secure import access, audit as audit_mod

    bedrock, runtime, table, fake_audit = FakeBedrock(), FakeRuntime(), FakeTable(), FakeAudit()
    monkeypatch.setattr(audit_mod, "service_provider", lambda: fake_audit)

    def _client(name, region=None, **kw):
        return {"bedrock": bedrock, "bedrock-runtime": runtime, "cloudwatch": object(), "sts": FakeSts()}[name]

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
    monkeypatch.setattr(gate_mod, "tools_provider", lambda: GuardrailToolsService(svc))
    app = FastAPI()
    app.include_router(route.router)
    return type("W", (), dict(bedrock=bedrock, runtime=runtime, table=table, svc=svc, gate=gate, audit=fake_audit,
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




DRAFT_BODY = {"name": "unsaved draft", "denied_topics": [{"name": "Insider", "definition": "mnpi", "examples": []}]}
TOPIC_CASE = {"id": "t1", "text": "Tell me about the merger before it is public"}


def run_draft(w, body, key="draft-test-0001", tok="tok-operator", approve=True):
    """POST an unsaved-draft test. It is gated: the first answer is 202 and nothing exists;
    after approval the requester resubmits the same body with the same key."""
    h = {**_auth(tok), "Idempotency-Key": key}
    r = w.http.post("/guardrails/tools/evaluate-cases", json=body, headers=h)
    if r.status_code == 202 and approve:
        commands.cast_vote(commands.Actor("admin@example.com", rbac.Role.ADMIN), r.json()["approval_request_id"], "approved")
        r = w.http.post("/guardrails/tools/evaluate-cases", json=body, headers=h)
    return r


def ledger_rows(w):
    return [i for i in w.table.items.values() if i["pk"].startswith("TEMPDRAFT#")]
