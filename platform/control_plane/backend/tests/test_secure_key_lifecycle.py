"""Secure T06: registry-bound virtual-key lifecycle and gateway readback.

Offline: a scripted LiteLLM (shapes from the v1.106.6 source of /key/generate, /key/list,
/key/info and /key/delete), the in-memory approval table and an in-memory registry. These
are contract tests, not live verification against a deployed gateway.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from secure_fixtures import FakeStore, make_binding, secrets_for
from secure_gate_fakes import fake_request, install_gate, policy

from api.routes import llm_gateway as routes
from core.rbac import Role
from secure import gateway as gw
from secure.clients import HttpResponse, TransportError
from secure.registry import IntegrationRegistry, StoreError

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
OWNER = "alice@example.com"
OTHER = "bob@example.com"
ADMIN = "carol@example.com"
MASTER = "sk-master-test-not-a-secret"
PLAIN = "sk-plaintext-test-key-not-a-secret-a1b2"


def _hash(n: int) -> str:
    return f"{n:064x}"


class FakeLiteLLM:
    """In-memory key table behind the scripted admin API of ONE gateway."""

    def __init__(self, binding, *, served=("nova-micro", "nova-lite"), fail: Optional[Dict[str, Any]] = None):
        self.binding, self.served, self.fail = binding, list(served), dict(fail or {})
        self.keys: Dict[str, Dict[str, Any]] = {}
        self.deleted: Dict[str, Dict[str, Any]] = {}
        self.calls: List[Dict[str, Any]] = []
        self.counter = 100
        self.ghost_delete = set()  # key ids whose delete "succeeds" but read-back still shows active
        self.spend_rows: List[Dict[str, Any]] = []

    def add(self, n: int, **row) -> str:
        h = _hash(n)
        self.keys[h] = {"token": h, "key_name": f"sk-...{n:04d}", "key_alias": f"k{n}", "models": ["nova-micro"],
                        "max_budget": 1.0, "budget_duration": "7d", "spend": 0.25, "rpm_limit": 10, "tpm_limit": 20000,
                        "expires": (NOW + timedelta(days=3)).isoformat(), "blocked": None, "created_at": NOW.isoformat(),
                        "metadata": {gw.CK_OWNER: OWNER, gw.CK_MANAGED: True, gw.CK_INTEGRATION: self.binding.id}, **row}
        return h

    def __call__(self, method, url, *, headers, timeout, max_bytes, body=None):
        u = urlsplit(url)
        origin = f"{u.scheme}://{u.hostname}"
        if origin == self.binding.langfuse_endpoint:
            return HttpResponse(status=503, body=b"{}")  # Langfuse is out of scope for these tests
        assert origin == self.binding.gateway_endpoint, "call left the binding's endpoint"
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        payload = json.loads(body) if body else None
        self.calls.append({"method": method, "path": u.path, "query": q, "body": payload, "auth": headers.get("Authorization")})
        if u.path in self.fail:
            f = self.fail[u.path]
            if isinstance(f, BaseException):
                raise f
            return HttpResponse(status=f, body=b'{"error":{"message":"upstream said no"}}')
        if u.path == "/v1/models":
            return _json({"data": [{"id": m} for m in self.served]})
        if u.path == "/key/list":
            rows = list(self.keys.values())
            return _json({"keys": rows, "total_count": len(rows), "current_page": 1, "total_pages": 1})
        if u.path == "/key/info":
            h = q["key"]
            if h in self.keys:
                info = {k: v for k, v in self.keys[h].items() if k != "token"}
                return _json({"key": h, "info": {**info, "status": "active"}})
            if h in self.deleted:
                return _json({"key": h, "info": {**self.deleted[h], "status": "deleted"}})
            return HttpResponse(status=404, body=b'{"error":{"message":"Key not found in database"}}')
        if u.path == "/key/generate":
            self.counter += 1
            h = _hash(self.counter)
            row = {"token": h, "key_name": "sk-...a1b2", "spend": 0.0, "created_at": NOW.isoformat(),
                   "expires": (NOW + timedelta(days=7)).isoformat(), **payload}
            self.keys[h] = row
            return _json({**row, "key": PLAIN, "token_id": h})
        if u.path == "/spend/logs/v2":
            return _json({"data": self.spend_rows, "total": len(self.spend_rows), "page": 1, "page_size": 100, "total_pages": 1})
        if u.path == "/key/delete":
            ghosts = [k for k in payload["keys"] if k in self.ghost_delete]
            if ghosts:
                return _json({"deleted_keys": ghosts})
            done = [k for k in payload["keys"] if k in self.keys]
            for k in done:
                self.deleted[k] = self.keys.pop(k)
            return _json({"deleted_keys": done})
        return HttpResponse(status=404, body=b"{}")

    def paths(self) -> List[str]:
        return [c["path"] for c in self.calls]


def _json(obj) -> HttpResponse:
    return HttpResponse(status=200, body=json.dumps(obj).encode())


class FakeAudit:
    """GovernAuditService stand-in: `fail_on` events are buffered (not durable)."""

    def __init__(self):
        self.events, self.fail_on, self._buffered = [], set(), set()

    def append(self, req, created_by=None):
        from models.govern_audit import AuditEvent

        ev = AuditEvent(**req.model_dump(), created_by=created_by)
        self.events.append(ev)
        if req.action.rsplit(".", 1)[-1] in self.fail_on:
            self._buffered.add(ev.id)
        return ev

    def was_buffered(self, event_id):
        return event_id in self._buffered

    def kinds(self):
        return [e.action.rsplit(".", 1)[-1] for e in self.events if e.id not in self._buffered]


class FakeSSM:
    def __init__(self, config: Optional[dict] = None, error: Optional[str] = None, version: int = 7):
        self.config, self.error, self.version, self.names = config, error, version, []

    def get_parameter(self, Name):  # noqa: N803
        import yaml
        from botocore.exceptions import ClientError

        self.names.append(Name)
        if self.error:
            raise ClientError({"Error": {"Code": self.error, "Message": f"{Name} in 111111111111"}}, "GetParameter")
        return {"Parameter": {"Value": yaml.safe_dump(self.config), "Version": self.version}}


class FakeBedrock:
    def __init__(self, by_model: Dict[str, Dict[str, Any]]):
        self.by_model, self.asked = by_model, []

    def get_foundation_model_availability(self, modelId):  # noqa: N803
        self.asked.append(modelId)
        return self.by_model[modelId]


AUTO = policy(policy_id="p-keys-auto", resource_kind="llm_gateway_key", action_pattern="*", mode="auto_approve")

GOOD = {"authorizationStatus": "AUTHORIZED", "entitlementAvailability": "AVAILABLE",
        "regionAvailability": "AVAILABLE", "agreementAvailability": {"status": "AVAILABLE"}}

CONFIG = {
    "model_list": [{"model_name": "nova-micro", "litellm_params": {"model": "bedrock/us.amazon.nova-micro-v1:0"}},
                   {"model_name": "claude", "litellm_params": {"model": "bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0"}}],
    "litellm_settings": {"callbacks": ["langfuse_otel"], "turn_off_message_logging": True,
                         "allow_dynamic_callback_disabling": False},
}


@pytest.fixture
def env(monkeypatch):
    """Two bindings; requests default to gateway A and OWNER, auto-approved (no policy)."""
    a, b = make_binding("gw-alpha"), make_binding("gw-beta")
    store = FakeStore(a, b)
    registry = IntegrationRegistry(store, now=lambda: NOW)
    fakes = {a.id: FakeLiteLLM(a), b.id: FakeLiteLLM(b)}
    resolvers = {a.id: secrets_for(a, master=MASTER), b.id: secrets_for(b, master="sk-master-beta")}
    ssm, bedrock = FakeSSM(CONFIG), FakeBedrock({"amazon.nova-micro-v1:0": GOOD, "anthropic.claude-haiku-4-5-20251001-v1:0": {**GOOD, "agreementAvailability": {"status": "NOT_AVAILABLE"}}})

    from secure.clients.langfuse import LangfuseClient
    from secure.clients.litellm import LiteLLMClient

    rt = routes.GatewayRuntime(
        admin=lambda bd: gw.GatewayAdmin(bd, resolve_secret=resolvers[bd.id], transport=fakes[bd.id], clock=lambda: NOW),
        litellm=lambda bd: LiteLLMClient(bd, resolve_secret=resolvers[bd.id], transport=fakes[bd.id], clock=lambda: NOW),
        langfuse=lambda bd: LangfuseClient(bd, resolve_secret=resolvers[bd.id], transport=fakes[bd.id], clock=lambda: NOW),
        ssm=lambda region: ssm, bedrock=lambda region: bedrock, now=lambda: NOW,
    )
    monkeypatch.setattr(routes, "_runtime", lambda: rt)
    monkeypatch.setattr(routes, "_registry", lambda: registry)
    gate = install_gate(monkeypatch, [AUTO])
    from secure import audit

    fake_audit = FakeAudit()
    monkeypatch.setattr(audit, "service_provider", lambda: fake_audit)
    return SimpleNamespace(a=a, b=b, store=store, lite=fakes[a.id], lite_b=fakes[b.id], gate=gate, ssm=ssm,
                           bedrock=bedrock, resolvers=resolvers, audit=fake_audit)


def _spec(**over):
    body = dict(alias="canary", models=["nova-micro"], max_budget=1.0, budget_duration="7d", duration="7d",
                rpm_limit=10, tpm_limit=20000)
    body.update(over)
    return routes.BindingKeyCreate(**body)


def _create(env, principal=OWNER, key="idem-create-0001", **over):
    return routes.create_binding_key(env.a.id, _spec(**over), fake_request(principal), key, Role.OPERATOR)


# --------------------------------------------------------------------------- listing


def test_viewer_list_shows_alias_and_suffix_only(env):
    env.lite.add(1)
    res = routes.list_binding_keys(env.a.id, fake_request(None), None, Role.VIEWER)
    assert res.state.value == "live"
    (view,) = res.data
    assert view.alias == "k1" and view.display_suffix == "...0001" and view.state == "active"
    assert view.key_id is None and view.owner is None
    dumped = res.model_dump_json()
    assert _hash(1) not in dumped and MASTER not in dumped and OWNER not in dumped


def test_operator_list_gets_the_key_id_needed_to_revoke(env):
    env.lite.add(1)
    (view,) = routes.list_binding_keys(env.a.id, fake_request(None), None, Role.OPERATOR).data
    assert view.key_id == _hash(1) and view.owner == OWNER


@pytest.mark.parametrize("fault", [500, 403, 429, TransportError("timeout")])
def test_an_upstream_failure_is_unavailable_never_no_keys(env, fault):
    env.lite.fail["/key/list"] = fault
    res = routes.list_binding_keys(env.a.id, fake_request(None), None, Role.VIEWER)
    assert res.state.value == "unavailable" and res.data is None and res.source.reason


def test_a_registry_outage_is_not_a_gateway_with_no_keys(env, monkeypatch):
    broken = IntegrationRegistry(FakeStore(fail=StoreError("store_throttled")), now=lambda: NOW)
    monkeypatch.setattr(routes, "_registry", lambda: broken)
    res = routes.list_binding_keys(env.a.id, fake_request(None), None, Role.VIEWER)
    assert res.state.value == "unavailable" and res.source.reason == "store_throttled"


def test_expired_and_blocked_keys_report_their_real_state(env):
    env.lite.add(1, expires=(NOW - timedelta(minutes=1)).isoformat())
    env.lite.add(2, blocked=True)
    states = {v.alias: v.state for v in routes.list_binding_keys(env.a.id, fake_request(None), None, Role.VIEWER).data}
    assert states == {"k1": "expired", "k2": "blocked"}


def test_each_gateway_uses_its_own_master_secret(env):
    routes.list_binding_keys(env.b.id, fake_request(None), None, Role.VIEWER)
    assert env.resolvers[env.b.id].requested == [env.b.master_secret_arn]
    assert env.resolvers[env.a.id].requested == []
    assert env.lite.calls == [] and env.lite_b.calls[0]["auth"] == "Bearer sk-master-beta"


# --------------------------------------------------------------------------- create


@pytest.mark.parametrize("bad", [
    {"max_budget": 0}, {"max_budget": 5000}, {"rpm_limit": 0}, {"tpm_limit": None}, {"models": []},
    {"duration": "365d"}, {"team_id": "team-x"}, {"metadata": {"allow_client_message_redaction_opt_out": True}},
    {"guardrails": []}, {"key": "sk-chosen"}, {"disable_global_guardrails": True},
])
def test_create_refuses_unbounded_or_client_controlled_fields(bad):
    with pytest.raises(ValidationError):
        _spec(**bad)


def test_create_refuses_a_model_the_gateway_does_not_serve(env):
    with pytest.raises(HTTPException) as e:
        _create(env, models=["gpt-unknown"])
    assert e.value.status_code == 400 and "/key/generate" not in env.lite.paths()


def test_create_refuses_when_served_models_cannot_be_read(env):
    env.lite.fail["/v1/models"] = 503
    with pytest.raises(HTTPException) as e:
        _create(env)
    assert e.value.status_code == 503 and "/key/generate" not in env.lite.paths()


def test_create_without_idempotency_key_is_refused(env):
    with pytest.raises(HTTPException) as e:
        routes.create_binding_key(env.a.id, _spec(), fake_request(OWNER), None, Role.OPERATOR)
    assert e.value.status_code == 400


def test_create_sends_only_server_built_bounds_and_shows_the_key_once(env):
    out = _create(env)
    assert out["status"] == "created" and out["key"] == PLAIN and out["show_once"] is True
    (gen,) = [c for c in env.lite.calls if c["path"] == "/key/generate"]
    assert gen["body"] == {
        "key_alias": "canary", "models": ["nova-micro"], "max_budget": 1.0, "budget_duration": "7d", "duration": "7d",
        "rpm_limit": 10, "tpm_limit": 20000,
        "metadata": {gw.CK_OWNER: OWNER, gw.CK_MANAGED: True, gw.CK_INTEGRATION: env.a.id, gw.CK_GATEWAY: "gw-alpha"},
    }
    assert gen["auth"] == f"Bearer {MASTER}"
    # The approval row is durable: neither the plaintext nor the master key may be in it.
    stored = json.dumps(list(env.gate.table.rows.values()), default=str)
    assert PLAIN not in stored and MASTER not in stored
    # A replay of the same command never shows the key again.
    again = _create(env)
    assert again["status"] == "already_executed" and PLAIN not in json.dumps(again)
    assert [c["path"] for c in env.lite.calls].count("/key/generate") == 1


def test_a_policy_that_requires_approval_issues_nothing_until_the_requester_returns(env):
    from secure import commands

    env.gate.policies.policies = [policy(policy_id="p-keys", resource_kind="llm_gateway_key", action_pattern="*")]
    pending = _create(env)
    assert pending.status_code == 202 and "/key/generate" not in env.lite.paths()
    body = json.loads(pending.body)
    intent_id = body["approval_request_id"]
    assert body["write_only_fields"] == [routes.KEY_RECIPIENT]

    commands.cast_vote(SimpleNamespace(principal=ADMIN, role=Role.ADMIN), intent_id, "approve")
    with pytest.raises(commands.InputsRequired):  # the approver's dispatch cannot receive the key
        commands.dispatch(intent_id)
    assert "/key/generate" not in env.lite.paths()

    done = _create(env)  # the requester resubmits with the same Idempotency-Key
    assert done["key"] == PLAIN and [c["path"] for c in env.lite.calls].count("/key/generate") == 1


def test_no_matching_policy_queues_instead_of_issuing(env):
    env.gate.policies.policies = []  # the engine fails closed on a gap
    pending = _create(env)
    assert pending.status_code == 202 and "/key/generate" not in env.lite.paths()


def test_a_policy_deny_issues_nothing(env):
    env.gate.policies.policies = [policy(policy_id="p-no", resource_kind="llm_gateway_key", action_pattern="*", mode="deny")]
    with pytest.raises(HTTPException) as e:
        _create(env)
    assert e.value.status_code == 403 and "/key/generate" not in env.lite.paths()


def test_an_ambiguous_generate_is_unknown_not_retried(env):
    env.lite.fail["/key/generate"] = 502
    with pytest.raises(HTTPException) as e:
        _create(env)
    assert e.value.status_code == 502 and e.value.detail["code"] == "outcome_unknown"
    with pytest.raises(HTTPException) as again:
        _create(env)
    assert again.value.status_code == 409  # reconcile required, never a second generate
    assert [c["path"] for c in env.lite.calls].count("/key/generate") == 1


# --------------------------------------------------------------------------- revoke / rotate


def _revoke(env, key_id, principal=OWNER, role=Role.OPERATOR, idem="idem-revoke-0001"):
    return routes.revoke_binding_key(env.a.id, key_id, fake_request(principal), idem, role)


def _rotate(env, key_id, principal=OWNER, role=Role.OPERATOR, idem="idem-rotate-0001"):
    return routes.rotate_binding_key(env.a.id, key_id, fake_request(principal), idem, role)


def test_only_the_owner_or_an_admin_can_revoke(env):
    h = env.lite.add(1)
    with pytest.raises(HTTPException) as e:
        _revoke(env, h, principal=OTHER)
    assert e.value.status_code == 403 and "/key/delete" not in env.lite.paths()
    assert _revoke(env, h, principal=ADMIN, role=Role.ADMIN)["status"] == "revoked"


def test_revoke_is_confirmed_by_read_back(env):
    h = env.lite.add(1)
    assert _revoke(env, h) == {"status": "revoked", "key_id": h, "audit": "recorded"}
    assert env.lite.paths()[-2:] == ["/key/delete", "/key/info"]
    with pytest.raises(HTTPException) as e:  # a revoked key is gone, not "active"
        _revoke(env, h, idem="idem-revoke-0002")
    assert e.value.status_code == 404


def test_another_gateways_key_cannot_be_reached_through_this_binding(env):
    h = env.lite.add(1, metadata={gw.CK_OWNER: OWNER, gw.CK_MANAGED: True, gw.CK_INTEGRATION: env.b.id})
    with pytest.raises(HTTPException) as e:
        _revoke(env, h)
    assert e.value.status_code == 404


def test_an_unmanaged_key_is_admin_only(env):
    h = env.lite.add(1, metadata={})
    with pytest.raises(HTTPException) as e:
        _revoke(env, h)
    assert e.value.status_code == 403


def test_rotate_carries_remaining_budget_and_lifetime_and_revokes_the_old_key(env):
    h = env.lite.add(1, spend=0.25)
    out = _rotate(env, h)
    assert out["status"] == "rotated" and out["old_key_revoked"] is True and out["key"] == PLAIN
    (gen,) = [c["body"] for c in env.lite.calls if c["path"] == "/key/generate"]
    assert gen["max_budget"] == 0.75  # never refilled
    assert gen["duration"] == f"{3 * 86400}s"  # never extended
    assert gen["models"] == ["nova-micro"] and gen["rpm_limit"] == 10 and gen["tpm_limit"] == 20000
    assert gen["metadata"][gw.CK_ROTATED_FROM] == h
    assert h in env.lite.deleted


def test_rotate_refuses_an_exhausted_budget(env):
    h = env.lite.add(1, spend=1.0)
    with pytest.raises(HTTPException) as e:
        _rotate(env, h)
    assert e.value.status_code == 409 and "/key/generate" not in env.lite.paths()


def _rotation_withheld(env, h, exc):
    assert exc.value.status_code == 502 and exc.value.detail["code"] == "rotation_incomplete"
    assert PLAIN not in json.dumps(exc.value.detail)
    ledger = exc.value.detail["ledger"]
    assert ledger["old_key_id"] == h and ledger["old_key_revoked"] is False
    return ledger


def test_rotate_withholds_the_replacement_when_the_old_key_cannot_be_revoked(env):
    h = env.lite.add(1)
    env.lite.fail["/key/delete"] = 500
    with pytest.raises(HTTPException) as e:
        _rotate(env, h)
    ledger = _rotation_withheld(env, h, e)
    assert ledger["replacement_revoked"] is False  # the cleanup delete failed too: reconcile
    msg = e.value.detail["message"]
    assert "NOT confirmed" in msg and "may still be active" in msg and "withheld and revoked" not in msg
    assert env.audit.kinds()[-1] == "unknown"
    with pytest.raises(HTTPException) as again:  # never blindly retried
        _rotate(env, h)
    assert again.value.status_code == 409
    assert env.lite.paths().count("/key/generate") == 1


def test_rotate_believes_the_read_back_not_the_delete_response(env):
    h = env.lite.add(1)
    env.lite.ghost_delete.add(h)  # delete says deleted, the key is still active
    with pytest.raises(HTTPException) as e:
        _rotate(env, h)
    ledger = _rotation_withheld(env, h, e)
    assert ledger["replacement_revoked"] is True and ledger["replacement_key_id"] in env.lite.deleted
    assert "revocation was confirmed" in e.value.detail["message"]
    assert h in env.lite.keys  # old key untouched; only the withheld replacement was removed


def test_rotation_never_exceeds_the_remaining_budget(env):
    h = env.lite.add(1, max_budget=5.0, spend=4.5)
    _rotate(env, h)
    (gen,) = [c["body"] for c in env.lite.calls if c["path"] == "/key/generate"]
    assert gen["max_budget"] == 0.5 and h in env.lite.deleted


def test_revoke_with_an_unconfirmed_read_back_is_unknown_and_not_retried(env):
    h = env.lite.add(1)
    env.lite.ghost_delete.add(h)
    with pytest.raises(HTTPException) as e:
        _revoke(env, h)
    assert e.value.status_code == 502 and e.value.detail["code"] == "outcome_unknown"
    with pytest.raises(HTTPException) as again:
        _revoke(env, h)
    assert again.value.status_code == 409 and env.lite.paths().count("/key/delete") == 1


def test_a_gateway_outage_during_revoke_is_unknown_and_not_retried(env):
    h = env.lite.add(1)
    env.lite.fail["/key/delete"] = TransportError("timeout")
    with pytest.raises(HTTPException) as e:
        _revoke(env, h)
    assert e.value.status_code == 502
    with pytest.raises(HTTPException) as again:
        _revoke(env, h)
    assert again.value.status_code == 409


def test_a_key_revoked_while_its_approval_waited_is_not_touched(env):
    from secure import commands

    env.gate.policies.policies = [policy(policy_id="p-keys", resource_kind="llm_gateway_key", action_pattern="*")]
    h = env.lite.add(1)
    pending = _revoke(env, h)
    intent_id = json.loads(pending.body)["approval_request_id"]
    env.lite.deleted[h] = env.lite.keys.pop(h)  # someone else revoked it meanwhile
    commands.cast_vote(SimpleNamespace(principal=ADMIN, role=Role.ADMIN), intent_id, "approve")
    with pytest.raises(commands.RevisionMismatch):
        commands.dispatch(intent_id)
    assert "/key/delete" not in env.lite.paths()


def test_the_model_allowlist_is_revalidated_at_execution(env):
    from secure import commands

    env.gate.policies.policies = [policy(policy_id="p-keys", resource_kind="llm_gateway_key", action_pattern="*")]
    intent_id = json.loads(_create(env).body)["approval_request_id"]
    commands.cast_vote(SimpleNamespace(principal=ADMIN, role=Role.ADMIN), intent_id, "approve")
    env.lite.served = ["nova-lite"]  # nova-micro withdrawn while the request waited
    # Execute the approved intent directly (the route would also refuse before dispatch).
    with pytest.raises(commands.DefinitiveFailure) as e:
        commands.dispatch(intent_id, transient={routes.KEY_RECIPIENT: True})
    assert e.value.status_code == 409 and e.value.result["code"] == "model_not_served"
    assert "/key/generate" not in env.lite.paths()


def test_keys_are_actor_scoped_and_never_claim_a_team(env):
    out = _create(env)
    assert out["scope"] == "actor"
    (gen,) = [c["body"] for c in env.lite.calls if c["path"] == "/key/generate"]
    assert "team_id" not in gen and "user_id" not in gen


# --------------------------------------------------------------------------- legacy write paths


def test_the_legacy_config_write_is_closed_before_any_aws_call(env, monkeypatch):
    called = []
    monkeypatch.setattr(routes.aws_clients, "client", lambda *a, **k: called.append(a))
    monkeypatch.setattr(routes, "_get_instance_by_id", lambda gid: called.append(gid))
    with pytest.raises(HTTPException) as e:
        routes.update_config("g", routes.ConfigUpdate(config_yaml="model_list: []\n"))
    assert e.value.status_code == 503 and e.value.detail["code"] == "approval_gate_not_configured" and called == []


def test_a_securestring_config_is_unsupported_not_parsed(env, monkeypatch):
    monkeypatch.setattr(env.ssm, "get_parameter", lambda Name: {"Parameter": {"Type": "SecureString", "Value": "AQICAH...", "Version": 2}})
    res = routes.get_binding_telemetry(env.a.id)
    assert res.state.value == "unavailable" and res.source.reason == "config_securestring_unsupported"


# --------------------------------------------------------------------------- telemetry contracts (offline)


def _playground(env, monkeypatch, headers=None, **body):
    sent = {}

    def fake_fetch(url, *, method, body, headers, timeout, require_ok):
        sent.update(url=url, body=json.loads(body), headers=headers)
        return SimpleNamespace(status=200, json=lambda: {"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(routes, "_gateway_fetch", fake_fetch)
    monkeypatch.setattr(routes, "authenticated_principal", lambda r: r.headers.get("x-test-principal"))
    req = routes.BindingPlaygroundRequest(model="nova-micro", messages=[{"role": "user", "content": "PII-MARKER-4242"}],
                                          virtual_key="sk-scoped", **body)
    request = SimpleNamespace(headers={"x-test-principal": OWNER, **(headers or {})})
    return routes.binding_playground(env.a.id, req, request), sent


def test_playground_stamps_server_side_request_id_and_test_provenance(env, monkeypatch):
    out, sent = _playground(env, monkeypatch)
    stamp = sent["body"]["metadata"]["spend_logs_metadata"]
    assert stamp["ck_is_test"] is True and stamp["ck_integration_id"] == env.a.id
    assert stamp["ck_request_id"].startswith("ck-") and out["ck_request_id"] == stamp["ck_request_id"]
    assert sent["headers"]["Authorization"] == "Bearer sk-scoped" and MASTER not in json.dumps(sent)


@pytest.mark.parametrize("extra", [{"metadata": {"ck_is_test": False}}, {"litellm_disabled_callbacks": ["langfuse_otel"]},
                                   {"user": "someone-else"}, {"guardrails": []}, {"turn_off_message_logging": False}])
def test_playground_refuses_client_telemetry_or_attribution_overrides(extra):
    with pytest.raises(ValidationError):
        routes.BindingPlaygroundRequest(model="m", messages=[{"role": "user", "content": "x"}], virtual_key="k", **extra)


def test_playground_never_forwards_a_client_callback_disable_header(env, monkeypatch):
    _, sent = _playground(env, monkeypatch, headers={"x-litellm-disable-callbacks": "langfuse_otel",
                                                     "litellm-disable-message-redaction": "true"})
    assert set(sent["headers"]) == {"Content-Type", "Authorization"}


def test_prompt_content_reaches_no_log_or_audit(env, monkeypatch, caplog):
    import logging

    with caplog.at_level(logging.DEBUG):
        _playground(env, monkeypatch)
        _create(env)
    assert "PII-MARKER-4242" not in caplog.text
    assert "PII-MARKER-4242" not in json.dumps([e.model_dump() for e in env.audit.events], default=str)


def test_a_langfuse_outage_keeps_usage_from_litellm_and_says_traces_are_unavailable(env):
    env.lite.spend_rows = [{"request_id": "att-1", "model": "nova-micro", "prompt_tokens": 3, "completion_tokens": 2,
                            "total_tokens": 5, "spend": 0.001, "startTime": NOW.isoformat(), "endTime": NOW.isoformat(),
                            "metadata": {}}]
    res = routes.get_binding_usage(env.a.id, 7)  # Langfuse answers 503 in this fixture
    assert res.state.value == "live" and res.data.production.total_tokens == 5
    assert res.data.trace_coverage.state.value == "unavailable" and res.data.trace_coverage.attempts_traced is None



# --------------------------------------------------------------------------- readback


def test_telemetry_posture_reads_the_bindings_own_parameter(env):
    res = routes.get_binding_telemetry(env.a.id)
    assert env.ssm.names == [env.a.config_parameter_arn]
    assert res.state.value == "live"
    assert res.data["compliant"] is True and res.data["desired_revision"] == 7
    assert res.data["rollout_state"] == "unknown" and res.data["tracing"] == "unverified"


def test_telemetry_flags_double_trace_and_message_logging(env):
    env.ssm.config = {"litellm_settings": {"callbacks": ["langfuse_otel"], "success_callback": ["langfuse"]}}
    issues = routes.get_binding_telemetry(env.a.id).data["issues"]
    assert issues == ["legacy_langfuse_callback_enabled", "message_logging_on", "dynamic_callback_disabling_allowed"]


def test_telemetry_read_failure_is_unavailable_and_leaks_no_arn(env):
    env.ssm.error = "AccessDeniedException"
    res = routes.get_binding_telemetry(env.a.id)
    assert res.state.value == "unavailable" and res.source.reason == "config_access_denied"
    assert "111111111111" not in res.model_dump_json()


def test_models_distinguish_available_configured_and_permission_denied(env):
    env.lite.served = ["nova-micro"]
    res = routes.list_binding_models(env.a.id)
    by = {m.model: m for m in res.data}
    assert by["nova-micro"].state == "available"
    assert by["claude"].state == "permission_denied" and by["claude"].access_reason == "agreement_not_accepted"
    assert by["claude"].served is False and by["claude"].configured is True


def test_models_without_served_list_are_partial_not_available(env):
    env.lite.fail["/v1/models"] = 500
    res = routes.list_binding_models(env.a.id)
    assert res.state.value == "partial"
    assert {m.state for m in res.data} == {"unverified", "permission_denied"}


def test_usage_failure_is_unavailable_never_zero(env):
    env.lite.fail["/spend/logs/v2"] = 500
    res = routes.get_binding_usage(env.a.id, 7)
    assert res.state.value == "unavailable" and res.data is None


# --------------------------------------------------------------------------- legacy GET


def test_listing_legacy_instances_never_writes(monkeypatch):
    puts = []

    class Table:
        def scan(self, **kw):
            return {"Items": []}

        def put_item(self, **kw):
            puts.append(kw)

    monkeypatch.delenv("LOCAL_MODE", raising=False)
    monkeypatch.setenv("LLM_GATEWAY_ENDPOINT", "https://gw.example.com")
    monkeypatch.setattr(routes.settings, "DEPLOYMENTS_TABLE_NAME", "deployments", raising=False)
    monkeypatch.setattr(routes.aws_clients, "resource", lambda *a, **k: SimpleNamespace(Table=lambda n: Table()))
    monkeypatch.setattr(routes, "_gateway_fetch", lambda *a, **k: SimpleNamespace(status=200))
    assert routes._list_instances_internal() == []
    assert puts == []


# --------------------------------------------------------------------------- strict audit


def test_every_key_command_is_durably_audited_without_the_key(env):
    out = _create(env)
    assert env.audit.kinds() == ["requested", "started", "succeeded"] and out["audit"] == "recorded"
    trail = json.dumps([e.model_dump() for e in env.audit.events], default=str)
    assert PLAIN not in trail and MASTER not in trail and env.a.gateway_endpoint not in trail
    assert all(json.loads(e.decision_context)["source"] == "ck-llm-gateway" for e in env.audit.events)


def test_an_unauditable_request_is_withdrawn_and_issues_nothing(env):
    env.audit.fail_on = {"requested"}
    with pytest.raises(HTTPException) as e:
        _create(env)
    assert e.value.status_code == 503 and e.value.detail["code"] == "audit_unavailable"
    assert "/key/generate" not in env.lite.paths()
    (row,) = env.gate.table.rows.values()
    # An auto-approved intent cannot be cancelled; it stays unexecuted, and any later run
    # still needs a durable STARTED event first.
    assert row["execution_state"] == "none"


def test_an_unauditable_pending_request_is_withdrawn(env):
    env.gate.policies.policies = [policy(policy_id="p-keys", resource_kind="llm_gateway_key", action_pattern="*")]
    env.audit.fail_on = {"requested"}
    with pytest.raises(HTTPException):
        _create(env)
    (row,) = env.gate.table.rows.values()
    assert row["status"] == "cancelled"


def test_an_unauditable_start_writes_nothing_to_the_gateway(env):
    h = env.lite.add(1)
    env.audit.fail_on = {"started"}
    with pytest.raises(HTTPException) as e:
        _revoke(env, h)
    assert e.value.status_code == 503 and e.value.detail["written"] is False
    assert "/key/delete" not in env.lite.paths() and h in env.lite.keys


def test_a_final_audit_failure_reports_incomplete_and_never_repeats(env):
    h = env.lite.add(1)
    env.audit.fail_on = {"succeeded"}
    out = _revoke(env, h)
    assert out["status"] == "revoked" and out["audit"] == "incomplete"
    assert env.lite.paths().count("/key/delete") == 1


def test_an_ambiguous_outcome_is_audited_unknown(env):
    env.lite.fail["/key/generate"] = 502
    with pytest.raises(HTTPException):
        _create(env)
    assert env.audit.kinds() == ["requested", "started", "unknown"]
