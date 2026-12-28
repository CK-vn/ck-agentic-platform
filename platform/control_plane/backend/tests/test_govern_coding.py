"""Pilot coding control plane: enrollment, device auth, tenant scope, policy, sessions, events.

Synthetic fixtures only. DynamoDB uses moto. The JWT tests sign local tokens, and the gateway
adapter is replaced with a fake.
"""

from __future__ import annotations

import json
import sys
import types
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

import boto3
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from moto import mock_aws

from api.routes import govern_coding as routes, govern_coding_evidence
from core import rbac
from core.config import settings
from models.govern_coding import KIRO_HARNESSES
from services import govern_coding_service as svc

BASE = "/govern/coding"
TENANT = "pilot-t"
CLAIMS = {
    "dev-a": {"sub": "sub-a", "cognito:groups": []},
    "dev-b": {"sub": "sub-b", "cognito:groups": []},
    "op": {"sub": "sub-op", "cognito:groups": ["operator"]},
    "outsider": {"sub": "sub-x", "cognito:groups": ["admin"]},
}


def who(name: str) -> dict:
    return {"Authorization": f"Bearer {name}"}


@dataclass
class Ready:
    ready: bool = True
    code: str = "ok"
    model_route: str = "gateway"
    model: Optional[str] = "model-1"


@dataclass
class Grant:
    binding: dict
    base_url: str = "https://gateway.invalid"
    model: str = "model-1"
    api_key: str = "sk-synthetic-plaintext"
    expires_at: str = "2099-01-01T00:00:00Z"


class FakeGateway:
    """The port the service calls. `GatewayPort` adapts the real module to this shape."""

    def __init__(self):
        self.calls, self.revoke_states, self.issue_error, self.on_issue = [], [], None, None
        self.ready = Ready()

    def readiness(self, harness, version):
        if harness in KIRO_HARNESSES:
            return Ready(model_route="native", model=None)
        return self.ready

    def reserve(self, session_id, developer, harness):
        self.calls.append(("reserve", session_id, developer, harness))
        return {"session_id": session_id, "stage": "reserved"}

    def issue(self, session_id, developer, harness, binding, version):
        self.calls.append(("issue", session_id))
        if self.on_issue:
            self.on_issue(session_id)
        if self.issue_error:
            raise self.issue_error
        return Grant({"session_id": session_id, "stage": "issued", "key_id": "k" * 64})

    def revoke(self, binding, requested_by=None):
        self.calls.append(("revoke", binding["session_id"], binding["stage"], requested_by))
        return self.revoke_states.pop(0) if self.revoke_states else "Confirmed"

    def names(self):
        return [c[0] for c in self.calls]


@pytest.fixture
def env(monkeypatch):
    monkeypatch.delenv("CK_CODING_PAUSE_ISSUANCE", raising=False)
    for k, v in {"CODING_TABLE_NAME": "coding", "CODING_PILOT_TENANT": TENANT,
                 "CODING_PILOT_SUBJECTS": "sub-a, sub-b,sub-op", "AWS_REGION": "us-east-1",
                 "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test"}.items():
        monkeypatch.setenv(k, v)

    def decode(token):
        if token not in CLAIMS:
            raise ValueError("bad token")
        return CLAIMS[token]

    monkeypatch.setattr(routes, "_decode_jwt", decode)
    with mock_aws():
        boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName="coding", BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}])
        yield monkeypatch


@pytest.fixture
def gw(env):
    fake = FakeGateway()
    env.setattr(svc, "gateway_provider", lambda: fake)
    return fake


@pytest.fixture
def http(env):
    app = FastAPI()
    app.include_router(routes.router)
    app.include_router(govern_coding_evidence.router)
    return TestClient(app)


def table():
    return boto3.resource("dynamodb", region_name="us-east-1").Table("coding")


def everything() -> str:
    return json.dumps(table().scan()["Items"], default=str)


def enroll(http, dev="dev-a", name="laptop"):
    code = http.post(f"{BASE}/enrollments", json={"device_name": name}, headers=who(dev)).json()["code"]
    return http.post(f"{BASE}/enrollments/exchange", json={"code": code}).json()


def publish(http, version=0, harnesses=("claude-code", "codex-cli", "kiro-cli"), policy_id="pilot", **extra):
    body = {"expected_version": version, "display_name": "Pilot", "harnesses": list(harnesses),
            "models": ["model-1"], "allowed_tier": "read_write", **extra}
    return http.post(f"{BASE}/policies/{policy_id}/publish", json=body, headers=who("op"))


def open_session(http, device, harness="claude-code"):
    return http.post(f"{BASE}/sessions", headers=who(device["device_token"]),
                     json={"device_id": device["device_id"], "harness": harness, "version": "1.0.0"})


def state_of(http, session_id):
    items = http.get(f"{BASE}/sessions", headers=who("op")).json()["items"]
    return next(s["state"] for s in items if s["session_id"] == session_id)


# --- configuration and human identity ----------------------------------------


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.parametrize("invalid_claim", [None, "iss", "aud", "exp"])
def test_pilot_checks_cognito_issuer_audience_and_expiry(env, http, signing_key, invalid_claim):
    env.setattr(routes, "_decode_jwt", rbac._decode_jwt)
    env.setattr(rbac, "_get_jwks_client", lambda _: None)
    env.setattr(rbac, "_signing_key_for_token",
                lambda *_: types.SimpleNamespace(key=signing_key.public_key()))
    env.setattr(settings, "COGNITO_USER_POOL_ID", "us-east-1_synthetic")
    env.setattr(settings, "COGNITO_REGION", "us-east-1")
    env.setattr(settings, "COGNITO_CLIENT_ID", "synthetic-pilot-client")
    now = datetime.now(timezone.utc)
    claims = {"sub": "sub-op", "cognito:groups": ["operator"], "iss": rbac._issuer(),
              "aud": settings.COGNITO_CLIENT_ID, "exp": now + timedelta(minutes=5)}
    invalid_values = {"iss": "https://other-pool.invalid", "aud": "other-client",
                      "exp": now - timedelta(minutes=5)}
    if invalid_claim:
        claims[invalid_claim] = invalid_values[invalid_claim]
    token = jwt.encode(claims, signing_key, algorithm="RS256")

    response = http.get(f"{BASE}/devices", headers=who(token))
    if invalid_claim:
        assert (response.status_code, response.json()) == (401, {"detail": {"code": "invalid_token"}})
    else:
        assert response.status_code == 200


def test_pause_blocks_issuance_but_preserves_active_grants_and_operator_revoke(env, http, gw):
    env.setenv("CK_CODING_MCP_API_BASE_URL", "https://api.example.test/api/v1")
    device = enroll(http)
    pending = http.post(f"{BASE}/enrollments", headers=who("dev-a"), json={"device_name": "spare"}).json()
    assert publish(http, mcp_enabled=True).status_code == 200
    active = open_session(http, device).json()
    session_id = active["session_id"]
    session_url = f"{BASE}/sessions/{session_id}"
    mcp_headers = who(active["mcp_gateway"]["token"])
    tools_list = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    before = everything()

    env.setenv("CK_CODING_PAUSE_ISSUANCE", "true")
    for response in (
        http.post(f"{BASE}/enrollments", headers=who("op"), json={"device_name": "blocked"}),
        http.post(f"{BASE}/enrollments/exchange", json={"code": pending["code"]}),
        open_session(http, device),
    ):
        assert (response.status_code, response.json()) == (503, {"detail": {"code": "coding_issuance_paused"}})
    assert everything() == before
    assert gw.names() == ["reserve", "issue"]
    assert state_of(http, session_id) == "active"
    assert http.post(f"{session_url}/mcp", json=tools_list, headers=mcp_headers).status_code == 200

    revoke = http.post(f"{session_url}/revoke", headers=who("op"))
    assert (revoke.status_code, revoke.json()) == (200, {"state": "revoked"})
    assert gw.calls[-1] == ("revoke", session_id, "issued", "sub-op")
    denied = http.post(f"{session_url}/mcp", json=tools_list, headers=mcp_headers)
    assert (denied.status_code, denied.json()) == (403, {"detail": {"code": "coding_session_inactive"}})
    events = http.get(f"{session_url}/events", headers=who("op"))
    assert events.status_code == 200
    assert any(event["type"] == "revoke_result" and event["data"]["state"] == "revoked"
               for event in events.json()["items"])

    env.setenv("CK_CODING_PAUSE_ISSUANCE", "false")
    assert http.post(f"{BASE}/enrollments/exchange", json={"code": pending["code"]}).status_code == 200
    assert open_session(http, device).status_code == 200


def test_offboard_blocks_stale_identity_and_revokes_device_and_session(env, http, gw):
    env.setenv("CK_CODING_MCP_API_BASE_URL", "https://api.example.test/api/v1")
    assert publish(http, mcp_enabled=True).status_code == 200
    device = enroll(http)
    pending = http.post(f"{BASE}/enrollments", headers=who("dev-a"), json={"device_name": "spare"}).json()
    active = open_session(http, device).json()
    session_id = active["session_id"]
    session_url = f"{BASE}/sessions/{session_id}"
    device_url = f"{BASE}/devices/{device['device_id']}"
    device_revoke_url = f"{device_url}/revoke"
    mcp_headers = who(active["mcp_gateway"]["token"])
    tools_list = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

    assert http.post(f"{session_url}/mcp", json=tools_list, headers=mcp_headers).status_code == 200
    assert http.post(device_revoke_url, headers=who("dev-a")).status_code == 403
    assert http.post(f"{session_url}/revoke", headers=who("dev-a")).status_code == 403
    assert http.get(f"{session_url}/events", headers=who("dev-b")).status_code == 404
    with env.context() as other_tenant:
        other_tenant.setenv("CODING_PILOT_TENANT", "other")
        assert http.post(device_revoke_url, headers=who("op")).status_code == 404
    assert gw.names() == ["reserve", "issue"]

    # The IdP stops new sign-ins first. The already-issued JWT still maps to the pilot.
    assert http.get(f"{BASE}/devices", headers=who("dev-a")).status_code == 200
    env.setenv("CODING_PILOT_SUBJECTS", "sub-b,sub-op")
    stale_jwt = http.post(f"{BASE}/enrollments", headers=who("dev-a"), json={"device_name": "replacement"})
    stale_code = http.post(f"{BASE}/enrollments/exchange", json={"code": pending["code"]})
    stale_mcp = http.post(f"{session_url}/mcp", json=tools_list, headers=mcp_headers)
    for response in (stale_jwt, stale_code, stale_mcp, open_session(http, device)):
        assert (response.status_code, response.json()) == (403, {"detail": {"code": "not_in_coding_pilot"}})

    revoke = http.post(device_revoke_url, headers=who("op"))
    assert (revoke.status_code, revoke.json()) == (
        200, {"state": "revoked", "sessions": [{"session_id": session_id, "state": "revoked"}]},
    )
    assert gw.calls[-1] == ("revoke", session_id, "issued", "sub-op")
    stale_device = open_session(http, device)
    assert (stale_device.status_code, stale_device.json()) == (401, {"detail": {"code": "device_credential_invalid"}})
    assert http.get(f"{session_url}/events", headers=who("op")).status_code == 200


@pytest.mark.parametrize("missing", ["CODING_TABLE_NAME", "CODING_PILOT_TENANT"])
def test_unconfigured_pilot_is_a_visible_503(env, http, missing):
    env.delenv(missing)
    r = http.get(f"{BASE}/devices", headers=who("op"))
    assert (r.status_code, r.json()["detail"]["code"]) == (503, "coding_pilot_not_configured")


def test_empty_allowlist_denies_everyone(env, http):
    env.setenv("CODING_PILOT_SUBJECTS", "")
    assert http.get(f"{BASE}/devices", headers=who("op")).status_code == 403


def test_subject_outside_allowlist_is_denied_even_as_admin(http):
    assert http.get(f"{BASE}/devices", headers=who("outsider")).status_code == 403


def test_dev_auth_never_supplies_identity_or_role(env, http):
    env.setattr(settings, "USE_DEV_AUTH", True)
    env.setattr(settings, "ENVIRONMENT", "development")
    spoof = {"x-user-email": "admin@example.com", "x-user-role": "admin"}
    assert http.get(f"{BASE}/devices", headers=spoof).status_code == 401
    assert http.get(f"{BASE}/devices", headers={**spoof, **who("garbage")}).status_code == 401
    # A valid viewer token plus spoofed headers stays a viewer.
    r = http.post(f"{BASE}/policies/p/publish", headers={**spoof, **who("dev-a")},
                  json={"expected_version": 0, "display_name": "x", "harnesses": ["claude-code"]})
    assert r.status_code == 403


# --- enrollment and device credentials ---------------------------------------


def test_enrollment_code_works_once_and_only_hashes_are_stored(http):
    code = http.post(f"{BASE}/enrollments", json={"device_name": "laptop"}, headers=who("dev-a")).json()["code"]
    first = http.post(f"{BASE}/enrollments/exchange", json={"code": code})
    assert first.status_code == 200 and set(first.json()) == {"device_id", "device_token", "expires_at"}
    assert http.post(f"{BASE}/enrollments/exchange", json={"code": code}).status_code == 401
    stored = everything()
    assert code not in stored and first.json()["device_token"] not in stored
    assert first.json()["device_token"].split(".", 1)[1] not in stored


def test_concurrent_exchange_of_one_code_enrolls_one_device(env, http):
    code = http.post(f"{BASE}/enrollments", json={"device_name": "laptop"}, headers=who("dev-a")).json()["code"]
    store = svc.CodingService.from_env()
    record = store.pending_enrollment(code)  # both callers saw it unconsumed
    store.exchange(code, record)
    with pytest.raises(svc.CodingError) as err:
        store.exchange(code, record)
    assert err.value.status == 401
    assert len(http.get(f"{BASE}/devices", headers=who("op")).json()["items"]) == 1


def test_expired_code_is_refused_by_the_exchange_write_itself(env, http):
    code = http.post(f"{BASE}/enrollments", json={"device_name": "laptop"}, headers=who("dev-a")).json()["code"]
    store = svc.CodingService.from_env()
    record = store.pending_enrollment(code)
    env.setattr(svc, "now_epoch", lambda: int(record["expires_at_epoch"]) + 1)
    with pytest.raises(svc.CodingError):
        store.exchange(code, record)
    assert http.post(f"{BASE}/enrollments/exchange", json={"code": code}).status_code == 401
    assert http.get(f"{BASE}/devices", headers=who("op")).json()["items"] == []


def test_removed_subject_loses_device_access(env, http):
    device = enroll(http)
    env.setenv("CODING_PILOT_SUBJECTS", "sub-op")
    r = http.post(f"{BASE}/devices/{device['device_id']}/heartbeat", headers=who(device["device_token"]),
                  json={"harnesses": []})
    assert r.status_code == 403


def test_device_credential_is_accepted_only_for_its_own_device(env, http):
    a, b = enroll(http), enroll(http, "dev-b")
    beat = {"harnesses": [{"harness": "claude-code", "version": "1.0.0"}], "applied_policy_version": 1}
    url = f"{BASE}/devices/{a['device_id']}/heartbeat"
    assert http.post(url, json=beat, headers=who(a["device_token"])).status_code == 200
    assert http.post(url, json=beat, headers=who(b["device_token"])).status_code == 403
    forged = f"ckd_{a['device_id']}.{b['device_token'].split('.', 1)[1]}"
    assert http.post(url, json=beat, headers=who(forged)).status_code == 401
    assert http.post(url, json=beat, headers=who("op")).status_code == 401
    assert http.post(url, json=beat).status_code == 401
    env.setattr(svc, "now_epoch", lambda: 4_102_444_800)
    assert http.post(url, json=beat, headers=who(a["device_token"])).status_code == 401


def test_device_registry_is_owner_scoped_and_tenant_scoped(env, http):
    a = enroll(http)
    enroll(http, "dev-b")
    http.post(f"{BASE}/devices/{a['device_id']}/heartbeat", headers=who(a["device_token"]),
              json={"harnesses": [{"harness": "codex-cli", "version": "2"}]})
    mine = http.get(f"{BASE}/devices", headers=who("dev-a")).json()["items"]
    assert [d["device_id"] for d in mine] == [a["device_id"]]
    assert mine[0]["owner"] == "sub-a" and mine[0]["harnesses"] == [{"harness": "codex-cli", "version": "2"}]
    assert mine[0]["last_seen_at"] and mine[0]["report_source"] == "device"
    assert "token_hash" not in mine[0]
    assert len(http.get(f"{BASE}/devices", headers=who("op")).json()["items"]) == 2
    env.setenv("CODING_PILOT_TENANT", "other")
    assert http.get(f"{BASE}/devices", headers=who("op")).json()["items"] == []
    r = http.post(f"{BASE}/devices/{a['device_id']}/heartbeat", headers=who(a["device_token"]), json={"harnesses": []})
    assert r.status_code == 401


def test_a_code_from_another_tenant_is_refused(env, http):
    code = http.post(f"{BASE}/enrollments", json={"device_name": "laptop"}, headers=who("dev-a")).json()["code"]
    env.setenv("CODING_PILOT_TENANT", "other")
    assert http.post(f"{BASE}/enrollments/exchange", json={"code": code}).status_code == 401


def test_client_cannot_name_tenant_or_owner(http):
    r = http.post(f"{BASE}/enrollments", json={"device_name": "x", "owner": "sub-b"}, headers=who("dev-a"))
    assert r.status_code == 422


# --- policy --------------------------------------------------------------------


def test_publish_creates_immutable_revisions_and_refuses_a_stale_read(http):
    assert publish(http).json()["version"] == 1
    assert publish(http).status_code == 409
    assert publish(http, version=5).status_code == 409
    assert publish(http, version=1, allowed_tier="full").json()["version"] == 2
    item = http.get(f"{BASE}/policies", headers=who("dev-a")).json()["items"][0]
    assert (item["version"], item["allowed_tier"], item["published_by"]) == (2, "full", "sub-op")
    first = table().get_item(Key={"pk": f"T#{TENANT}", "sk": "POLICY#pilot#V#00000001"})["Item"]
    assert first["allowed_tier"] == "read_write"


def test_a_developer_cannot_publish(http):
    r = http.post(f"{BASE}/policies/p/publish", headers=who("dev-a"),
                  json={"expected_version": 0, "display_name": "x", "harnesses": ["claude-code"]})
    assert r.status_code == 403


def test_a_revision_cannot_silently_drop_a_harness_it_still_governs(http):
    publish(http, harnesses=("claude-code", "codex-cli"))
    r = publish(http, version=1, harnesses=("claude-code",))
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "policy_harness_removal_unsupported")
    assert http.get(f"{BASE}/policies", headers=who("op")).json()["items"][0]["version"] == 1
    # Once another policy has taken the harness over, leaving it out changes nothing for it.
    assert publish(http, harnesses=("codex-cli",), policy_id="codex").status_code == 200
    assert publish(http, version=1, harnesses=("claude-code",)).status_code == 200
    assigned = table().get_item(Key={"pk": f"T#{TENANT}", "sk": "ASSIGN#codex-cli"})["Item"]
    assert assigned["policy_id"] == "codex"


# --- sessions ------------------------------------------------------------------


def test_session_needs_an_assigned_policy_and_an_integrated_ready_gateway(env, http, gw):
    device = enroll(http)
    assert open_session(http, device).json()["detail"]["code"] == "no_policy_assigned"
    publish(http)
    gw.ready = Ready(ready=False, code="gateway_master_key_missing")
    r = open_session(http, device)
    assert (r.status_code, r.json()["detail"]["code"]) == (503, "gateway_master_key_missing")

    def absent():
        raise svc.CodingError(503, "gateway_not_integrated")

    env.setattr(svc, "gateway_provider", absent)
    assert open_session(http, device).json()["detail"]["code"] == "gateway_not_integrated"
    assert gw.calls == []


def test_policy_model_allowlist_is_enforced_before_any_key(http, gw):
    publish(http, models=["something-else"])
    r = open_session(http, enroll(http))
    assert (r.status_code, r.json()["detail"]["code"]) == (409, "model_not_allowed_by_policy")
    assert gw.calls == []


def test_session_open_binds_identity_and_returns_the_key_once(http, gw):
    publish(http)
    r = open_session(http, enroll(http))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["policy_version"] == 1 and body["model_route"] == "gateway"
    assert body["model_gateway"] == {"base_url": "https://gateway.invalid", "model": "model-1",
                                     "api_key": "sk-synthetic-plaintext"}
    assert gw.calls[0] == ("reserve", body["session_id"], "sub-a", "claude-code")
    assert "sk-synthetic-plaintext" not in everything()
    listed = http.get(f"{BASE}/sessions", headers=who("dev-a")).json()["items"]
    assert listed[0]["state"] == "active" and listed[0]["owner"] == "sub-a"
    assert not {"binding", "key_id"} & set(listed[0])
    assert http.get(f"{BASE}/sessions", headers=who("dev-b")).json()["items"] == []


def test_binding_is_persisted_before_the_key_is_issued(http, gw):
    publish(http)
    seen = []
    gw.on_issue = lambda sid: seen.append(
        table().get_item(Key={"pk": f"T#{TENANT}", "sk": f"SESSION#{sid}"})["Item"])
    open_session(http, enroll(http))
    assert seen[0]["state"] == "issuing" and seen[0]["binding"]["stage"] == "reserved"


@pytest.mark.parametrize("harness", sorted(KIRO_HARNESSES))
def test_native_route_makes_no_gateway_calls(http, gw, monkeypatch, harness):
    monkeypatch.setenv("CK_CODING_MCP_API_BASE_URL", "https://api.example.test/api/v1")
    publish(http, harnesses=(harness,), mcp_enabled=True, allowed_tools=["onboarding_standard"])
    body = open_session(http, enroll(http), harness).json()
    assert body["model_route"] == "native" and "model_gateway" not in body
    path = f"{BASE}/sessions/{body['session_id']}"
    headers = who(body["mcp_gateway"]["token"])
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "onboarding_standard"}}
    result = http.post(f"{path}/mcp", headers=headers, json=call)
    assert result.json()["result"]["isError"] is False
    assert http.post(f"{path}/revoke", headers=who("op")).json() == {"state": "revoked"}
    assert http.post(f"{path}/mcp", headers=headers, json=call).status_code == 403
    assert gw.calls == []


@pytest.mark.parametrize("harness", sorted(KIRO_HARNESSES))
def test_kiro_refuses_model_only_policy(http, gw, harness):
    publish(http, harnesses=(harness,))
    result = open_session(http, enroll(http), harness)
    assert result.status_code == 409
    assert result.json()["detail"]["code"] == "mcp_not_enabled_by_policy"
    assert http.get(f"{BASE}/sessions", headers=who("op")).json()["items"] == []


def test_required_mcp_checks_endpoint_before_issuing_key(http, gw, monkeypatch):
    monkeypatch.delenv("CK_CODING_MCP_API_BASE_URL", raising=False)
    publish(http, mcp_enabled=True)
    result = open_session(http, enroll(http))
    assert result.status_code == 503
    assert result.json()["detail"]["code"] == "mcp_gateway_not_configured"
    assert gw.calls == []


def test_required_mcp_issue_failure_revokes_model_key(http, gw, monkeypatch):
    from services.govern_coding_mcp import CodingMcpAccess

    monkeypatch.setenv("CK_CODING_MCP_API_BASE_URL", "https://api.example.test/api/v1")

    def fail(*args):
        raise ValueError("mcp_session_expired")

    monkeypatch.setattr(CodingMcpAccess, "issue", fail)
    publish(http, mcp_enabled=True)
    result = open_session(http, enroll(http))
    assert result.status_code == 503
    assert result.json()["detail"]["code"] == "mcp_grant_unavailable"
    assert gw.names() == ["reserve", "issue", "revoke"]
    assert "model_gateway" not in result.json()


def test_a_session_cannot_be_opened_for_another_device(http, gw):
    publish(http)
    a, b = enroll(http), enroll(http, "dev-b")
    r = http.post(f"{BASE}/sessions", headers=who(b["device_token"]),
                  json={"device_id": a["device_id"], "harness": "claude-code", "version": "1"})
    assert r.status_code == 403 and gw.calls == []


def test_reopening_revokes_the_previous_key_before_issuing(http, gw):
    publish(http)
    device = enroll(http)
    one = open_session(http, device).json()["session_id"]
    two = open_session(http, device).json()["session_id"]
    assert gw.names() == ["reserve", "issue", "revoke", "reserve", "issue"]
    assert gw.calls[2][1:3] == (one, "issued")
    assert state_of(http, one) == "revoked" and state_of(http, two) == "active"


def test_no_replacement_key_until_the_old_one_is_confirmed_revoked(http, gw):
    publish(http)
    device = enroll(http)
    one = open_session(http, device).json()["session_id"]
    gw.revoke_states = ["Pending"]
    r = open_session(http, device)
    assert (r.status_code, r.json()["detail"]["code"]) == (503, "prior_session_revoke_unconfirmed")
    assert gw.names().count("issue") == 1 and state_of(http, one) == "revoke_pending"


def test_ambiguous_issue_is_reconciled_against_the_reserved_binding(http, gw):
    publish(http)
    device = enroll(http)
    gw.issue_error = RuntimeError("lost response")
    r = open_session(http, device)
    assert r.status_code == 502 and "lost response" not in r.text
    sid = gw.calls[0][1]
    assert gw.calls[-1][:3] == ("revoke", sid, "reserved") and state_of(http, sid) == "issue_failed"


def test_unreconciled_issue_blocks_a_second_key_until_retry_confirms(http, gw):
    publish(http)
    device = enroll(http)
    gw.issue_error, gw.revoke_states = RuntimeError("lost"), ["Failed", "Failed"]
    open_session(http, device)
    gw.issue_error = None
    assert open_session(http, device).status_code == 503
    assert gw.names().count("issue") == 1
    assert open_session(http, device).status_code == 200  # the retried revoke confirmed


def test_concurrent_open_during_issue_is_refused(http, gw):
    publish(http)
    device = enroll(http)
    seen = []

    def race(_sid):
        gw.on_issue = None
        seen.append(open_session(http, device))

    gw.on_issue = race
    assert open_session(http, device).status_code == 200
    assert seen[0].json()["detail"]["code"] == "session_issue_in_progress"
    assert gw.names().count("issue") == 1


def test_revoke_during_issue_never_hands_out_the_key(http, gw):
    publish(http)
    device = enroll(http)
    during = []
    gw.on_issue = lambda sid: during.append(http.post(f"{BASE}/sessions/{sid}/revoke", headers=who("op")).json())
    r = open_session(http, device)
    assert during == [{"state": "revoke_pending"}]
    assert r.status_code == 409 and "sk-synthetic" not in r.text
    sid = gw.calls[0][1]
    assert gw.calls[-1][:3] == ("revoke", sid, "issued") and state_of(http, sid) == "revoked"


def test_revoke_reports_the_gateway_result_and_retries(http, gw):
    publish(http)
    sid = open_session(http, enroll(http)).json()["session_id"]
    url = f"{BASE}/sessions/{sid}/revoke"
    assert http.post(url, headers=who("dev-a")).status_code == 403
    gw.revoke_states = ["Pending", "Failed", "Confirmed"]
    assert [http.post(url, headers=who("op")).json()["state"] for _ in range(4)] == [
        "revoke_pending", "revoke_failed", "revoked", "revoked"]
    assert gw.names().count("revoke") == 3 and gw.calls[-1][3] == "sub-op"


def test_a_raising_revoke_stays_pending(http, gw):
    publish(http)
    sid = open_session(http, enroll(http)).json()["session_id"]

    def boom(*_a, **_k):
        raise RuntimeError("upstream said sk-leak")

    gw.revoke = boom
    r = http.post(f"{BASE}/sessions/{sid}/revoke", headers=who("op"))
    assert r.json() == {"state": "revoke_pending"} and "sk-leak" not in everything()


# --- events --------------------------------------------------------------------


def test_events_are_scoped_deduplicated_and_paginated(env, http, gw):
    publish(http)
    sid = open_session(http, enroll(http)).json()["session_id"]
    store = svc.CodingService.from_env()
    event = dict(event_id="g-1", type="model_request", source="gateway", observed_at="2099-01-01T00:00:00Z",
                 request_id="req-1", data={"decision": "allow", "model": "model-1", "api_key": "sk-nope"})
    assert store.record_event(sid, **event) is True
    assert store.record_event(sid, **event) is False
    assert store.record_event(sid, **{**event, "observed_at": "2099-01-02T00:00:00Z"}) is False
    url = f"{BASE}/sessions/{sid}/events"
    items = http.get(url, headers=who("dev-a")).json()["items"]
    assert [e["type"] for e in items] == ["device_enrolled", "session_opened", "model_request"]
    assert items[2]["request_id"] == "req-1" and items[2]["policy_version"] == 1
    assert items[2]["data"] == {"decision": "allow", "model": "model-1"} and "sk-nope" not in everything()

    first = http.get(url, params={"limit": 1}, headers=who("op")).json()
    second = http.get(url, params={"limit": 1, "cursor": first["next_cursor"]}, headers=who("op")).json()
    assert [e["type"] for e in first["items"]] == ["device_enrolled", "session_opened"]
    assert [e["type"] for e in second["items"]] == ["model_request"]
    assert http.get(url, params={"cursor": "%%%"}, headers=who("op")).status_code == 400

    assert http.get(url, headers=who("dev-b")).status_code == 404
    env.setenv("CODING_PILOT_TENANT", "other")
    assert http.get(url, headers=who("op")).status_code == 404
    assert http.post(f"{BASE}/sessions/{sid}/revoke", headers=who("op")).status_code == 404
    with pytest.raises(svc.CodingError):
        svc.CodingService.from_env().record_event(sid, **{**event, "event_id": "g-2"})


def test_store_failure_is_visible_not_empty(env, http):
    env.setenv("CODING_TABLE_NAME", "absent")
    r = http.get(f"{BASE}/devices", headers=who("op"))
    assert (r.status_code, r.json()["detail"]["code"]) == (503, "coding_store_unavailable")


# --- gateway adapter seam and app wiring --------------------------------------


def test_adapter_port_follows_the_agreed_signatures(env):
    seen = []

    class Request:
        def __init__(self, session_id, developer, harness, client_version):
            self.fields = (session_id, developer, harness, client_version)

    class Stored:
        @classmethod
        def from_dict(cls, row):
            return ("parsed", row["session_id"])

    class Result:
        def __init__(self, data):
            self.data = data

        def to_dict(self):
            return self.data

    class Adapter:
        def readiness(self, harness, version):
            seen.append((harness, version))
            return Ready()

        def reserve(self, request):
            return Result({"reserved_for": request.fields})

        def issue(self, request, binding=None):
            seen.append(request.fields)
            return Grant(Result({"parsed": binding}))

        def revoke(self, binding, requested_by=None):
            seen.append((binding, requested_by))
            return types.SimpleNamespace(state="Confirmed")

    fake = types.ModuleType("services.govern_coding_gateway")
    fake.CodingIssueRequest, fake.CodingBinding, fake.get_coding_gateway = Request, Stored, Adapter
    env.setitem(sys.modules, "services.govern_coding_gateway", fake)
    port = svc.gateway_provider()
    assert port.readiness("claude-code", "1.2.3").ready
    assert port.reserve("s", "d", "claude-code") == {"reserved_for": ("s", "d", "claude-code", "")}
    grant = port.issue("s", "d", "claude-code", {"session_id": "s"}, "1.2.3")
    assert grant.binding == {"parsed": ("parsed", "s")} and grant.api_key == "sk-synthetic-plaintext"
    assert port.revoke({"session_id": "s"}, "op") == "Confirmed"
    assert seen == [("claude-code", "1.2.3"), ("s", "d", "claude-code", "1.2.3"), (("parsed", "s"), "op")]
    env.setitem(sys.modules, "services.govern_coding_gateway", None)
    with pytest.raises(svc.CodingError) as err:
        svc.gateway_provider()
    assert err.value.code == "gateway_not_integrated"


def test_routes_are_mounted_under_the_api_prefix():
    import main

    paths = {r.path for r in main.app.routes}
    assert f"{settings.API_PREFIX}{BASE}/enrollments/exchange" in paths
