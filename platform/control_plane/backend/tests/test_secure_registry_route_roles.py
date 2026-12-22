"""Registry creates need OPERATOR; identity-provider mutations need ADMIN (PR #10).

Roles come only from the VERIFIED token's groups. Every refused call is checked for
zero writes: no registry record, no DynamoDB/Secrets Manager client, no queue row.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.routes import a2a, custom_resources, identity_providers, mcp, skills
from core import aws_clients, rbac
from services import agent_registry_client as reg

TOKENS = {
    "tok-viewer": {"sub": "v-1", "email": "viewer@example.com", "cognito:groups": []},
    "tok-operator": {"sub": "o-1", "email": "operator@example.com", "cognito:groups": ["operator"]},
    "tok-admin": {"sub": "a-1", "email": "admin@example.com", "cognito:groups": ["admin"]},
}

BODIES = {
    "/a2a": {"name": "agent", "endpoint": "https://a2a.example.com"},
    "/custom-resources": {"name": "thing"},
    "/mcp": {"name": "srv", "url": "https://mcp.example.com/sse"},
    "/skills": {"name": "skill"},
    "/identity-providers": {"name": "idp", "provider_type": "generic_oidc",
                            "discovery_url": "https://idp.example.com/.well-known/openid-configuration",
                            "client_id": "cid", "client_secret": "s3cret-raw"},
}


def _decode(token):
    if token not in TOKENS:
        raise ValueError("bad signature")
    return TOKENS[token]


@pytest.fixture
def world(monkeypatch):
    from secure import access

    monkeypatch.setattr(rbac, "_decode_jwt", _decode)
    monkeypatch.setattr(access, "_decode_jwt", _decode)
    monkeypatch.setattr(rbac, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: False)
    monkeypatch.setattr(rbac.settings, "COGNITO_USER_POOL_ID", "pool", raising=False)
    # Any AWS client/resource or registry write reached by a refused call is recorded.
    touched = []
    monkeypatch.setattr(aws_clients, "resource", lambda *a, **k: touched.append(("resource", a)) or MagicMock())
    monkeypatch.setattr(aws_clients, "client", lambda *a, **k: touched.append(("client", a)) or MagicMock())
    for name in dir(reg):
        if name.startswith(("publish_", "create_", "enqueue_approval", "set_status")):
            monkeypatch.setattr(reg, name, lambda *a, _n=name, **k: touched.append(("reg", _n)) or {
                "recordId": "rec-1", "recordArn": "", "displayName": "x", "name": "x"})
    app = FastAPI()
    for mod in (a2a, custom_resources, mcp, skills, identity_providers):
        app.include_router(mod.router)
    return TestClient(app), touched


def _auth(token, **extra):
    return {"Authorization": f"Bearer {token}", **extra}


@pytest.mark.parametrize("path", list(BODIES))
def test_viewer_is_refused_before_any_write(world, path):
    client, touched = world
    r = client.post(path, json=BODIES[path], headers=_auth("tok-viewer"))
    assert r.status_code == 403, (path, r.text)
    assert touched == [], f"{path} reached {touched} before refusing"


@pytest.mark.parametrize("path", ["/a2a", "/custom-resources", "/mcp", "/skills"])
def test_operator_passes_the_registry_create_gate(world, path):
    client, _ = world
    r = client.post(path, json=BODIES[path], headers=_auth("tok-operator"))
    # Past the role gate: whatever the handler answers (201, or 503 when the registry is
    # not configured in this test process), it is not an authorization refusal.
    assert r.status_code not in (401, 403), (path, r.status_code, r.text)


def test_operator_cannot_mutate_identity_providers_but_admin_can(world):
    client, touched = world
    for method, path, body in (
        ("post", "/identity-providers", BODIES["/identity-providers"]),
        ("patch", "/identity-providers/idp-1", {"status": "active"}),
        ("delete", "/identity-providers/idp-1", None),
    ):
        kw = {"headers": _auth("tok-operator")}
        if body is not None:
            kw["json"] = body
        r = getattr(client, method)(path, **kw)
        assert r.status_code == 403, (method, path, r.text)
    assert touched == []
    r = client.post("/identity-providers", json=BODIES["/identity-providers"], headers=_auth("tok-admin"))
    assert r.status_code not in (401, 403), r.text


@pytest.mark.parametrize("path", list(BODIES))
def test_forged_headers_cannot_raise_permissions(world, path):
    client, touched = world
    forged = _auth("tok-viewer", **{"x-user-email": "admin@example.com", "x-user-role": "admin"})
    assert client.post(path, json=BODIES[path], headers=forged).status_code == 403
    no_token = {"x-user-email": "admin@example.com", "x-user-role": "admin"}
    assert client.post(path, json=BODIES[path], headers=no_token).status_code == 401
    bad_token = _auth("forged-admin", **{"x-user-role": "admin"})
    assert client.post(path, json=BODIES[path], headers=bad_token).status_code == 401
    assert touched == []


def test_reads_stay_viewer(world):
    client, _ = world
    for path in ("/mcp/list", "/skills/list", "/a2a/list", "/custom-resources/list", "/identity-providers/list"):
        r = client.get(path, headers=_auth("tok-viewer"))
        assert r.status_code not in (401, 403), (path, r.status_code)
