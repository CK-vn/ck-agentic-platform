"""T02 / SEC-01: Secure vendor admin access boundary.

Backend half (the edge half is test_secure_vendor_edge.py):
  * viewer/operator cannot mint a vendor-admin handoff; admin gets an audience-scoped one
  * the generic FSI app handoff keeps working for a viewer (non-Secure compatibility)
    and is stamped aud="fsi-app", so vendor edges can refuse it
  * outside dev auth an unverified caller is refused
  * the action table fails closed
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from api.routes import fsi_sso
from core.rbac import Role
from secure import access
from secure.access import AuthorizedActor, authorize_secure_command

SIGNING = "test-signing-secret-not-real"


def _req(email: str | None = None, bearer: str | None = None) -> Request:
    headers = []
    if email:
        headers.append((b"x-user-email", email.encode()))
    if bearer:
        headers.append((b"authorization", f"Bearer {bearer}".encode()))
    return Request({"type": "http", "method": "POST", "path": "/", "headers": headers})


def _payload(token: str) -> dict:
    h, p, sig = token.split(".")
    pad = "=" * (-len(p) % 4)
    expected = base64.urlsafe_b64encode(
        hmac.new(SIGNING.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    ).rstrip(b"=").decode()
    assert sig == expected, "handoff signature does not verify"
    return json.loads(base64.urlsafe_b64decode(p + pad))


@pytest.fixture
def dev_auth(monkeypatch):
    monkeypatch.setattr(fsi_sso.settings, "FSI_APP_SIGNING_SECRET", SIGNING, raising=False)
    monkeypatch.setattr(fsi_sso.settings, "USE_DEV_AUTH", True, raising=False)
    monkeypatch.setattr(fsi_sso.settings, "ENVIRONMENT", "development", raising=False)


def _sign(request, audience=None):
    body = fsi_sso.SignAppTokenRequest(audience=audience) if audience is not None else None
    return asyncio.run(fsi_sso.sign_app_token(request, body))


# --- role matrix -------------------------------------------------------------

@pytest.mark.parametrize("audience", sorted(fsi_sso.VENDOR_ADMIN_AUDIENCES))
def test_viewer_cannot_mint_a_vendor_admin_handoff(dev_auth, audience):
    with pytest.raises(HTTPException) as excinfo:
        _sign(_req("demo@example.com"), audience)  # dev map: demo -> VIEWER
    assert excinfo.value.status_code == 403


@pytest.mark.parametrize("audience", sorted(fsi_sso.VENDOR_ADMIN_AUDIENCES))
def test_operator_cannot_mint_a_vendor_admin_handoff(dev_auth, monkeypatch, audience):
    monkeypatch.setattr(access, "_extract_role", lambda r: Role.OPERATOR)
    with pytest.raises(HTTPException) as excinfo:
        _sign(_req("ops@example.com"), audience)
    assert excinfo.value.status_code == 403


@pytest.mark.parametrize("audience", sorted(fsi_sso.VENDOR_ADMIN_AUDIENCES))
def test_admin_gets_a_handoff_scoped_to_exactly_that_console(dev_auth, audience):
    out = _sign(_req("admin@example.com"), audience)
    payload = _payload(out.token)
    assert payload["aud"] == audience
    assert payload["exp"] > payload["iat"]


def test_generic_handoff_still_works_for_a_viewer_and_is_not_vendor_scoped(dev_auth):
    """Non-Secure FSI apps keep their existing VIEWER+ handoff (no blanket revocation)."""
    out = _sign(_req("demo@example.com"))
    payload = _payload(out.token)
    assert payload["aud"] == fsi_sso.FSI_APP_AUDIENCE
    assert payload["aud"] not in fsi_sso.VENDOR_ADMIN_AUDIENCES


def test_unknown_audience_is_refused(dev_auth):
    with pytest.raises(HTTPException) as excinfo:
        _sign(_req("admin@example.com"), "anything-else")
    assert excinfo.value.status_code == 400


def test_production_vendor_handoff_needs_a_verified_identity(monkeypatch):
    """Outside dev auth the actor must come from a verified JWT, never a header."""
    monkeypatch.setattr(fsi_sso.settings, "FSI_APP_SIGNING_SECRET", SIGNING, raising=False)
    monkeypatch.setattr(fsi_sso.settings, "USE_DEV_AUTH", False, raising=False)
    monkeypatch.setattr(access, "_extract_role", lambda r: Role.ADMIN)

    def bad_jwt(_t):
        raise ValueError("bad token")

    monkeypatch.setattr(access, "_decode_jwt", bad_jwt)
    with pytest.raises(HTTPException) as excinfo:
        _sign(_req("admin@example.com", bearer="forged"), "litellm-admin")
    assert excinfo.value.status_code == 401

    monkeypatch.setattr(access, "_decode_jwt", lambda _t: {"sub": "u-1", "email": "a@example.com"})
    payload = _payload(_sign(_req(bearer="good"), "litellm-admin").token)
    assert payload["sub"] == "u-1" and payload["email"] == "a@example.com"


# --- action table ---------------------------------------------------------------

def _actor(role, verified=True):
    return AuthorizedActor(sub="s", email="e@example.com", role=role, verified=verified)


@pytest.mark.parametrize(
    "role,action,allowed",
    [
        (Role.VIEWER, "connection.read", True),
        (Role.VIEWER, "gateway.inference.test", False),
        (Role.VIEWER, "deployment.secret_input.store", False),
        (Role.VIEWER, "vendor_admin.handoff", False),
        (Role.OPERATOR, "gateway.inference.test", True),
        (Role.OPERATOR, "deployment.secret_input.store", True),
        (Role.OPERATOR, "identity.secret.store", False),
        (Role.OPERATOR, "vendor_admin.handoff", False),
        (Role.ADMIN, "identity.secret.store", True),
        (Role.ADMIN, "vendor_admin.handoff", True),
    ],
)
def test_role_matrix(monkeypatch, role, action, allowed):
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: False)
    if allowed:
        bound = authorize_secure_command(_actor(role), action, "gw-1")
        assert bound.action == action and bound.integration_id == "gw-1"
    else:
        with pytest.raises(HTTPException) as excinfo:
            authorize_secure_command(_actor(role), action)
        assert excinfo.value.status_code == 403


def test_unknown_action_is_denied_even_for_admin():
    with pytest.raises(HTTPException) as excinfo:
        authorize_secure_command(_actor(Role.ADMIN), "vendor_admin.handof")  # typo
    assert excinfo.value.status_code == 403


def test_unverified_actor_is_refused_outside_dev_auth(monkeypatch):
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: False)
    with pytest.raises(HTTPException) as excinfo:
        authorize_secure_command(_actor(Role.ADMIN, verified=False), "connection.read")
    assert excinfo.value.status_code == 401
