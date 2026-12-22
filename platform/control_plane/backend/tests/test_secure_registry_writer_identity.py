"""enqueue_approval writes a trusted canonical requester ONLY from a verified identity.

The registry routes call `enqueue_approval(requested_by=audit_actor(...))`, and that
string may be a verified email, a raw header or "unknown" with nothing saying which.
Only `verified_principal` earns `identity_semantics_version`; everything else stays
unmarked, so the shared vote engine fails non-email rows closed.
"""

from __future__ import annotations

import pytest

from secure_gate_fakes import install_gate, policy

import services.agent_registry_client as arc
from core.rbac import Role
from secure import commands
from secure.commands import Actor


@pytest.fixture
def written(monkeypatch):
    rows = []

    class _T:
        def put_item(self, **kw):
            rows.append(kw["Item"])
            return {}

    monkeypatch.setattr(arc.settings, "APPROVAL_REQUESTS_TABLE_NAME", "reqs", raising=False)
    monkeypatch.setattr(arc.aws_clients, "resource", lambda *a, **k: type("R", (), {"Table": lambda self, n: _T()})())
    return rows


def _enqueue(**kw):
    return arc.enqueue_approval(record={"recordId": "rec-1", "recordArn": "", "displayName": "MCP"},
                                kind="mcp", **kw)


@pytest.mark.parametrize("verified, stored", [
    ("  Alice@Example.COM ", "alice@example.com"),           # verified email: canonical
    ("AbC-subject-0001", "AbC-subject-0001"),                # verified opaque subject: case kept
])
def test_a_verified_identity_is_stored_canonical_and_marked(written, verified, stored):
    _enqueue(requested_by="header-said-mallory@example.com", verified_principal=verified)
    (row,) = written
    assert row["requested_by"] == stored
    assert row["identity_semantics_version"] == commands.IDENTITY_SEMANTICS_VERSION


@pytest.mark.parametrize("requested_by, verified", [
    ("unknown", None),
    ("alice@example.com", None),                              # string looks fine, source unknown
    ("AbC-subject-0001", None),
    ("alice@example.com", "alice@example.com (dev-auth, unverified)"),
    ("alice@example.com", "dev-auth (unverified)"),
    ("alice@example.com", "unknown"),
    ("alice@example.com", "   "),
])
def test_an_unverified_source_is_never_marked(written, requested_by, verified):
    _enqueue(requested_by=requested_by, verified_principal=verified)
    (row,) = written
    assert "identity_semantics_version" not in row
    assert row["requested_by"] == requested_by


def test_vote_engine_on_writer_rows(written, monkeypatch):
    gate = install_gate(monkeypatch, [policy()])
    _enqueue(requested_by="x", verified_principal="AbC-subject-0001")
    _enqueue(requested_by="unknown")
    _enqueue(requested_by="AbC-subject-0001")  # opaque but unverified
    marked, anon, opaque_unverified = written
    for row in written:
        row["required_role"] = "OPERATOR"
        gate.table.rows[row["request_id"]] = dict(row)

    # verified opaque subject: exact self-approval detection, case variant is another voter
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(Actor("AbC-subject-0001", Role.ADMIN), marked["request_id"], "approve")
    assert commands.cast_vote(Actor("abc-subject-0001", Role.ADMIN), marked["request_id"], "approve").transitioned

    # unknown / unverified opaque requesters: nobody can vote them through
    for row in (anon, opaque_unverified):
        with pytest.raises(commands.RequiresNewApproval):
            commands.cast_vote(Actor("bob@example.com", Role.ADMIN), row["request_id"], "approve")
        # an ADMIN may still cancel
        assert commands.cancel_command(Actor("bob@example.com", Role.ADMIN), row["request_id"]).status == "cancelled"


# ─── route level: who the registry routes tell the writer to trust ────────────────────

TOKENS = {
    "tok-opaque": {"sub": "AbC-Sub-0001", "cognito:groups": ["operator"]},
    "tok-email": {"sub": "sub-2", "email": "Alice@Example.COM", "cognito:groups": ["operator"]},
}


def _decode(token):
    if token not in TOKENS:
        raise ValueError("bad signature")
    return TOKENS[token]


@pytest.fixture
def mcp_client(monkeypatch, written):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.routes import mcp
    from core import rbac
    from secure import access
    from services import approval_policy_engine as engine

    monkeypatch.setattr(rbac, "_decode_jwt", _decode)
    monkeypatch.setattr(access, "_decode_jwt", _decode)
    dev = {"on": False}
    monkeypatch.setattr(rbac, "_is_dev_auth_allowed", lambda: dev["on"])
    monkeypatch.setattr(access, "_is_dev_auth_allowed", lambda: dev["on"])
    monkeypatch.setattr(rbac.settings, "COGNITO_USER_POOL_ID", "pool", raising=False)
    monkeypatch.setattr(mcp.reg, "_registry_id", lambda: "registry-1")
    monkeypatch.setattr(mcp.reg, "publish_mcp_server",
                        lambda **kw: {"recordId": "rec-1", "recordArn": "", "displayName": kw["display_name"],
                                      "name": kw["display_name"], "status": "PENDING_APPROVAL"})
    monkeypatch.setattr(mcp, "_to_ui", lambda record: {"id": record["recordId"]})
    monkeypatch.setattr(engine, "_load_active_policies",
                        lambda: ([policy(resource_kind="mcp", action_pattern="register")], True, ""))
    app = FastAPI()
    app.include_router(mcp.router)
    client = TestClient(app)
    client.dev = dev
    return client


BODY = {"name": "srv", "url": "https://mcp.example.com/sse"}


def test_verified_opaque_subject_is_marked_and_case_preserved(mcp_client, written):
    r = mcp_client.post("/mcp", json=BODY, headers={"Authorization": "Bearer tok-opaque",
                                                    "x-user-email": "mallory@example.com"})
    assert r.status_code == 201, r.text
    (row,) = written
    assert row["requested_by"] == "AbC-Sub-0001"  # the token's subject, not the header
    assert row["identity_semantics_version"] == commands.IDENTITY_SEMANTICS_VERSION


def test_verified_email_is_canonical(mcp_client, written):
    mcp_client.post("/mcp", json=BODY, headers={"Authorization": "Bearer tok-email"})
    (row,) = written
    assert row["requested_by"] == "alice@example.com"
    assert row["identity_semantics_version"] == commands.IDENTITY_SEMANTICS_VERSION


def test_a_header_alone_never_marks_a_row_trusted(mcp_client, written):
    # production: header without a token is refused outright, nothing written
    r = mcp_client.post("/mcp", json=BODY, headers={"x-user-email": "alice@example.com"})
    assert r.status_code == 401 and written == []
    # dev bypass: the header is accepted for the action but never trusted
    mcp_client.dev["on"] = True
    r = mcp_client.post("/mcp", json=BODY, headers={"x-user-email": "alice@example.com"})
    assert r.status_code == 201, r.text
    # dev bypass with a forged/invalid token: still not trusted
    r = mcp_client.post("/mcp", json=BODY, headers={"Authorization": "Bearer forged",
                                                    "x-user-email": "alice@example.com"})
    assert r.status_code == 201, r.text
    assert len(written) == 2
    for row in written:
        assert "identity_semantics_version" not in row


def test_every_registry_writer_passes_the_verified_principal():
    import ast
    from pathlib import Path

    routes = Path(__file__).resolve().parents[1] / "src" / "api" / "routes"
    callers = []
    for path in sorted(routes.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text("utf8"))):
            if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", "")) == "enqueue_approval":
                callers.append(path.name)
                kw = {k.arg: k.value for k in node.keywords}
                assert "verified_principal" in kw, path.name
                v = kw["verified_principal"]
                assert isinstance(v, ast.Call) and getattr(v.func, "id", "") == "verified_principal_from_request", path.name
    assert sorted(callers) == ["a2a.py", "agents.py", "custom_resources.py", "identity_providers.py", "mcp.py", "skills.py"]
