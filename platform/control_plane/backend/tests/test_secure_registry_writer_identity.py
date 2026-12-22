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
