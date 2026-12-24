"""Registry commands under the canonical-identity rules (identity_semantics_version 2).

Opaque subjects keep their case, so two subjects that differ only in case are two principals;
a legacy row (no version) that names a non-email principal needs a new request and must not
reach the executors. Legacy rows whose principals are all emails stay usable.
"""

from __future__ import annotations

import pytest

from core.rbac import Role
from secure import commands
from test_secure_registry_gate import (  # noqa: F401 - `env` is a fixture
    A, REQUESTER, call, env, no_registry_write, pending, stored,
)

SUB = "Sub-9f2A-alice"


def vote(who, intent):
    return commands.cast_vote(commands.Actor(who, Role.ADMIN), intent, "approve")


def test_opaque_subjects_are_compared_exactly_and_the_audit_actor_keeps_their_case(env):
    r = call(env, "verify", principal=SUB)
    assert r.status_code == 202
    intent = r.json()["approval_request_id"]
    with pytest.raises(commands.SelfApproval):
        vote(SUB, intent)  # the same subject is the requester
    vote(SUB.lower(), intent)  # a subject differing only in case is a different principal
    commands.dispatch(intent)
    assert stored(env).binding_version == 2
    assert {e.created_by for e in env.audit.events} == {SUB}
    assert env.gate.table.rows[intent]["identity_semantics_version"] >= 2


@pytest.mark.parametrize("scenario", ["discover", "verify", "reconcile"])
def test_a_legacy_row_with_an_opaque_requester_cannot_be_approved_or_executed(env, scenario):
    intent = pending(env, scenario)
    row = env.gate.table.rows[intent]
    row.pop("identity_semantics_version")
    row["requested_by"] = SUB  # pre-canonical row naming an opaque subject
    with pytest.raises(commands.RequiresNewApproval) as e:
        vote("bob@example.com", intent)
    assert e.value.status_code == 409 and e.value.code == "requires_new_approval"
    row["status"] = commands.APPROVED  # even if the row somehow reads approved, execution refuses
    with pytest.raises(commands.RequiresNewApproval):
        commands.dispatch(intent)
    no_registry_write(env)


def test_a_legacy_row_whose_principals_are_all_emails_still_executes(env):
    intent = pending(env, "verify")
    env.gate.table.rows[intent].pop("identity_semantics_version")
    vote("bob@example.com", intent)
    assert commands.dispatch(intent)["code"] == "applied" and stored(env).binding_version == 2
    assert env.gate.table.rows[intent]["requested_by"] == REQUESTER
