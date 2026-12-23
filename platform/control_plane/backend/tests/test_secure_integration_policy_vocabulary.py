"""Integration-registry approval policies are authorable through the API, and fail closed.

The `integration` kind and the discover/verify/reconcile verbs go through the REAL create,
update, match and preview handlers over an in-memory table; the engine reads that same table,
so a policy authored here is the policy the gate evaluates. Nothing is seeded for the kind,
and neither the vocabulary nor an authored policy can turn an integration action into an
auto-approval.
"""

from __future__ import annotations

import importlib
from typing import Any, Dict, List

import pytest

from secure_gate_fakes import POLICY_AUTHOR, fake_request, gated_create_policy, gated_update_policy, policy_gate_env

from core.rbac import Role
from fastapi import HTTPException

from secure import registry_gate

policies_route = importlib.import_module("api.routes.approval_policies")
bootstrap = importlib.import_module("services.approval_policy_bootstrap")
engine = importlib.import_module("services.approval_policy_engine")

KIND = "integration"
VERBS = ["discover", "verify", "reconcile"]
TARGETS = {"discover": "integration-registry", "verify": "sec-4e9e01b80460b6e8", "reconcile": "sec-4e9e01b80460b6e8"}


class MemTable:
    def __init__(self) -> None:
        self.items: Dict[str, Dict[str, Any]] = {}
        self.writes = 0

    def put_item(self, **kw):
        self.items[kw["Item"]["policy_id"]] = dict(kw["Item"])
        self.writes += 1
        return {}

    def update_item(self, **kw):
        item = self.items[kw["Key"]["policy_id"]]
        names, values = kw["ExpressionAttributeNames"], kw["ExpressionAttributeValues"]
        for piece in kw["UpdateExpression"].split("SET", 1)[1].split(","):
            left, right = (p.strip() for p in piece.split("="))
            item[names[left]] = values[right]
        self.writes += 1
        return {"Attributes": dict(item)}

    def scan(self, **kw):
        return {"Items": [dict(i) for i in self.items.values()]}

    def get_item(self, Key, **kw):  # noqa: N803
        item = self.items.get(Key["policy_id"])
        return {"Item": dict(item)} if item else {}


@pytest.fixture
def table(monkeypatch) -> MemTable:
    t = MemTable()
    monkeypatch.setattr(policies_route, "_table", lambda: t)
    monkeypatch.setattr(policies_route.settings, "APPROVAL_POLICIES_TABLE_NAME", "mem-policies")
    policy_gate_env(monkeypatch)  # Secure F4: authoring is an approved command
    state = {"ok": True}
    t.state = state  # type: ignore[attr-defined]
    monkeypatch.setattr(
        engine, "_load_active_policies",
        lambda: ([p for p in t.items.values() if p.get("status") == "active"], True, "") if state["ok"] else ([], False, "policy table unreadable (Throttling)"),
    )
    return t


def create(verb: str, **over) -> Dict[str, Any]:
    fields = dict(name=f"Registry {verb}", resource_kind=KIND, action_pattern=verb, required_role="ADMIN", quorum=2, sla_hours=6)
    fields.update(over)
    return gated_create_policy(**fields)


def preview(verb: str, kind: str = KIND, rid: str = ""):
    return policies_route.preview_verdict(policies_route.PolicyMatchRequest(resource_kind=kind, resource_id=rid or TARGETS.get(verb, "x"), action=verb))


def match(verb: str, kind: str = KIND):
    return policies_route.match_policies(policies_route.PolicyMatchRequest(resource_kind=kind, resource_id=TARGETS.get(verb, "x"), action=verb))


# ----------------------------------------------------------------------- vocabulary is derived


def test_every_gate_action_is_in_the_published_vocabulary():
    """Derived from the executors' own action constants, not a hand-kept list."""
    for action in (registry_gate.ACTION_DISCOVER, registry_gate.ACTION_VERIFY, registry_gate.ACTION_RECONCILE):
        kind, _, verb = action.rpartition(":")
        assert kind in policies_route.RESOURCE_KINDS and kind != "*"
        assert verb in policies_route.ACTION_VERBS and verb != "*"
    assert set(VERBS) <= set(policies_route.ACTION_VERBS) and KIND in policies_route.RESOURCE_KINDS


def test_the_reference_endpoint_publishes_the_integration_vocabulary():
    import asyncio

    ref = asyncio.run(policies_route.get_reference())
    assert KIND in ref["resource_kinds"] and set(VERBS) <= set(ref["action_verbs"])


# ----------------------------------------------------------------------- create / update / match / preview


@pytest.mark.parametrize("verb", VERBS)
def test_a_policy_for_each_registry_action_is_authorable_matchable_and_previewable(table, verb):
    item = create(verb)
    assert item["resource_kind"] == KIND and item["action_pattern"] == verb and table.writes == 1
    assert [m["policy_id"] for m in match(verb)["matches"]] == [item["policy_id"]]
    for other in (v for v in VERBS if v != verb):
        assert match(other)["matches"] == []
    v = preview(verb)
    assert (v["writes"], v["governed"], v["policy_id"], v["quorum"], v["sla_hours"], v["required_role"]) == (False, True, item["policy_id"], 2, 6, "ADMIN")
    assert v["mode"] == "require_approval"


@pytest.mark.parametrize("verb", VERBS)
def test_updating_the_action_moves_the_policy_to_the_new_verb(table, verb):
    item = create(verb)
    target = next(v for v in VERBS if v != verb)
    gated_update_policy(item["policy_id"], action_pattern=target, quorum=3)
    assert preview(verb)["governed"] is False
    moved = preview(target)
    assert moved["governed"] is True and moved["quorum"] == 3 and moved["policy_id"] == item["policy_id"]


def test_the_wildcard_policy_governs_every_registry_verb(table):
    item = create("*")
    for verb in VERBS:
        assert preview(verb)["policy_id"] == item["policy_id"]


@pytest.mark.parametrize("pattern", ["", "bogus", "deploy2", "zzz*", "[", "Discover"])
def test_an_action_pattern_outside_the_vocabulary_is_refused_on_create_and_update_and_writes_nothing(table, pattern):
    with pytest.raises(HTTPException) as e:
        create("verify", action_pattern=pattern)
    assert e.value.status_code == 400
    item = create("verify")
    writes = table.writes
    with pytest.raises(HTTPException) as e:
        policies_route.update_policy(item["policy_id"], policies_route.PolicyUpdate(action_pattern=pattern),
                                     fake_request(POLICY_AUTHOR), Role.ADMIN, None)
    assert e.value.status_code == 400 and table.writes == writes and table.items[item["policy_id"]]["action_pattern"] == "verify"


@pytest.mark.parametrize("pattern", ["ver*", "*", "re*", "d*"])
def test_a_glob_that_matches_a_listed_verb_is_accepted(table, pattern):
    assert create("verify", action_pattern=pattern)["action_pattern"] == pattern


@pytest.mark.parametrize("kind,action", [("integration", "bogus"), ("integration", "*"), ("*", "verify"), ("nonsense", "verify"), ("integration", "")])
def test_match_and_preview_refuse_inputs_outside_the_vocabulary(table, kind, action):
    req = policies_route.PolicyMatchRequest(resource_kind=kind, resource_id="x", action=action)
    for handler in (policies_route.match_policies, policies_route.preview_verdict):
        with pytest.raises(HTTPException) as e:
            handler(req)
        assert e.value.status_code == 400


def test_an_unlisted_kind_is_still_refused_on_create(table):
    with pytest.raises(HTTPException) as e:
        create("verify", resource_kind="integrations")
    assert e.value.status_code == 400 and table.writes == 0


# ----------------------------------------------------------------------- fail closed


@pytest.mark.parametrize("verb", VERBS)
def test_no_policy_means_require_approval_not_auto_approve(table, verb):
    v = preview(verb)
    assert v["mode"] == "require_approval" and v["governed"] is False and v["required_role"] == "ADMIN"


@pytest.mark.parametrize("verb", VERBS)
def test_an_unreadable_policy_store_is_503_never_an_allow(table, verb):
    table.state["ok"] = False
    with pytest.raises(HTTPException) as e:
        preview(verb)
    assert e.value.status_code == 503


def test_nothing_is_seeded_for_integration_and_no_seed_auto_approves_it():
    kinds = {str(p.get("resource_kind")) for p in bootstrap._DEFAULTS}
    assert KIND not in kinds
    for p in bootstrap._DEFAULTS:  # a wildcard seed must not auto-approve the new verbs either
        if p.get("resource_kind") in ("*", KIND):
            assert p.get("mode") != "auto_approve"


def test_the_authoring_api_cannot_set_a_mode_so_a_policy_never_auto_approves(table):
    assert "mode" not in policies_route.PolicyCreate.model_fields and "mode" not in policies_route.PolicyUpdate.model_fields
    item = create("discover")
    assert "mode" not in item and preview("discover")["mode"] == "require_approval"
