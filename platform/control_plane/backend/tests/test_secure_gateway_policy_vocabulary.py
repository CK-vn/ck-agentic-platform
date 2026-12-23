"""Gateway-key and Guardrail approval policies are authorable through the API, and fail closed.

Same harness as test_secure_integration_policy_vocabulary.py: the REAL create, update, match
and preview handlers over an in-memory table the engine also reads. Nothing is seeded for
`llm_gateway_key` or `guardrail`, and no seed or authored policy can auto-approve them.
"""

from __future__ import annotations

import pytest

from test_secure_integration_policy_vocabulary import MemTable, bootstrap, policies_route, table  # noqa: F401

from api.routes import llm_gateway

KINDS = {
    "llm_gateway_key": {"create": "sec-4e9e01b80460b6e8", "revoke": "sec-4e9e01b80460b6e8/" + "a" * 64,
                        "rotate": "sec-4e9e01b80460b6e8/" + "a" * 64},
    "guardrail": {"register": "gr-abc123", "update": "gr-abc123", "invoke": "gr-abc123"},
}
CASES = [(k, v) for k, verbs in KINDS.items() for v in verbs]


def create(kind, verb, **over):
    fields = dict(name=f"{kind} {verb}", resource_kind=kind, action_pattern=verb, required_role="ADMIN", quorum=2, sla_hours=6)
    fields.update(over)
    return policies_route.create_policy(policies_route.PolicyCreate(**fields))


def req(kind, verb):
    return policies_route.PolicyMatchRequest(resource_kind=kind, resource_id=KINDS[kind][verb], action=verb)


def test_every_key_command_action_is_in_the_published_vocabulary():
    for action in (llm_gateway.KEY_CREATE_ACTION, llm_gateway.KEY_REVOKE_ACTION, llm_gateway.KEY_ROTATE_ACTION):
        kind, _, verb = action.rpartition(":")
        assert kind in policies_route.RESOURCE_KINDS and verb in policies_route.ACTION_VERBS


def test_the_reference_endpoint_publishes_both_kinds():
    import asyncio

    ref = asyncio.run(policies_route.get_reference())
    for kind, verbs in KINDS.items():
        assert kind in ref["resource_kinds"] and set(verbs) <= set(ref["action_verbs"])


@pytest.mark.parametrize("kind,verb", CASES)
def test_authorable_matchable_previewable_and_movable(table, kind, verb):  # noqa: F811
    item = create(kind, verb)
    assert [m["policy_id"] for m in policies_route.match_policies(req(kind, verb))["matches"]] == [item["policy_id"]]
    v = policies_route.preview_verdict(req(kind, verb))
    assert (v["writes"], v["governed"], v["policy_id"], v["quorum"], v["mode"]) == (False, True, item["policy_id"], 2, "require_approval")
    other = next(x for x in KINDS[kind] if x != verb)
    policies_route.update_policy(item["policy_id"], policies_route.PolicyUpdate(action_pattern=other, quorum=3))
    assert policies_route.preview_verdict(req(kind, verb))["governed"] is False
    moved = policies_route.preview_verdict(req(kind, other))
    assert moved["governed"] is True and moved["quorum"] == 3


@pytest.mark.parametrize("kind,verb", CASES)
def test_no_policy_means_admin_approval(table, kind, verb):  # noqa: F811
    v = policies_route.preview_verdict(req(kind, verb))
    assert v["mode"] == "require_approval" and v["governed"] is False and v["required_role"] == "ADMIN"


def test_nothing_is_seeded_and_no_seed_auto_approves_them():
    for p in bootstrap._DEFAULTS:
        assert p.get("resource_kind") not in KINDS
        if p.get("resource_kind") == "*":
            assert p.get("mode") != "auto_approve"
