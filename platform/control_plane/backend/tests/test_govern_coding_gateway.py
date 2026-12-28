"""Agentic coding pilot: scoped gateway keys for one coding session.

Offline, over the same scripted LiteLLM, approval table and registry as the Secure key lifecycle tests.
Contract tests only: nothing here proves a deployed gateway.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient
from secure_gate_fakes import policy
from test_secure_key_lifecycle import AUTO, MASTER, NOW, OTHER, OWNER, PLAIN, _create, env  # noqa: F401 - fixture

from api.routes import approval_requests
from core import rbac
from core.rbac import Role
from secure import commands, policy_gate
from secure import gateway as gw
from secure.clients import TransportError
from secure.registry import _binding_storage_fields
from services import govern_coding_gateway as cg

ENV = {
    "CK_CODING_PILOT_ENABLED": "true",
    "CK_CODING_CLAUDE_MODELS": "nova-micro",
    "CK_CODING_CODEX_MODELS": "nova-lite",
    "CK_CODING_KEY_MAX_BUDGET_USD": "2",
}


@pytest.fixture
def pilot(env):  # noqa: F811
    _register(env, env.a.updated(verified_at=NOW))
    env.gate.policies.policies = _approved(env.a.id) + _approved(env.b.id)
    env.clock = [NOW]
    env.gateway = _gateway(env, now=lambda: env.clock[0])
    return env


def _preapproval(integration_id, verb, **over):
    """The row the pilot pre-approval endpoint writes."""
    return policy(**{"policy_id": f"pol-{verb}-{integration_id}", "resource_kind": "coding_gateway_key",
                     "resource_pattern": policy_gate.coding_scope(integration_id, verb), "action_pattern": verb,
                     "mode": "auto_approve", **over})


def _approved(integration_id):
    return [_preapproval(integration_id, "create"), _preapproval(integration_id, "revoke")]


def _register(env, binding):
    env.store.items[binding.id] = {"id": binding.id, **_binding_storage_fields(binding)}


def _gateway(env, now=None, **overrides):
    values = {**ENV, "CK_CODING_GATEWAY_INTEGRATION_ID": env.a.id, **overrides}
    return cg.CodingGateway(cg.CodingGatewayConfig.from_env(values), **({"now": now} if now else {}))


def _request(session="sess-0001", developer=OWNER, harness="claude-code"):
    return cg.CodingIssueRequest(session_id=session, developer=developer, harness=harness)


def _issue(env, **over):
    request = _request(**over)
    return env.gateway.issue(request, env.gateway.reserve(request))


def _generated(env):
    return [c for c in env.lite.calls if c["path"] == "/key/generate"]


def _lose_the_answer_to(env, path):
    """The gateway does the work, the caller never hears back."""

    def lossy(method, url, **kw):
        out = env.lite(method, url, **kw)
        if url.split("?")[0].endswith(path):
            raise TransportError("timeout")
        return out

    rt = cg.routes._runtime()
    rt.admin = lambda bd: gw.GatewayAdmin(bd, resolve_secret=env.resolvers[bd.id], transport=lossy, clock=lambda: NOW)


def test_issue_returns_a_bounded_key_for_the_session_on_the_configured_gateway(pilot):
    grant = _issue(pilot)
    (sent,) = _generated(pilot)
    body = sent["body"]
    assert body["models"] == ["nova-micro"] and body["max_budget"] == 2.0 and body["duration"] == "1h"
    assert body["rpm_limit"] and body["tpm_limit"]
    assert body["metadata"][gw.CK_OWNER] == OWNER and body["metadata"][gw.CK_INTEGRATION] == pilot.a.id
    assert gw.CK_CODING_SESSION_ID not in body["metadata"] and gw.CK_CODING_MODEL_ALIAS not in body["metadata"]
    assert grant.binding.guardrail_revision is None
    assert body["key_alias"] == grant.binding.key_alias
    assert grant.api_key == PLAIN and grant.model == "nova-micro" and grant.base_url == pilot.a.gateway_endpoint
    assert grant.binding.key_id in pilot.lite.keys
    assert PLAIN not in repr(grant) and MASTER not in repr(grant)
    assert PLAIN not in str(grant.binding.to_dict())
    assert PLAIN not in str(pilot.gate.table.__dict__) and PLAIN not in str([e.model_dump() for e in pilot.audit.events])


def test_codex_gets_the_v1_base_url_and_its_own_model(pilot):
    grant = _issue(pilot, harness="codex-cli")
    assert grant.base_url == pilot.a.gateway_endpoint + "/v1" and grant.model == "nova-lite"


def test_codex_override_reserves_its_gateway_without_changing_claude(pilot):
    _register(pilot, pilot.b.updated(verified_at=NOW))
    gateway = _gateway(pilot, CK_CODING_CODEX_GATEWAY_INTEGRATION_ID=pilot.b.id)
    assert gateway.reserve(_request()).integration_id == pilot.a.id
    codex = gateway.reserve(_request(harness="codex-cli"))
    assert (codex.integration_id, codex.gateway_endpoint) == (pilot.b.id, pilot.b.gateway_endpoint)


def test_unknown_codex_override_does_not_fall_back(pilot):
    gateway = _gateway(pilot, CK_CODING_CODEX_GATEWAY_INTEGRATION_ID="missing")
    assert gateway.readiness("codex-cli").code == "integration_not_found"
    assert gateway.readiness("claude-code").ready


def test_kiro_keeps_its_native_model_route(pilot):
    request = _request(harness="kiro-cli")
    assert pilot.gateway.reserve(request) is None and pilot.gateway.issue(request) is None
    ready = pilot.gateway.readiness("kiro-cli")
    assert ready.ready and ready.model_route == "native" and not _generated(pilot)


def test_reserve_is_stable_and_has_no_side_effects(pilot):
    first = pilot.gateway.reserve(_request())
    assert first == pilot.gateway.reserve(_request()) and first.key_id is None
    assert first.key_alias != pilot.gateway.reserve(_request(session="sess-0002")).key_alias
    assert first == cg.CodingBinding.from_dict(first.to_dict())
    assert not _generated(pilot)


def test_issue_needs_the_persisted_reservation(pilot):
    with pytest.raises(cg.CodingGatewayError) as e:
        pilot.gateway.issue(_request())
    assert e.value.code == "binding_required" and not _generated(pilot)


@pytest.mark.parametrize("change", [
    {"session_id": "sess-9999"}, {"developer": OTHER}, {"harness": "codex-cli"}, {"key_alias": "ck-coding-forged"},
    {"integration_id": "other"}, {"gateway_id": "gw-beta"}, {"gateway_endpoint": "https://elsewhere.example.com"},
    {"model": "nova-lite"},
])
def test_issue_refuses_a_reservation_that_no_longer_matches(pilot, change):
    binding = replace(pilot.gateway.reserve(_request()), **change)
    with pytest.raises(cg.CodingGatewayError) as e:
        pilot.gateway.issue(_request(), binding)
    assert e.value.code == "binding_mismatch" and not _generated(pilot)


def test_a_second_issue_for_a_session_creates_no_second_key_and_keeps_the_first(pilot):
    grant = _issue(pilot)
    with pytest.raises(cg.CodingGatewayError) as e:
        _issue(pilot)
    assert e.value.code == "already_issued"
    assert len(_generated(pilot)) == 1 and grant.binding.key_id in pilot.lite.keys


@pytest.mark.parametrize("env_change, code", [
    ({"CK_CODING_PILOT_ENABLED": "false"}, "pilot_disabled"),
    ({"CK_CODING_GATEWAY_INTEGRATION_ID": ""}, "integration_not_configured"),
    ({"CK_CODING_KEY_MAX_BUDGET_USD": ""}, "config_invalid"),
    ({"CK_CODING_KEY_MAX_BUDGET_USD": "nan"}, "config_invalid"),
    ({"CK_CODING_KEY_TTL": "90d"}, "config_invalid"),
    ({"CK_CODING_CLAUDE_MODELS": ""}, "harness_not_configured"),
    ({"CK_CODING_CLAUDE_MODELS": "not-served"}, "model_not_served"),
])
def test_missing_configuration_is_visible_and_issues_nothing(pilot, env_change, code):
    binding = pilot.gateway.reserve(_request())
    gateway = _gateway(pilot, **env_change)
    assert gateway.readiness("claude-code").code == code
    with pytest.raises(cg.CodingGatewayError) as e:
        gateway.issue(_request(), binding)
    assert e.value.code == code and not _generated(pilot)


def test_an_unverified_integration_issues_nothing(pilot):
    _register(pilot, pilot.a)
    assert pilot.gateway.readiness("claude-code").code == "integration_unverified"


def _console(kind="llm_gateway_key", **over):
    return policy(**{"policy_id": "pol-console", "resource_kind": kind, "action_pattern": "*", **over})


@pytest.mark.parametrize("policies", [
    lambda a, b: [],
    lambda a, b: [AUTO],  # a wildcard auto-approval is not a pilot pre-approval
    lambda a, b: [_preapproval(a, "create")],
    lambda a, b: [_preapproval(a, "revoke")],
    lambda a, b: _approved(b),
    lambda a, b: [_preapproval(a, v, resource_kind="llm_gateway_key") for v in ("create", "revoke")],
    lambda a, b: [_preapproval(a, v, resource_pattern="*") for v in ("create", "revoke")],
    lambda a, b: [_preapproval(a, v, action_pattern="*") for v in ("create", "revoke")],
    lambda a, b: _approved(a) + [_console()],  # a stricter console-key decision still applies
    lambda a, b: _approved(a) + [_console(mode="deny", action_pattern="create")],
    lambda a, b: _approved(a) + [_console(mode="deny", action_pattern="revoke")],
    lambda a, b: _approved(a) + [_console(kind="*")],
])
def test_issue_needs_an_exact_preapproval_that_nothing_stricter_overrides(pilot, policies):
    binding = pilot.gateway.reserve(_request())
    pilot.gate.policies.policies = policies(pilot.a.id, pilot.b.id)
    assert pilot.gateway.readiness("claude-code").code == "policy_not_preapproved"
    with pytest.raises(cg.CodingGatewayError):
        pilot.gateway.issue(_request(), binding)
    assert not _generated(pilot)


def test_a_broader_auto_approval_does_not_displace_the_exact_one(pilot):
    pilot.gate.policies.policies = _approved(pilot.a.id) + [AUTO]
    assert pilot.gateway.readiness("claude-code").ready


def test_session_keys_run_as_their_own_commands(pilot):
    grant = _issue(pilot)
    assert pilot.gateway.revoke(grant.binding).state == "Confirmed"
    actions = sorted(r["command_action"] for r in pilot.gate.table.rows.values())
    assert actions == ["coding_gateway_key:create", "coding_gateway_key:revoke"]


def test_pilot_preapproval_does_not_preapprove_console_keys(pilot):
    out = _create(pilot)
    assert out.status_code == 202 and not _generated(pilot)
    (row,) = pilot.gate.table.rows.values()
    assert (row["command_action"], row["status"]) == ("llm_gateway_key:create", "pending")


def test_the_generic_request_route_cannot_open_a_session_key_command(pilot, monkeypatch):
    monkeypatch.setattr(approval_requests.settings, "APPROVAL_REQUESTS_TABLE_NAME", "requests", raising=False)
    monkeypatch.setattr(rbac, "_extract_role", lambda _r: Role.ADMIN)
    app = FastAPI()
    app.include_router(approval_requests.router)
    for verb in ("create", "revoke"):
        r = TestClient(app).post("/approval-requests", headers={"x-test-principal": OWNER}, json={
            "resource_kind": "coding_gateway_key", "resource_id": pilot.a.id, "action": verb,
            "resource_label": "forged", "justification": "forged"})
        assert r.status_code == 400, r.text
    assert not pilot.gate.table.rows


def _run_coding(env, action, target, revision, payload, **transient):
    actor = commands.Actor(OWNER, Role.VIEWER)
    intent = commands.prepare_command(actor, action, target, revision, "idem-forged-0001", payload=payload)
    return commands.dispatch(intent.intent_id, transient=transient)


def _revoke_payload(env, key_id, **over):
    return {"op": "revoke", "integration_id": env.a.id, "key_id": key_id, "owner": OWNER,
            "key_alias": env.lite.keys[key_id]["key_alias"], "key_owner": OWNER, **over}


def _forge_revoke(env, key_id, payload):
    return _run_coding(env, cg.routes.CODING_KEY_REVOKE_ACTION, f"{env.a.id}/{key_id}",
                       cg.routes._key_revision(payload), payload)


def test_the_session_revoke_command_cannot_delete_a_console_key(pilot):
    key_id = pilot.lite.add(1)
    with pytest.raises(commands.DefinitiveFailure):
        _forge_revoke(pilot, key_id, _revoke_payload(pilot, key_id))
    assert key_id in pilot.lite.keys


@pytest.mark.parametrize("over", [{"key_alias": "ck-coding-" + "b" * 40}, {"key_owner": OTHER}])
def test_the_session_revoke_command_is_bound_to_the_persisted_alias_and_owner(pilot, over):
    key_id = _issue(pilot).binding.key_id
    with pytest.raises(commands.DefinitiveFailure):
        _forge_revoke(pilot, key_id, _revoke_payload(pilot, key_id, **over))
    assert key_id in pilot.lite.keys


def test_a_key_already_deleted_when_the_revoke_runs_counts_as_revoked(pilot):
    key_id = _issue(pilot).binding.key_id
    payload = _revoke_payload(pilot, key_id)
    revision = cg.routes._key_revision(payload)
    intent = commands.prepare_command(commands.Actor(OWNER, Role.VIEWER), cg.routes.CODING_KEY_REVOKE_ACTION,
                                      f"{pilot.a.id}/{key_id}", revision, "idem-deleted-0001", payload=payload)
    pilot.lite.deleted[key_id] = pilot.lite.keys.pop(key_id)
    lease = commands.claim_execution(intent.intent_id, revision)
    assert cg.routes._execute_coding_revoke(lease) == {"status": "revoked", "key_id": key_id}
    assert not [c for c in pilot.lite.calls if c["path"] == "/key/delete"]


@pytest.mark.parametrize("mode, code", [("require_approval", "approval_required"), ("deny", "policy_denied")])
def test_a_stricter_policy_on_the_actual_key_still_governs_its_revoke(pilot, mode, code):
    grant = _issue(pilot)
    pilot.gate.policies.policies.append(_console(
        mode=mode, action_pattern="revoke", resource_pattern=f"{pilot.a.id}/{grant.binding.key_id}"))
    result = pilot.gateway.revoke(grant.binding)
    assert (result.state, result.code) == ("Pending", code)
    assert grant.binding.key_id in pilot.lite.keys


def test_revoke_stays_pending_if_the_policy_evaluator_raises(pilot, monkeypatch):
    from services import approval_policy_engine

    grant = _issue(pilot)

    def unavailable(**_):
        raise RuntimeError("policy read failed")

    monkeypatch.setattr(approval_policy_engine, "evaluate", unavailable)
    result = pilot.gateway.revoke(grant.binding)
    assert (result.state, result.code) == ("Pending", "policy_unavailable")
    assert grant.binding.key_id in pilot.lite.keys


@pytest.mark.parametrize("change", [
    {"owner": OTHER}, {"spec": {"alias": "console"}}, {"spec": {"alias": "ck-coding-session"}}, {"spec": {"models": ["nova-micro", "nova-lite"]}},
])
def test_the_session_create_command_refuses_a_key_that_is_not_a_session_key(pilot, change):
    spec = pilot.gateway.config.spec("ck-coding-" + "a" * 40, ["nova-micro"]).model_dump()
    payload = {"op": "create", "integration_id": pilot.a.id, "owner": OWNER,
               "spec": {**spec, **change.get("spec", {})}, **{k: v for k, v in change.items() if k != "spec"}}
    with pytest.raises(commands.DefinitiveFailure):
        _run_coding(pilot, cg.routes.CODING_KEY_CREATE_ACTION, pilot.a.id, cg.routes._create_revision(payload), payload)
    assert not _generated(pilot)


def test_ready_when_everything_is_in_place(pilot):
    ready = pilot.gateway.readiness("claude-code")
    assert (ready.ready, ready.code, ready.model, ready.model_route) == (True, "ready", "nova-micro", "gateway")


def test_revoke_deletes_the_session_key_and_is_repeatable(pilot):
    other = pilot.lite.add(1)
    grant = _issue(pilot)
    result = pilot.gateway.revoke(grant.binding)
    assert result.state == "Confirmed" and result.key_ids == (grant.binding.key_id,)
    assert grant.binding.key_id not in pilot.lite.keys and other in pilot.lite.keys
    assert pilot.gateway.revoke(grant.binding).state == "Confirmed"


def test_revoke_still_works_when_the_pilot_is_switched_off(pilot):
    grant = _issue(pilot)
    off = cg.CodingGateway(cg.CodingGatewayConfig.from_env({}))
    assert off.revoke(grant.binding).state == "Confirmed" and grant.binding.key_id not in pilot.lite.keys


@pytest.mark.parametrize("change", [
    {"metadata": {gw.CK_OWNER: OTHER, gw.CK_MANAGED: True}},
    {"metadata": {gw.CK_OWNER: OWNER}},
    {"key_alias": "someone-elses"},
])
def test_revoke_refuses_a_key_the_session_does_not_demonstrably_own(pilot, change):
    grant = _issue(pilot)
    row = pilot.lite.keys[grant.binding.key_id]
    if "metadata" in change:
        change = {"metadata": {**change["metadata"], gw.CK_INTEGRATION: pilot.a.id, gw.CK_GATEWAY: pilot.a.gateway_id}}
    row.update(change)
    result = pilot.gateway.revoke(grant.binding)
    assert (result.state, result.code) == ("Failed", "key_not_owned") and grant.binding.key_id in pilot.lite.keys


def test_revoke_reports_failed_when_the_gateway_binding_moved(pilot):
    grant = _issue(pilot)
    _register(pilot, pilot.a.updated(gateway_endpoint="https://elsewhere.gateway.example.com"))
    result = pilot.gateway.revoke(grant.binding)
    assert (result.state, result.code) == ("Failed", "binding_changed")


def test_revoke_is_pending_while_the_gateway_cannot_be_read(pilot):
    grant = _issue(pilot)
    pilot.lite.fail["/key/list"] = 500
    assert pilot.gateway.revoke(grant.binding).state == "Pending"


def test_revoke_is_pending_when_the_delete_is_not_confirmed(pilot):
    grant = _issue(pilot)
    pilot.lite.ghost_delete.add(grant.binding.key_id)
    assert pilot.gateway.revoke(grant.binding).state == "Pending"


def test_revoke_waits_for_approval_if_preapproval_was_withdrawn(pilot):
    grant = _issue(pilot)
    pilot.gate.policies.policies = []
    result = pilot.gateway.revoke(grant.binding)
    assert (result.state, result.code) == ("Pending", "approval_required") and result.approval_request_id
    assert grant.binding.key_id in pilot.lite.keys


def test_a_lost_issuance_answer_rolls_the_orphan_back(pilot):
    _lose_the_answer_to(pilot, "/key/generate")
    with pytest.raises(cg.CodingGatewayError) as e:
        _issue(pilot)
    assert e.value.code == "issuance_outcome_unknown" and e.value.cleanup.state == "Confirmed"
    assert not pilot.lite.keys and len(_generated(pilot)) == 1


def test_an_orphan_that_cannot_be_found_yet_stays_pending_until_settled(pilot):
    binding = pilot.gateway.reserve(_request())
    result = pilot.gateway.revoke(binding)
    assert (result.state, result.code) == ("Pending", "not_settled")
    pilot.clock[0] = NOW + timedelta(minutes=11)
    assert pilot.gateway.revoke(binding).state == "Confirmed"


def test_a_reserved_binding_reconciles_an_orphan_by_alias(pilot):
    grant = _issue(pilot)
    result = pilot.gateway.revoke(pilot.gateway.reserve(_request()))  # what the caller persisted: no key id
    assert result.state == "Confirmed" and result.key_ids == (grant.binding.key_id,) and not pilot.lite.keys


def test_an_operator_revoke_is_attributed_to_the_operator(pilot):
    grant = _issue(pilot)
    assert pilot.gateway.revoke(grant.binding, requested_by=OTHER).state == "Confirmed"
    assert any(OTHER == e.created_by for e in pilot.audit.events)


def _usage_client(pilot):
    asked = []

    def list_usage(start, end, cursor=None, *, key_id=None):
        asked.append((start, end, cursor, key_id))
        return "rows"

    cg.routes._runtime().litellm = lambda bd: SimpleNamespace(list_usage=list_usage)
    return asked


def test_usage_reads_only_the_session_key_even_after_revoke_and_with_the_pilot_off(pilot):
    grant = _issue(pilot)
    pilot.gateway.revoke(grant.binding)
    asked = _usage_client(pilot)
    off = cg.CodingGateway(cg.CodingGatewayConfig.from_env({}))
    assert off.usage(grant.binding, NOW, NOW + timedelta(hours=1), cursor="2") == "rows"
    assert asked == [(NOW, NOW + timedelta(hours=1), "2", grant.binding.key_id)]


@pytest.mark.parametrize("change, reason", [
    ({"key_id": None}, "no_key_issued"),
    ({"gateway_id": "gw-beta"}, "binding_changed"),
    ({"gateway_endpoint": "https://elsewhere.example.com"}, "binding_changed"),
    ({"integration_id": "missing"}, "integration_unusable"),
])
def test_usage_is_unavailable_rather_than_read_from_the_wrong_place(pilot, change, reason):
    binding = replace(_issue(pilot).binding, **change)
    asked = _usage_client(pilot)
    result = pilot.gateway.usage(binding, NOW, NOW)
    assert result.data is None and result.source.reason == reason and not asked


def test_the_singleton_reads_server_configuration(monkeypatch):
    for name, value in {**ENV, "CK_CODING_GATEWAY_INTEGRATION_ID": "x"}.items():
        monkeypatch.setenv(name, value)
    assert cg.get_coding_gateway().config.enabled


def test_the_key_allows_only_the_reserved_model_even_when_more_are_configured(pilot):
    pilot.gateway = _gateway(pilot, CK_CODING_CLAUDE_MODELS="nova-micro,nova-lite", now=lambda: NOW)
    grant = _issue(pilot)
    assert grant.model == "nova-micro" and _generated(pilot)[0]["body"]["models"] == ["nova-micro"]


def test_codex_is_not_ready_on_a_gateway_whose_global_guardrail_refuses_the_responses_route(pilot):
    guardrail = {"scope": "global", "scope_id": "global", "guardrail_id": "abc123", "numeric_version": 1,
                 "mode": "enforce", "input_enabled": True, "output_enabled": True, "revision": 1}
    _register(pilot, pilot.a.updated(verified_at=NOW, guardrail_bindings=[guardrail]))
    assert pilot.gateway.readiness("codex-cli").code == "route_refused_by_guardrail"
    assert pilot.gateway.readiness("claude-code").ready
    with pytest.raises(cg.CodingGatewayError):
        _issue(pilot, harness="codex-cli")
    assert not _generated(pilot)
