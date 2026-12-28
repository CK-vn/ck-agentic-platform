"""Registry mutations run only through the approval gate, with strict durable audit.

Drives the REAL route handlers, `secure.commands` (over the CAS fake) and the real executors
in `secure.registry_gate`; only the registry's store/inventory/vendor edges and the audit
service are fakes. The matrix asserts the registry store, the vendor probes and the rollout
reader are untouched on every path that must not write.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.routes import secure_integrations as route
from core import rbac
from core.rbac import Role
from models.govern_audit import AuditEvent
from secure import audit, commands, registry_gate
from secure.contracts import CapabilityState, IntegrationBinding
from secure.registry import IntegrationRegistry, Rollout, StaleTarget, StoreError
from secure_fixtures import ACCOUNT, NOW, FakeStore, make_binding
from secure_gate_fakes import install_gate, policy
from test_secure_registry import FakeClient, FakeDeployments, FakeInventory, FakeLangfuse, LF, ecs_match, record

REQUESTER, APPROVER = "alice@example.com", "bob@example.com"
A = make_binding("gw-alpha")
ROLES = {"viewer": Role.VIEWER, "operator": Role.OPERATOR, "admin": Role.ADMIN}
SCENARIOS = ["discover", "verify", "reconcile"]


class FakeAudit:
    """GovernAuditService stand-in. `fail_on`: action substrings whose append raises or buffers."""

    def __init__(self):
        self.events: List[AuditEvent] = []
        self.buffered: set = set()
        self.raise_on: set = set()
        self.buffer_on: set = set()

    def append(self, req, created_by=None, **kw):
        if any(k in req.action for k in self.raise_on):
            raise RuntimeError("audit table down")
        event = AuditEvent(**req.model_dump(), created_by=created_by)
        self.events.append(event)
        if any(k in req.action for k in self.buffer_on):
            self.buffered.add(event.id)
        return event

    def was_buffered(self, event_id):
        return event_id in self.buffered

    @property
    def kinds(self):
        return [e.action.rsplit(".", 1)[-1] for e in self.events]


class Edges:
    """Counts every touch of the registry's write/probe/rollout edges."""

    def __init__(self):
        self.probes = 0
        self.rollouts = 0
        self.records = [record("gw-alpha"), record("gw-beta", "us-west-2")]

    def client_factory(self, binding):
        self.probes += 1
        return FakeClient({"litellm.version": CapabilityState.AVAILABLE}), None

    def find_ecs_service(self, rec):
        return ecs_match(rec["deployment_id"], rec["region"])

    def read_rollout(self, binding):
        self.rollouts += 1
        return Rollout(5, 5)


@pytest.fixture
def env(monkeypatch):
    gate = install_gate(monkeypatch, [policy(policy_id="p-int", resource_kind="integration", action_pattern="*", quorum=1)])
    monkeypatch.setattr(rbac, "_extract_role", lambda request: ROLES[request.headers["x-test-role"]])
    store, edges, fake_audit = FakeStore(A), Edges(), FakeAudit()
    reg = IntegrationRegistry(
        store, now=lambda: NOW, deployments=FakeDeployments(*edges.records), inventory=edges,
        langfuse=FakeLangfuse(LF), client_factory=edges.client_factory,
    )
    monkeypatch.setattr(registry_gate, "registry_provider", lambda: reg)
    monkeypatch.setattr(audit, "service_provider", lambda: fake_audit)
    app = FastAPI()
    app.include_router(route.router, prefix="/api/v1")
    app.dependency_overrides[route.get_registry] = lambda: reg
    app.dependency_overrides[route.get_discovery_registry_factory] = lambda: (lambda: reg)
    return SimpleNamespace(gate=gate, store=store, edges=edges, audit=fake_audit, reg=reg, client=TestClient(app), monkeypatch=monkeypatch)


def call(env, scenario, *, principal=REQUESTER, role="admin", version=1, key=None):
    path, body = {
        "discover": ("/discover", {"apply": True}),
        "verify": (f"/{A.id}/verify", {"expected_version": version}),
        "reconcile": (f"/{A.id}/reconcile", {"expected_version": version}),
    }[scenario]
    headers = {"x-test-role": role, "x-test-principal": principal}
    if key:
        headers["Idempotency-Key"] = key
    return env.client.post(f"/api/v1/secure/integrations{path}", headers=headers, json=body)


def approve(env, intent_id, who=APPROVER):
    return commands.cast_vote(commands.Actor(who, Role.ADMIN), intent_id, "approve")


def pending(env, scenario):
    r = call(env, scenario)
    assert r.status_code == 202, r.text
    return r.json()["approval_request_id"]


def no_registry_write(env):
    assert env.store.put_calls == [] and env.store.puts == []
    assert env.edges.probes == 0 and env.edges.rollouts == 0


def stored(env, integration_id=A.id):
    return IntegrationBinding.model_validate_json(env.store.items[integration_id]["binding_json"])


def drift(env, scenario):
    if scenario == "discover":
        env.edges.records[0]["outputs"]["gateway_endpoint"] = "https://gw-alpha.moved.example.com"
    else:
        env.store.items[A.id] = {"id": A.id, "binding_json": A.updated(binding_version=2, desired_revision=9).model_dump_json()}


# --------------------------------------------------------------------------- pending / no write


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_a_request_is_pending_audited_and_writes_nothing(env, scenario):
    r = call(env, scenario)
    assert r.status_code == 202 and r.json()["status"] == "pending_approval" and "Nothing has been written" in r.json()["message"]
    no_registry_write(env)
    assert env.audit.kinds == ["requested"]
    row = env.gate.table.rows[r.json()["approval_request_id"]]
    assert row["status"] == commands.PENDING and row["execution_state"] == commands.EXEC_NONE


def test_dry_run_creates_no_intent_and_no_audit_event(env):
    r = env.client.post("/api/v1/secure/integrations/discover", headers={"x-test-role": "admin", "x-test-principal": REQUESTER}, json={})
    assert r.status_code == 200 and r.json()["applied"] is False
    no_registry_write(env)
    assert env.gate.table.rows == {} and env.audit.events == []


def test_discover_with_nothing_to_apply_creates_no_intent(env):
    env.reg.apply_discovery(expected_digest=env.reg.plan_discovery().plan_digest)
    env.store.puts.clear()
    r = call(env, "discover")
    assert r.status_code == 200 and r.json()["status"] == "nothing_to_apply"
    assert env.gate.table.rows == {}


# --------------------------------------------------------------------------- gate refusals


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_policy_deny_is_403_with_no_intent_no_audit_and_no_write(env, scenario):
    env.gate.policies.policies[:] = [policy(policy_id="p-deny", resource_kind="integration", action_pattern="*", mode="deny")]
    r = call(env, scenario)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "policy_denied"
    no_registry_write(env)
    assert env.gate.table.rows == {} and env.audit.events == []


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("how", ["unreadable", "raises"])
def test_unreadable_or_raising_policy_is_503_with_no_intent_and_no_write(env, scenario, how):
    if how == "unreadable":
        env.gate.policies.read_ok = False
    else:
        env.gate.policies.raise_exc = RuntimeError("table gone")
    r = call(env, scenario)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "policy_unavailable"
    no_registry_write(env)
    assert env.gate.table.rows == {} and env.audit.events == []


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_an_unconfigured_approval_store_is_503_and_nothing_is_written(env, scenario):
    def unconfigured():
        raise commands.StoreUnavailable("APPROVAL_REQUESTS_TABLE_NAME is not configured; protected operations are disabled")

    env.monkeypatch.setattr(commands, "_table", unconfigured)
    r = call(env, scenario)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "approval_store_unavailable"
    no_registry_write(env)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_an_expired_approval_cannot_execute(env, scenario):
    intent = pending(env, scenario)
    env.gate.table.rows[intent]["expires_at"] = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    with pytest.raises(commands.Expired):
        approve(env, intent)
    with pytest.raises(commands.CommandError):
        commands.dispatch(intent)
    no_registry_write(env)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_denied_cancelled_and_self_approved_intents_cannot_execute(env, scenario):
    intent = pending(env, scenario)
    with pytest.raises(commands.SelfApproval):
        commands.cast_vote(commands.Actor(REQUESTER, Role.ADMIN), intent, "approve")
    with pytest.raises(commands.CommandError):
        commands.dispatch(intent)  # still pending
    commands.cast_vote(commands.Actor(APPROVER, Role.ADMIN), intent, "deny")
    with pytest.raises(commands.CommandError):
        commands.dispatch(intent)
    no_registry_write(env)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_a_viewer_or_operator_cannot_request(env, scenario):
    for role in ("viewer", "operator"):
        assert call(env, scenario, role=role).status_code == 403
    assert env.gate.table.rows == {} and env.audit.events == []
    no_registry_write(env)


# --------------------------------------------------------------------------- audit


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("mode", ["raise_on", "buffer_on"])
def test_audit_unavailable_at_request_withdraws_the_intent_and_writes_nothing(env, scenario, mode):
    getattr(env.audit, mode).add("requested")
    r = call(env, scenario)
    assert r.status_code == 503 and r.json()["detail"]["code"] == "audit_unavailable"
    no_registry_write(env)
    (row,) = env.gate.table.rows.values()
    assert row["status"] == commands.CANCELLED  # not left pending without an audit record


@pytest.mark.parametrize("scenario", SCENARIOS)
@pytest.mark.parametrize("mode", ["raise_on", "buffer_on"])
def test_audit_unavailable_before_the_first_write_is_a_definite_failure_with_no_write(env, scenario, mode):
    intent = pending(env, scenario)
    getattr(env.audit, mode).add("started")
    approve(env, intent)
    with pytest.raises(commands.DefinitiveFailure) as e:
        commands.dispatch(intent)
    assert e.value.status_code == 503 and e.value.result["code"] == "audit_unavailable"
    no_registry_write(env)
    assert env.gate.table.rows[intent]["execution_state"] == commands.EXEC_FAILED
    with pytest.raises(commands.CommandError):  # the lease is spent: a new approval is required
        commands.dispatch(intent)


def test_strict_audit_rejects_a_buffered_event_from_the_real_service(monkeypatch):
    from services.govern_audit_service import GovernAuditService

    class DownTable:
        def put_item(self, **kw):
            raise RuntimeError("table down")

    monkeypatch.setattr(GovernAuditService, "__init__", lambda self, *a, **k: setattr(self, "table", DownTable()) or setattr(self, "table_name", "t") or setattr(self, "region", "us-east-1"))
    monkeypatch.setattr(GovernAuditService, "_table_ok", None)
    monkeypatch.setattr(GovernAuditService, "_table_failed_at", None)
    monkeypatch.setattr(GovernAuditService, "_mem", [])
    svc = GovernAuditService()
    monkeypatch.setattr(audit, "service_provider", lambda: svc)
    with pytest.raises(audit.AuditUnavailable) as e:
        audit.record(audit.STARTED, actor=REQUESTER, intent_id="cmd-1", action="integration:verify", target="x")
    assert e.value.code == "audit_buffered" and len(GovernAuditService._mem) == 1  # visible in the feed, not durable
    with pytest.raises(audit.AuditUnavailable):  # and during the cool-off it stays closed
        audit.record(audit.STARTED, actor=REQUESTER, intent_id="cmd-2", action="integration:verify", target="x")


def test_strict_audit_accepts_a_durable_event(monkeypatch):
    fake = FakeAudit()
    monkeypatch.setattr(audit, "service_provider", lambda: fake)
    ev = audit.record(audit.REQUESTED, actor=REQUESTER, intent_id="cmd-1", action="integration:verify", target="x", details={"revision": "r"})
    assert ev.action == audit.REQUESTED and json.loads(ev.decision_context)["is_test"] is False


# --------------------------------------------------------------------------- stale targets


@pytest.mark.parametrize("scenario", ["verify", "reconcile"])
def test_a_stale_expected_version_is_409_before_any_intent(env, scenario):
    r = call(env, scenario, version=7)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "requires_new_approval"
    assert env.gate.table.rows == {} and env.audit.events == []
    no_registry_write(env)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_drift_after_approval_is_409_with_zero_writes_and_an_unclaimed_intent(env, scenario):
    intent = pending(env, scenario)
    approve(env, intent)
    drift(env, scenario)
    with pytest.raises(commands.RevisionMismatch) as e:
        commands.dispatch(intent)
    assert e.value.status_code == 409
    assert env.gate.table.rows[intent]["execution_state"] == commands.EXEC_NONE
    assert env.store.put_calls == [] and env.edges.probes == 0 and env.edges.rollouts == 0
    assert env.audit.kinds == ["requested"]  # not even `started`: nothing ran


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_drift_between_claim_and_write_is_a_definite_409_failure_with_zero_writes(env, scenario):
    """The revision check passed, then the target moved before the executor wrote."""
    intent = pending(env, scenario)
    approve(env, intent)
    row = env.gate.table.rows[intent]
    drift(env, scenario)
    lease = commands.ExecutionLease(intent_id=intent, lease_id="l1", action=row["command_action"], target=row["resource_id"],
                                    revision=row["command_revision"], requested_by=REQUESTER, payload=commands.payload_of(row), claimed_at=NOW.isoformat())
    execute = {"discover": registry_gate._execute_discover, "verify": registry_gate._execute_verify, "reconcile": registry_gate._execute_reconcile}[scenario]
    with pytest.raises(commands.DefinitiveFailure) as e:
        execute(lease)
    assert e.value.status_code == 409 and e.value.result["code"] == "requires_new_approval"
    assert env.store.puts == [] and env.edges.rollouts == 0
    assert env.audit.kinds[-2:] == ["started", "stale"]


# --------------------------------------------------------------------------- partial / unknown


def fail_second_put(env):
    env.store.put_script = [None, {"commit": False, "error": StoreError("store_access_denied")}]


def test_partial_discover_is_recorded_unknown_and_never_rerun(env):
    env.store.items.pop(A.id)  # discovery creates both gateways
    intent = pending(env, "discover")
    approve(env, intent)
    fail_second_put(env)
    with pytest.raises(registry_gate.RegistryCommandUnknown) as e:
        commands.dispatch(intent)
    row = env.gate.table.rows[intent]
    assert row["execution_state"] == commands.EXEC_UNKNOWN and e.value.code == "partial_apply"
    assert row["execution_result"]["written"] and "store_access_denied" in row["execution_result"]["failed"]
    assert len(env.store.puts) == 1
    calls = len(env.store.put_calls)
    with pytest.raises(commands.ReconcileRequired):
        commands.dispatch(intent)
    assert len(env.store.put_calls) == calls and env.audit.kinds[-1] == "unknown"


def test_definite_refusal_of_the_first_write_is_a_failed_command_with_no_write(env):
    env.store.items.pop(A.id)
    intent = pending(env, "discover")
    approve(env, intent)
    env.store.put_script = [{"commit": False, "error": StoreError("store_throttled")}]
    with pytest.raises(commands.DefinitiveFailure) as e:
        commands.dispatch(intent)
    assert e.value.status_code == 503 and env.store.puts == []
    assert env.gate.table.rows[intent]["execution_state"] == commands.EXEC_FAILED


def test_conflict_mid_batch_is_unknown_with_the_written_ids(env):
    env.store.items.pop(A.id)
    intent = pending(env, "discover")
    approve(env, intent)
    plan = env.reg.plan_discovery()
    first, second = [e.integration_id for e in plan.entries]
    other = {make_binding("gw-alpha").id: make_binding("gw-alpha"), make_binding("gw-beta", "us-west-2").id: make_binding("gw-beta", "us-west-2")}[second]
    env.store.race = lambda: env.store.items.update({second: {"id": second, "binding_json": other.model_dump_json()}})
    with pytest.raises(registry_gate.RegistryCommandUnknown) as e:
        commands.dispatch(intent)
    assert e.value.code == "partial_stale" and e.value.result["written"] == first
    assert env.gate.table.rows[intent]["execution_state"] == commands.EXEC_UNKNOWN


@pytest.mark.parametrize("scenario", ["verify", "reconcile"])
def test_an_unsettled_timeout_is_unknown_not_failed_and_not_retried(env, scenario):
    intent = pending(env, scenario)
    approve(env, intent)
    env.store.put_script = [{"commit": False, "error": StoreError("store_timeout"), "late_commit": True}]
    with pytest.raises(registry_gate.RegistryCommandUnknown) as e:
        commands.dispatch(intent)
    assert e.value.code == "write_outcome_unknown"
    assert env.gate.table.rows[intent]["execution_state"] == commands.EXEC_UNKNOWN and env.store.put_calls == [A.id]
    with pytest.raises(commands.ReconcileRequired):
        commands.dispatch(intent)


def test_the_route_reports_an_unknown_outcome_as_502_command_outcome_unknown(env):
    env.gate.policies.policies[:] = [policy(policy_id="p-auto", resource_kind="integration", action_pattern="*", mode="auto_approve")]
    env.store.put_script = [{"commit": False, "error": StoreError("store_timeout"), "reads_fail": True}]
    r = call(env, "verify")
    assert r.status_code == 502 and r.json()["detail"]["code"] == "command_outcome_unknown"
    assert "Do not retry" in r.json()["detail"]["message"] or "do not retry" in r.json()["detail"]["message"]


# --------------------------------------------------------------------------- success


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_an_approved_command_writes_exactly_once_with_a_full_audit_trail(env, scenario):
    if scenario == "discover":
        env.store.items.pop(A.id)
    intent = pending(env, scenario)
    assert env.store.put_calls == []
    approve(env, intent)
    result = commands.dispatch(intent)
    assert result["code"] == "applied" and result["audit"] == "recorded"
    if scenario == "discover":
        assert sorted(result["written"].split(",")) == sorted([A.id, make_binding("gw-beta", "us-west-2").id])
    else:
        assert stored(env).binding_version == 2 and env.store.puts == [A.id]
    assert env.audit.kinds == ["requested", "started", "succeeded"]
    row = env.gate.table.rows[intent]
    assert row["execution_state"] == commands.EXEC_SUCCEEDED
    with pytest.raises(commands.AlreadyClaimed):
        commands.dispatch(intent)
    n = len(env.store.put_calls)
    replay = call(env, scenario) if scenario == "discover" else call(env, scenario, version=1)
    assert len(env.store.put_calls) == n  # a replayed request never writes again
    assert replay.status_code in (200, 409)


def test_an_auto_approved_policy_still_audits_before_it_writes(env):
    env.gate.policies.policies[:] = [policy(policy_id="p-auto", resource_kind="integration", action_pattern="*", mode="auto_approve")]
    r = call(env, "verify")
    assert r.status_code == 200 and r.json()["status"] == "executed" and r.json()["result"]["binding_version"] == "2"
    assert env.audit.kinds == ["requested", "started", "succeeded"]
    again = call(env, "verify")
    assert again.status_code == 200 and again.json()["replayed"] is True and len(env.store.puts) == 1


def test_a_failed_final_audit_does_not_change_the_command_outcome_but_is_flagged(env):
    intent = pending(env, "verify")
    approve(env, intent)
    env.audit.raise_on.add("succeeded")
    result = commands.dispatch(intent)
    assert result["audit"] == "incomplete" and stored(env).binding_version == 2
    assert env.gate.table.rows[intent]["execution_state"] == commands.EXEC_SUCCEEDED


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_no_reference_or_secret_reaches_the_intent_or_the_audit_trail(env, scenario):
    if scenario == "discover":
        env.store.items.pop(A.id)
    intent = pending(env, scenario)
    approve(env, intent)
    commands.dispatch(intent)
    blob = json.dumps(env.gate.table.rows[intent], default=str) + "".join(e.decision_context + e.summary for e in env.audit.events)
    for needle in ("arn:", ACCOUNT, "secretsmanager", "gateway.example", "langfuse", "sk-"):
        assert needle not in blob


def test_there_is_no_request_flag_that_skips_the_gate(env):
    headers = {"x-test-role": "admin", "x-test-principal": REQUESTER, "x-approval-id": "x", "x-approved": "true"}
    r = env.client.post("/api/v1/secure/integrations/discover?approved=true", headers=headers, json={"apply": True, "approved": True})
    assert r.status_code == 422
    r = env.client.post(f"/api/v1/secure/integrations/{A.id}/verify", headers=headers, json={"expected_version": 1, "approved": True})
    assert r.status_code == 422
    no_registry_write(env)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_a_crash_after_the_durable_started_event_is_unknown_and_reconcilable_never_retried(env, scenario):
    """`started` is durable before any write, so an executor that dies leaves evidence to reconcile from."""
    if scenario == "discover":
        env.store.items.pop(A.id)
    intent = pending(env, scenario)
    approve(env, intent)

    def die(*a, **k):
        raise RuntimeError("process died mid-command")

    env.monkeypatch.setattr(env.reg, {"discover": "apply_discovery", "verify": "verify", "reconcile": "reconcile"}[scenario], die)
    with pytest.raises(RuntimeError):
        commands.dispatch(intent)
    row = env.gate.table.rows[intent]
    assert row["execution_state"] == commands.EXEC_UNKNOWN
    assert env.audit.kinds == ["requested", "started"]  # no terminal event: this is what reconciliation starts from
    with pytest.raises(commands.ReconcileRequired):
        commands.dispatch(intent)  # never retried
    done = commands.reconcile_execution(commands.Actor(APPROVER, Role.ADMIN), intent, "failed", detail="verified the registry row is unchanged")
    assert done["execution_state"] == commands.EXEC_FAILED
    with pytest.raises(commands.CommandError):
        commands.dispatch(intent)
    assert env.store.puts == [] and env.edges.probes == 0


# --------------------------------------------------------------------------- targeted discovery (one gateway_id)

BETA = make_binding("gw-beta", "us-west-2").id


def discover_call(env, **body):
    headers = {"x-test-role": "admin", "x-test-principal": REQUESTER}
    return env.client.post("/api/v1/secure/integrations/discover", headers=headers, json=body)


def move(env, index, host):
    env.edges.records[index]["outputs"]["gateway_endpoint"] = f"https://{host}.moved.example.com"


def targeted_pending(env, gateway_id="gw-beta"):
    r = discover_call(env, apply=True, gateway_id=gateway_id)
    assert r.status_code == 202, r.text
    return r.json()["approval_request_id"]


def test_targeted_preview_reports_only_the_selected_gateway_and_writes_nothing(env):
    r = discover_call(env, gateway_id="gw-beta")
    assert r.status_code == 200, r.text
    assert [(c["gateway_id"], c["action"]) for c in r.json()["candidates"]] == [("gw-beta", "create")]
    no_registry_write(env)
    assert env.gate.table.rows == {} and env.audit.events == []


def test_targeted_apply_writes_only_the_selected_gateway_beside_a_pending_unrelated_change(env):
    move(env, 0, "gw-alpha")  # the default plan would update alpha as well
    before = dict(env.store.items[A.id])
    r = discover_call(env, apply=True, gateway_id="gw-beta")
    assert r.status_code == 202, r.text
    assert r.json()["gateway_id"] == "gw-beta" and r.json()["entries"] == 1
    intent = r.json()["approval_request_id"]
    row = env.gate.table.rows[intent]
    assert commands.payload_of(row)["gateway_id"] == "gw-beta"
    assert [e["integration_id"] for e in commands.payload_of(row)["entries"]] == [BETA]
    # the approval queue shows the label, never the payload
    assert row["resource_label"] == "Apply integration discovery for gateway gw-beta only"
    assert "gw-beta" in row["justification"]
    approve(env, intent)
    result = commands.dispatch(intent)
    assert result["code"] == "applied" and result["written"] == BETA
    assert env.store.put_calls == [BETA] and env.store.items[A.id] == before
    assert env.audit.kinds == ["requested", "started", "succeeded"]
    assert all(json.loads(e.decision_context)["gateway_id"] == "gw-beta" for e in env.audit.events)


def test_an_unrelated_change_after_approval_does_not_stale_a_targeted_plan(env):
    intent = targeted_pending(env)
    approve(env, intent)
    move(env, 0, "gw-alpha")
    assert commands.dispatch(intent)["written"] == BETA
    assert env.store.put_calls == [BETA]


@pytest.mark.parametrize("change", ["moved", "removed"])
def test_a_stale_targeted_plan_is_409_with_zero_writes(env, change):
    intent = targeted_pending(env)
    approve(env, intent)
    if change == "moved":
        move(env, 1, "gw-beta")
    else:
        env.reg._deployments = FakeDeployments(env.edges.records[0])
    with pytest.raises(commands.RevisionMismatch):
        commands.dispatch(intent)
    assert env.gate.table.rows[intent]["execution_state"] == commands.EXEC_NONE
    assert env.store.put_calls == [] and env.audit.kinds == ["requested"]


def test_a_targeted_plan_that_moves_between_claim_and_write_is_a_definite_409(env):
    intent = targeted_pending(env)
    approve(env, intent)
    lease = commands.claim_execution(intent, env.gate.table.rows[intent]["command_revision"])
    move(env, 1, "gw-beta")
    with pytest.raises(commands.DefinitiveFailure) as e:
        registry_gate._execute_discover(lease)
    assert e.value.status_code == 409 and e.value.result["code"] == "requires_new_approval"
    assert env.store.put_calls == [] and env.audit.kinds[-2:] == ["started", "stale"]


def test_targeted_and_default_requests_for_the_same_single_write_stay_separate_approvals(env):
    alpha = env.reg.plan_discovery(gateway_id="gw-alpha").plan_digest
    with pytest.raises(StaleTarget):  # a targeted digest cannot authorise the full plan
        env.reg.apply_discovery(expected_digest=alpha)
    assert env.store.put_calls == []
    env.reg.apply_discovery(expected_digest=alpha, gateway_id="gw-alpha")
    env.store.put_calls.clear()
    default, targeted = pending(env, "discover"), targeted_pending(env)
    rows = env.gate.table.rows
    assert commands.payload_of(rows[default])["entries"] == commands.payload_of(rows[targeted])["entries"]
    assert default != targeted and rows[default]["command_revision"] != rows[targeted]["command_revision"]
    assert targeted_pending(env) == targeted  # the same request replays its own intent


def test_a_default_request_keeps_the_original_plan_digest_and_payload(env):
    """Approvals requested before gateway_id existed must still match the replanned digest."""
    r = discover_call(env, apply=True)
    plan = env.reg.plan_discovery()
    rows = [[e.integration_id, e.action, e.expected_version, e.identity_sha256] for e in plan.entries]
    legacy = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert r.json()["plan_digest"] == legacy and "gateway_id" not in r.json()
    row = env.gate.table.rows[r.json()["approval_request_id"]]
    assert sorted(commands.payload_of(row)) == ["entries", "op", "plan_digest"]
    assert row["resource_label"] == "Apply integration discovery"


@pytest.mark.parametrize("apply", [False, True])
@pytest.mark.parametrize("gateway_id", ["gw-missing", "gw", "GW-BETA", " gw-beta"])
def test_a_gateway_id_that_matches_no_deployed_gateway_exactly_is_404(env, apply, gateway_id):
    r = discover_call(env, apply=apply, gateway_id=gateway_id)
    assert r.status_code == 404 and r.json()["detail"]["code"] == "gateway_not_found", r.text
    no_registry_write(env)
    assert env.gate.table.rows == {} and env.audit.events == []


def test_an_empty_gateway_id_is_rejected_not_treated_as_every_gateway(env):
    assert discover_call(env, apply=True, gateway_id="").status_code == 422
    assert env.gate.table.rows == {}


def test_a_targeted_gateway_with_nothing_to_apply_says_why(env):
    del env.edges.records[1]["outputs"]["gateway_endpoint"]
    r = discover_call(env, apply=True, gateway_id="gw-beta")
    assert r.status_code == 200 and r.json()["status"] == "nothing_to_apply", r.text
    assert r.json()["gateway_id"] == "gw-beta"
    assert [(c["gateway_id"], c["reason"]) for c in r.json()["candidates"]] == [("gw-beta", "endpoint_missing")]
    assert env.gate.table.rows == {}
