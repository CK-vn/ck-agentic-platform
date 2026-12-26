"""F4: approval-policy changes are approval-gated commands that cannot weaken their own gate.

Drives the REAL `/approval-policies` and `/approval-requests` routes, `secure.commands`,
`secure.policy_gate`, `secure.audit` and the REAL policy engine. The engine reads the SAME
in-memory policy table the executor writes, so "a pending change has no effect" and
"an approved change takes effect" are measured on the store the gate actually uses. Only
DynamoDB (tables) and the audit service are fakes.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List

import pytest
from botocore.exceptions import ClientError
from fastapi import FastAPI
from fastapi.testclient import TestClient

from secure_gate_fakes import CasTable, DdbTable, install_gate, policy

from api.routes import approval_policies, approval_requests
from core import rbac
from core.rbac import Role
from models.govern_audit import AuditEvent
from services.govern_audit_service import GovernAuditService
from secure import audit, commands, policy_gate
from services import approval_policy_engine as engine

REQUESTER = "alice@example.com"
APPROVER = "bob@example.com"
APPROVER_2 = "carol@example.com"


def _ccf():
    return ClientError({"Error": {"Code": "ConditionalCheckFailedException", "Message": "x"}}, "PutItem")


class PolicyTable:
    """The approval-policies table: what the engine reads and the executor writes."""

    def __init__(self, rows: List[Dict[str, Any]]):
        self.rows = {r["policy_id"]: dict(r) for r in rows}
        self.writes: List[tuple] = []
        self.lock = threading.Lock()
        self.readable = True

    def _cond(self, current, kw):
        cond = kw.get("ConditionExpression", "")
        vals = kw.get("ExpressionAttributeValues") or {}
        if cond == "attribute_not_exists(policy_id)":
            ok = current is None
        elif cond == "attribute_exists(policy_id) AND updated_at = :u":
            ok = current is not None and current.get("updated_at") == vals[":u"]
        elif cond == "attribute_exists(policy_id) AND attribute_not_exists(updated_at)":
            ok = current is not None and "updated_at" not in current
        else:
            raise AssertionError(cond)
        if not ok:
            raise _ccf()

    def get_item(self, Key, **kw):  # noqa: N803
        if not self.readable:
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "GetItem")
        row = self.rows.get(Key["policy_id"])
        return {"Item": dict(row)} if row else {}

    def put_item(self, Item, **kw):  # noqa: N803
        with self.lock:
            self._cond(self.rows.get(Item["policy_id"]), kw)
            self.rows[Item["policy_id"]] = dict(Item)
            self.writes.append(("put", Item["policy_id"]))
        return {}

    def delete_item(self, Key, **kw):  # noqa: N803
        with self.lock:
            self._cond(self.rows.get(Key["policy_id"]), kw)
            self.rows.pop(Key["policy_id"])
            self.writes.append(("delete", Key["policy_id"]))
        return {}

    def scan(self, **kw):
        if not self.readable:
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "Scan")
        return {"Items": [dict(r) for r in self.rows.values()]}


class FakeAudit:
    def __init__(self):
        self.events: List[AuditEvent] = []
        self.raise_on: set = set()

    def append(self, req, created_by=None, **kw):
        if any(k in req.action for k in self.raise_on):
            raise RuntimeError("audit table down")
        event = AuditEvent(**req.model_dump(), created_by=created_by)
        self.events.append(event)
        return event

    def was_buffered(self, event_id):
        return False

    @property
    def kinds(self):
        return [e.action.rsplit(".", 1)[-1] for e in self.events]


SEED = {"policy_id": "p-app-deploy", "name": "App deploy", "resource_kind": "application", "resource_pattern": "*",
        "action_pattern": "deploy", "required_role": "ADMIN", "quorum": 2, "sla_hours": 4, "status": "active",
        "created_at": "2026-12-01T00:00:00+00:00", "updated_at": "2026-12-01T00:00:00+00:00"}


@pytest.fixture
def env(monkeypatch):
    gate = install_gate(monkeypatch, [])
    table = PolicyTable([SEED])

    def load():
        try:
            items = table.scan()["Items"]
        except ClientError:
            return [], False, "the approval-policies table could not be read (ThrottlingException)"
        return [p for p in items if p.get("status") == "active"], True, ""

    monkeypatch.setattr(engine, "_load_active_policies", load)
    monkeypatch.setattr(approval_policies, "_table", lambda: table)
    monkeypatch.setattr(approval_policies.settings, "APPROVAL_POLICIES_TABLE_NAME", "policies", raising=False)
    monkeypatch.setattr(policy_gate, "table_provider", lambda: table)
    fake_audit = FakeAudit()
    monkeypatch.setattr(audit, "service_provider", lambda: fake_audit)
    monkeypatch.setattr(approval_requests, "_table", lambda: gate.table)
    monkeypatch.setattr(approval_requests, "_invalidate_model_spine", lambda *a, **k: None)
    monkeypatch.setattr(rbac, "_extract_role", lambda _r: Role.ADMIN)
    app = FastAPI()
    app.include_router(approval_policies.router)
    app.include_router(approval_requests.router)
    client = TestClient(app)

    class E:
        pass

    e = E()
    e.gate, e.table, e.audit, e.client = gate, table, fake_audit, client
    return e


def _h(principal=REQUESTER, key=None):
    h = {"x-test-principal": principal}
    if key:
        h["Idempotency-Key"] = key
    return h


def _approve(env, rid, principal=APPROVER):
    return env.client.post(f"/approval-requests/{rid}/approve", json={}, headers=_h(principal))


BODY = {"name": "MCP register", "resource_kind": "mcp", "action_pattern": "register", "required_role": "ADMIN", "quorum": 1}


def test_create_is_pending_writes_nothing_and_needs_another_admin(env):
    r = env.client.post("/approval-policies", json=BODY, headers=_h(key="idem-pol-create-1"))
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["status"] == "pending_approval" and body["required_role"] == "ADMIN" and body["quorum"] >= 1
    assert env.table.writes == [] and set(env.table.rows) == {"p-app-deploy"}
    assert env.audit.kinds == ["requested"]
    rid = body["approval_request_id"]
    row = env.gate.table.rows[rid]
    assert row["command_action"] == "approval_policy:create" and row["requested_by"] == REQUESTER

    assert _approve(env, rid, REQUESTER).status_code == 403  # the author cannot approve
    assert env.table.writes == []
    r = _approve(env, rid, APPROVER)
    assert r.status_code == 200, r.text
    (op, pid), = env.table.writes
    stored = env.table.rows[pid]
    assert op == "put" and stored["changed_by"] == REQUESTER and stored["change_request_id"] == rid
    assert env.audit.kinds == ["requested", "started", "succeeded"]


def test_client_cannot_author_a_mode(env):
    r = env.client.post("/approval-policies", json={**BODY, "mode": "auto_approve"}, headers=_h(key="idem-pol-mode-1"))
    assert r.status_code == 202
    _approve(env, r.json()["approval_request_id"])
    (_, pid), = env.table.writes
    assert "mode" not in env.table.rows[pid]
    v = engine.evaluate(kind="mcp", resource_id="x", action="register")
    assert v.mode == engine.MODE_REQUIRE_APPROVAL


@pytest.mark.parametrize("weak", [
    policy(policy_id="p-wild-op", resource_kind="*", action_pattern="*", required_role="OPERATOR", quorum=1,
           updated_at="t"),
    policy(policy_id="p-wild-auto", resource_kind="*", action_pattern="*", mode="auto_approve", updated_at="t"),
])
def test_a_weakening_wildcard_cannot_govern_policy_changes(env, weak):
    env.table.rows[weak["policy_id"]] = dict(weak)
    for method, path, kw in (
        ("post", "/approval-policies", {"json": BODY}),
        ("patch", "/approval-policies/p-app-deploy", {"json": {"quorum": 1}}),
        ("delete", "/approval-policies/p-app-deploy", {}),
    ):
        r = getattr(env.client, method)(path, headers=_h(key=f"idem-weak-{method}-1"), **kw)
        assert r.status_code == 409 and r.json()["detail"]["code"] == "policy_gate_minimum_not_met", (method, r.text)
    assert env.table.writes == []
    assert all(row["status"] != "pending" for row in env.gate.table.rows.values())


def test_pending_weakening_has_no_effect_on_protected_operations(env):
    r = env.client.patch("/approval-policies/p-app-deploy", json={"quorum": 1, "required_role": "OPERATOR"},
                         headers=_h(key="idem-pol-weaken-1"))
    assert r.status_code == 202
    v = engine.evaluate(kind="application", resource_id="agent-x", action="deploy")
    assert (v.required_role, v.quorum) == ("ADMIN", 2)
    deploy = commands.prepare_command(commands.Actor(REQUESTER, Role.OPERATOR), "application:deploy", "agent-x",
                                      "rev-1", "idem-deploy-under-pending-1")
    assert (deploy.required_role, deploy.quorum) == ("ADMIN", 2)


def test_disable_and_delete_are_gated_and_bound_to_the_current_row(env):
    r = env.client.patch("/approval-policies/p-app-deploy", json={"status": "disabled"}, headers=_h(key="idem-dis-1"))
    assert r.status_code == 202
    rid_disable = r.json()["approval_request_id"]
    r = env.client.delete("/approval-policies/p-app-deploy", headers=_h(key="idem-del-1"))
    assert r.status_code == 202
    rid_delete = r.json()["approval_request_id"]
    assert env.table.rows["p-app-deploy"]["status"] == "active" and env.table.writes == []

    assert _approve(env, rid_disable).status_code == 200
    assert env.table.rows["p-app-deploy"]["status"] == "disabled"
    # The delete was requested against the ACTIVE row; that row no longer exists as approved.
    r = _approve(env, rid_delete)
    assert r.status_code == 502, r.text
    assert "p-app-deploy" in env.table.rows and len(env.table.writes) == 1


def test_unreadable_policy_store_means_zero_writes(env):
    env.table.readable = False
    for method, path, kw in (
        ("post", "/approval-policies", {"json": BODY}),
        ("patch", "/approval-policies/p-app-deploy", {"json": {"quorum": 1}}),
        ("delete", "/approval-policies/p-app-deploy", {}),
    ):
        r = getattr(env.client, method)(path, headers=_h(key=f"idem-unread-{method}-1"), **kw)
        assert r.status_code == 503, (method, r.text)
    assert env.table.writes == [] and env.gate.table.rows == {}


def test_unauditable_request_is_withdrawn_and_unauditable_start_writes_nothing(env):
    env.audit.raise_on = {"requested"}
    r = env.client.post("/approval-policies", json=BODY, headers=_h(key="idem-noaudit-1"))
    assert r.status_code == 503
    (row,) = env.gate.table.rows.values()
    assert row["status"] == "cancelled"
    env.audit.raise_on = set()
    r = env.client.post("/approval-policies", json=BODY, headers=_h(key="idem-noaudit-2"))
    rid = r.json()["approval_request_id"]
    env.audit.raise_on = {"started"}
    assert _approve(env, rid).status_code == 502
    assert env.table.writes == []
    assert env.gate.table.rows[rid]["execution_state"] == "failed"


def test_concurrent_approvals_write_the_policy_once(env):
    r = env.client.post("/approval-policies", json=BODY, headers=_h(key="idem-race-pol-1"))
    rid = r.json()["approval_request_id"]
    barrier = threading.Barrier(2)
    codes = []

    def vote(who):
        barrier.wait()
        codes.append(_approve(env, rid, who).status_code)

    threads = [threading.Thread(target=vote, args=(p,)) for p in (APPROVER, APPROVER_2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200, 409]
    assert len(env.table.writes) == 1


def test_policy_edited_after_request_invalidates_it(env):
    r = env.client.patch("/approval-policies/p-app-deploy", json={"quorum": 3}, headers=_h(key="idem-stale-1"))
    rid = r.json()["approval_request_id"]
    env.table.rows["p-app-deploy"]["updated_at"] = "2026-12-02T00:00:00+00:00"  # changed meanwhile
    assert _approve(env, rid).status_code == 502
    assert env.table.writes == [] and int(env.table.rows["p-app-deploy"]["quorum"]) == 2


def test_approval_policy_is_not_an_authorable_kind():
    assert policy_gate.KIND not in approval_policies.RESOURCE_KINDS
    from services import approval_policy_bootstrap

    assert all(p.get("resource_kind") not in ("*", policy_gate.KIND) for p in approval_policy_bootstrap._DEFAULTS)


# ============================================================================ audit provenance (R4)
#
# The real `secure.audit` builder and strict append into a real `GovernAuditService`; only its
# DynamoDB table is a fake. Assertions read what was persisted, not what the wrapper was given.


@pytest.fixture
def stored(env, monkeypatch):
    table = DdbTable()
    svc = GovernAuditService.__new__(GovernAuditService)  # real service, only storage replaced
    svc.table_name, svc.region, svc.table = "audit", "us-east-1", table
    monkeypatch.setattr(GovernAuditService, "_table_ok", None)
    monkeypatch.setattr(GovernAuditService, "_table_failed_at", None)
    monkeypatch.setattr(GovernAuditService, "_mem", [])
    monkeypatch.setattr(audit, "service_provider", lambda: svc)
    return table


def _assert_provenance(env, stored, rid, kinds):
    """Every persisted event of command `rid` is attributed to the policy gate."""
    row = env.gate.table.rows[rid]
    events = stored.events()
    assert [e["action"] for e in events] == [f"secure.approval_policy.command.{k}" for k in kinds]
    for event, context in zip(events, stored.contexts()):
        assert event["category"] == "config" and event["actor"] == REQUESTER and event["evidence"] == rid
        assert (context["source"], context["intent_id"], context["command"], context["target"]) == (
            "ck-approval-policy", rid, row["command_action"], row["resource_id"])
        assert context["is_test"] is False and context["revision"] == row["command_revision"]


def _request_create(env, key):
    r = env.client.post("/approval-policies", json=BODY, headers=_h(key=key))
    assert r.status_code == 202, r.text
    return r.json()["approval_request_id"]


def test_requested_started_and_succeeded_are_stored_as_policy_events(env, stored):
    rid = _request_create(env, "idem-prov-ok-1")
    _assert_provenance(env, stored, rid, ["requested"])
    assert _approve(env, rid).status_code == 200
    _assert_provenance(env, stored, rid, ["requested", "started", "succeeded"])
    assert [c["op"] for c in stored.contexts()] == ["create"] * 3
    assert stored.contexts("succeeded")[0]["outcome"] == "applied"


@pytest.mark.parametrize("fault,kind,outcome,state", [
    (TimeoutError("write timed out"), "unknown", "unknown", "unknown"),
    (_ccf(), "failed", "no_write", "failed"),
])
def test_a_write_that_does_not_succeed_is_stored_once_and_never_retried(env, stored, monkeypatch, fault, kind, outcome, state):
    rid = _request_create(env, f"idem-prov-{kind}-1")
    attempts = []

    def put_item(Item, **kw):  # noqa: N803
        attempts.append(Item["policy_id"])
        raise fault

    monkeypatch.setattr(env.table, "put_item", put_item)
    assert _approve(env, rid).status_code == 502
    _assert_provenance(env, stored, rid, ["requested", "started", kind])
    assert stored.contexts(kind)[0]["outcome"] == outcome
    assert env.gate.table.rows[rid]["execution_state"] == state
    assert _approve(env, rid, APPROVER_2).status_code == 409
    assert len(attempts) == 1 and len(stored.items) == 3


@pytest.mark.parametrize("lost", ["requested", "started"])
def test_a_policy_event_that_is_not_durable_stops_the_change_before_any_write(env, stored, lost):
    stored.fail_on = (f".{lost}",)
    r = env.client.post("/approval-policies", json=BODY, headers=_h(key=f"idem-prov-lost-{lost}"))
    if lost == "requested":
        assert r.status_code == 503, r.text
        (row,) = env.gate.table.rows.values()
        assert row["status"] == "cancelled"
    else:
        rid = r.json()["approval_request_id"]
        assert _approve(env, rid).status_code == 502
        assert env.gate.table.rows[rid]["execution_state"] == "failed"
    assert env.table.writes == []


# --------------------------------------------------------------------------- coding pilot pre-approval

IID = "sec-0123456789abcdef"
PILOT = "/approval-policies/coding-pilot"


def _preapprove(env, verb, key=None, **body):
    return env.client.post(PILOT, json={"integration_id": IID, "verb": verb, **body},
                           headers=_h(key=key or f"idem-pilot-{verb}-0001"))


@pytest.mark.parametrize("verb, resource", [("create", IID), ("revoke", f"{IID}/{'0' * 64}")])
def test_pilot_preapproval_takes_effect_only_after_another_admin(env, verb, resource):
    r = _preapprove(env, verb)
    assert r.status_code == 202, r.text
    rid = r.json()["approval_request_id"]
    assert _approve(env, rid, REQUESTER).status_code == 403
    assert env.table.writes == []
    assert engine.evaluate(kind="coding_gateway_key", resource_id=resource, action=verb).mode == engine.MODE_REQUIRE_APPROVAL
    assert _approve(env, rid).status_code == 200
    (_, pid), = env.table.writes
    row = env.table.rows[pid]
    assert (row["resource_kind"], row["resource_pattern"], row["action_pattern"], row["mode"], row["status"]) == (
        "coding_gateway_key", IID if verb == "create" else f"{IID}/*", verb, "auto_approve", "active")
    assert engine.evaluate(kind="coding_gateway_key", resource_id=resource, action=verb).mode == engine.MODE_AUTO_APPROVE
    other = resource.replace(IID, "sec-fedcba9876543210")
    for kind, target in (("coding_gateway_key", other), ("llm_gateway_key", resource)):
        assert engine.evaluate(kind=kind, resource_id=target, action=verb).mode == engine.MODE_REQUIRE_APPROVAL


@pytest.mark.parametrize("body", [
    {"integration_id": "*"}, {"integration_id": "sec-*"}, {"integration_id": IID + "*"},
    {"integration_id": "sec-0123456789abcde?"}, {"integration_id": IID + "\n"}, {"verb": "*"}, {"verb": "rotate"},
    {"resource_kind": "llm_gateway_key"}, {"mode": "auto_approve"}, {"resource_pattern": "*"},
])
def test_pilot_preapproval_accepts_only_an_exact_integration_and_verb(env, body):
    r = env.client.post(PILOT, json={"integration_id": IID, "verb": "create", **body}, headers=_h(key="idem-pilot-bad-1"))
    assert r.status_code == 422, r.text
    assert env.table.writes == [] and not env.gate.table.rows


def _written(env):
    assert _approve(env, _preapprove(env, "create").json()["approval_request_id"]).status_code == 200
    return env.table.writes[-1][1]


@pytest.mark.parametrize("change", [
    {"resource_kind": "llm_gateway_key"}, {"resource_kind": "*"}, {"resource_pattern": "*"}, {"action_pattern": "*"},
])
def test_a_pilot_preapproval_cannot_be_widened_or_moved(env, change):
    pid = _written(env)
    before = dict(env.table.rows[pid])
    r = env.client.patch(f"/approval-policies/{pid}", json=change, headers=_h(key="idem-pilot-patch-1"))
    assert r.status_code == 400, r.text
    assert env.table.rows[pid] == before


def test_a_pilot_preapproval_can_be_disabled(env):
    pid = _written(env)
    r = env.client.patch(f"/approval-policies/{pid}", json={"status": "disabled"}, headers=_h(key="idem-pilot-off-1"))
    assert r.status_code == 202, r.text
    assert _approve(env, r.json()["approval_request_id"]).status_code == 200
    assert engine.evaluate(kind="coding_gateway_key", resource_id=IID, action="create").mode == engine.MODE_REQUIRE_APPROVAL


def test_an_existing_auto_approval_cannot_be_moved_into_the_pilot_scope(env):
    env.table.rows["p-auto"] = policy(policy_id="p-auto", mode="auto_approve", updated_at="t")
    r = env.client.patch("/approval-policies/p-auto", json={"resource_kind": "coding_gateway_key"},
                         headers=_h(key="idem-pilot-move-1"))
    assert r.status_code == 400, r.text


@pytest.mark.parametrize("verb", ["create", "revoke"])
def test_the_reviewer_sees_the_integration_and_verb_before_voting(env, verb):
    rid = _preapprove(env, verb).json()["approval_request_id"]
    row = env.gate.table.rows[rid]
    scope = f"coding_gateway_key:{verb} on {policy_gate.coding_scope(IID, verb)}"
    assert scope in row["resource_label"] and scope in row["justification"]
