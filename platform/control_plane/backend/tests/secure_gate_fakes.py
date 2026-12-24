"""Shared fakes for the Secure T04 approval-gate tests (not a test module).

`CasTable` is an in-memory approval-requests table that honours the three condition
expressions `secure.commands` issues, atomically under a lock, so threaded race tests
exercise real compare-and-swap semantics. `install_gate` wires it, a policy set and a
principal resolver into the gate.
"""

from __future__ import annotations

import copy
import json
import threading
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

from botocore.exceptions import ClientError


def _ccf() -> ClientError:
    return ClientError({"Error": {"Code": "ConditionalCheckFailedException", "Message": "x"}}, "PutItem")


class CasTable:
    def __init__(self, rows: Optional[List[dict]] = None) -> None:
        self.rows: Dict[str, dict] = {r["request_id"]: copy.deepcopy(r) for r in (rows or [])}
        self.lock = threading.Lock()
        self.writes = 0

    def _check(self, current: Optional[dict], kw: Dict[str, Any]) -> None:
        cond = kw.get("ConditionExpression")
        if not cond:
            return
        values = kw.get("ExpressionAttributeValues") or {}
        if cond == "attribute_not_exists(request_id)":
            if current is not None:
                raise _ccf()
            return
        ver = int((current or {}).get("version") or 0) if current and "version" in current else None
        if cond == "attribute_not_exists(#ver) OR #ver = :ver":
            if current is None or (ver is not None and ver != int(values[":ver"])):
                raise _ccf()
            return
        if cond == "#ver = :ver":
            if current is None or ver is None or ver != int(values[":ver"]):
                raise _ccf()
            return
        raise AssertionError(f"CasTable does not understand condition {cond!r}")

    def put_item(self, Item: dict, **kw):  # noqa: N803 - boto3 casing
        with self.lock:
            self._check(self.rows.get(Item["request_id"]), kw)
            self.rows[Item["request_id"]] = copy.deepcopy(Item)
            self.writes += 1
        return {}

    def get_item(self, Key: dict, **kw):  # noqa: N803
        with self.lock:
            row = self.rows.get(Key["request_id"])
            return {"Item": copy.deepcopy(row)} if row else {}

    def update_item(self, **kw):
        with self.lock:
            rid = kw["Key"]["request_id"]
            target = self.rows.get(rid)
            if target is None:
                raise AssertionError("update_item on a missing row")
            self._check(target, kw)
            names = kw.get("ExpressionAttributeNames") or {}
            values = kw.get("ExpressionAttributeValues") or {}
            for piece in kw["UpdateExpression"].split("SET", 1)[1].split(","):
                left, right = (p.strip() for p in piece.split("=", 1))
                target[names.get(left, left)] = values[right]
            self.writes += 1
            return {"Attributes": copy.deepcopy(target)}

    def scan(self, **kw):
        with self.lock:
            return {"Items": [copy.deepcopy(r) for r in self.rows.values()]}


class DdbTable:
    """The audit table. `down=True` (or an action suffix in `fail_on`) makes put_item fail
    like an unreachable DynamoDB, so the real service buffers and `append_strict` refuses."""

    def __init__(self) -> None:
        self.items: List[dict] = []
        self.down = False
        self.fail_on: tuple = ()

    def put_item(self, Item: dict, **kw):  # noqa: N803
        if self.down or (self.fail_on and json.loads(Item["data"])["action"].endswith(self.fail_on)):
            raise RuntimeError("ResourceNotFoundException")
        self.items.append(Item)
        return {}

    def events(self, action_suffix: str = "") -> List[dict]:
        bodies = [json.loads(it["data"]) for it in self.items]
        return [b for b in bodies if b["action"].endswith(action_suffix)]

    def contexts(self, action_suffix: str = "") -> List[dict]:
        return [json.loads(b["decision_context"]) for b in self.events(action_suffix)]


def policy(**over) -> dict:
    p = {
        "policy_id": "p-app-deploy",
        "name": "App deploy",
        "resource_kind": "application",
        "resource_pattern": "*",
        "action_pattern": "deploy",
        "mode": "require_approval",
        "required_role": "ADMIN",
        "quorum": 1,
        "sla_hours": 4,
        "status": "active",
        "updated_at": "2026-12-01T00:00:00+00:00",
    }
    p.update(over)
    return p


class PolicyStore:
    """Mutable stand-in for `_load_active_policies` (read_ok / raise switchable)."""

    def __init__(self, policies: List[dict]) -> None:
        self.policies = policies
        self.read_ok = True
        self.raise_exc: Optional[BaseException] = None

    def __call__(self):
        if self.raise_exc is not None:
            raise self.raise_exc
        if not self.read_ok:
            return [], False, "the approval-policies table could not be read (ThrottlingException)"
        return list(self.policies), True, ""


def install_gate(monkeypatch, policies: List[dict], table: Optional[CasTable] = None,
                 principal: Optional[str] = None):
    """`principal` fixes the verified identity for every request (for tests that call
    route functions with a MagicMock request); otherwise it is read from the
    `x-test-principal` header of the request."""
    from core import rbac
    from core.config import settings
    from services import approval_policy_engine as engine

    table = table or CasTable()
    store = PolicyStore(policies)
    try:
        from secure import commands
    except ImportError:  # pre-T04 baseline: lets the RED run reach the real handlers
        commands = None
    if commands is not None:
        monkeypatch.setattr(commands, "_table", lambda: table)
    monkeypatch.setattr(engine, "_load_active_policies", store)
    monkeypatch.setattr(settings, "APPROVAL_REQUESTS_TABLE_NAME", "test-approval-requests", raising=False)
    monkeypatch.setattr(
        rbac, "authenticated_principal",
        (lambda request: principal) if principal else (lambda request: request.headers.get("x-test-principal")),
    )
    return SimpleNamespace(table=table, policies=store)


def fake_request(principal: Optional[str]):
    return SimpleNamespace(headers={"x-test-principal": principal} if principal else {})


class _LegacyCas(CasTable):
    """CAS semantics over an existing test fake that only knows get_item/put_item(Item)."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.lock = threading.Lock()
        self.writes = 0

    def get_item(self, Key: dict, **kw):  # noqa: N803
        return self.inner.get_item(Key=Key)

    def put_item(self, Item: dict, **kw):  # noqa: N803
        self._check(self.inner.get_item(Key={"request_id": Item["request_id"]}).get("Item"), kw)
        self.writes += 1
        # Older fakes model put as insert-only/append; a CAS put is a full replace.
        for attr in ("items", "rows"):
            store = getattr(self.inner, attr, None)
            if isinstance(store, list):
                for i, r in enumerate(store):
                    if r.get("request_id") == Item["request_id"]:
                        store[i] = copy.deepcopy(Item)
                        getattr(self.inner, "puts", []).append(dict(Item))
                        return {}
        return self.inner.put_item(Item=Item)

    def update_item(self, **kw):
        return self.inner.update_item(**kw)

    def scan(self, **kw):
        return self.inner.scan(**kw)


def route_gate(monkeypatch, table, principal: str = "approver@example.com",
               policies: Optional[List[dict]] = None):
    """For pre-T04 route tests: run the gate over THEIR fake table, as `principal`.

    Default policies make a manual request pending with ADMIN quorum 1, the shape those
    tests assumed when they passed role/quorum in the body.
    """
    gate = install_gate(
        monkeypatch,
        policies if policies is not None else [policy(policy_id="p-any", resource_kind="*", action_pattern="*")],
        principal=principal,
    )
    from secure import commands

    wrapped = _LegacyCas(table)
    monkeypatch.setattr(commands, "_table", lambda: wrapped)
    return gate


def admit_deploy(monkeypatch, action: str = "application:deploy", requested_by: str = "operator@example.com"):
    """Run the rest of a test under a REAL claimed approval lease (secure.deploy_admission).

    For tests of what a deploy executor DOES (anchors, error masking, secret references),
    not of the admission itself (tests/test_secure_deploy_admission.py). The lease row is
    a genuine claimed approval in an in-memory approval table, so `deploy_admission.require`
    runs its real durable check against it; nothing about admission is stubbed."""
    from core.config import settings
    from secure import commands, deploy_admission

    table = CasTable([{
        "request_id": "cmd-test-admitted", "status": "approved", "execution_state": "claimed",
        "lease_id": "lease-test-admitted", "command_action": action, "requested_by": requested_by,
        "identity_semantics_version": 2, "version": 1,
    }])
    monkeypatch.setattr(commands, "_table", lambda: table)
    monkeypatch.setattr(settings, "APPROVAL_REQUESTS_TABLE_NAME", "test-approval-requests", raising=False)
    deploy_admission._current.set(
        deploy_admission._Admission("cmd-test-admitted", "lease-test-admitted", action))
    return table


def end_admission() -> None:
    """Teardown for `admit_deploy` (the admission context is a ContextVar, not a patch)."""
    from secure import deploy_admission

    deploy_admission._current.set(None)


# ─── approval-policy changes are gated commands (F4) ───────────────────────────────────

POLICY_AUTHOR = "policy-author@example.com"
POLICY_APPROVER = "policy-approver@example.com"


class _DurableAudit:
    def __init__(self):
        self.events = []

    def append(self, req, created_by=None, **kw):
        from models.govern_audit import AuditEvent

        event = AuditEvent(**req.model_dump(), created_by=created_by)
        self.events.append(event)
        return event

    def was_buffered(self, event_id):
        return False


def policy_gate_env(monkeypatch):
    """Approval table + verified author + durable audit for tests that author policies.

    Does NOT touch the policy engine's store or the policy table: each test keeps its own."""
    from core import rbac
    from core.config import settings
    from secure import audit, commands

    table = CasTable()
    monkeypatch.setattr(commands, "_table", lambda: table)
    monkeypatch.setattr(settings, "APPROVAL_REQUESTS_TABLE_NAME", "test-approval-requests", raising=False)
    monkeypatch.setattr(rbac, "authenticated_principal", lambda request: POLICY_AUTHOR)
    monkeypatch.setattr(audit, "service_provider", lambda: _DurableAudit())
    return table


def _approve_and_apply(resp):
    import json

    from core.rbac import Role
    from secure import commands

    assert getattr(resp, "status_code", None) == 202, resp
    body = json.loads(resp.body)
    commands.cast_vote(commands.Actor(POLICY_APPROVER, Role.ADMIN), body["approval_request_id"], "approve")
    commands.dispatch(body["approval_request_id"])
    return body["policy_id"]


def gated_create_policy(**fields):
    """POST /approval-policies through the real gate, approved by a second ADMIN. Returns the row."""
    import uuid

    from api.routes import approval_policies as route
    from core.rbac import Role

    resp = route.create_policy(route.PolicyCreate(**fields), fake_request(POLICY_AUTHOR), Role.ADMIN,
                               f"idem-policy-{uuid.uuid4().hex}")
    pid = _approve_and_apply(resp)
    return route._table().get_item(Key={"policy_id": pid}).get("Item")


def gated_update_policy(policy_id, **fields):
    """PATCH /approval-policies/{id} through the real gate, approved by a second ADMIN."""
    import uuid

    from api.routes import approval_policies as route
    from core.rbac import Role

    resp = route.update_policy(policy_id, route.PolicyUpdate(**fields), fake_request(POLICY_AUTHOR), Role.ADMIN,
                               f"idem-policy-{uuid.uuid4().hex}")
    _approve_and_apply(resp)
    return route._table().get_item(Key={"policy_id": policy_id}).get("Item")
