"""Approval Policies — HITL rule store.

Each policy declares "when someone tries `<action_pattern>` on
`<resource_pattern>`, require sign-off from `<required_role>` (× quorum)
within `<sla_hours>`". Policies are authored under Secure; the live queue
of requests they produce lives under Operate.

v1 scope:
  * DDB-backed CRUD (single-table, pk=policy_id).
  * Simple glob-style matcher (`*` wildcards) — not Cedar. Reserved for
    future when we integrate with Cedar Policy.
  * Enforcement: `secure.commands` evaluates these policies before protected
    operations (today: application deploy/redeploy/destroy and manual approval
    requests; registry routes via enqueue_approval). Other Secure mutating routes
    adopt the same gate separately. `POST /preview` is the no-write verdict.
"""

from __future__ import annotations

import fnmatch
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

import boto3
from botocore.exceptions import ClientError
from fastapi import APIRouter, Header, HTTPException, Request, Depends as RBACDepends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from core import aws_clients
from core.config import settings
from core.region_config import table_region
from core.rbac import Role, require_role
from secure import commands, policy_gate

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/approval-policies", tags=["approval-policies"])

def _table():
    # process_cached, not a module-level global: the handle is built through
    # core.aws_clients, so under a scoped role it holds assumed credentials STATICALLY
    # and a process-lifetime memo starts raising ExpiredToken ~50 minutes in.
    return aws_clients.process_cached(
        "approval_policies:table",
        lambda: aws_clients.resource("dynamodb", table_region("APPROVAL_POLICIES")).Table(
            settings.APPROVAL_POLICIES_TABLE_NAME
        ),
    )


AVA_ROLES = ["ADMIN", "OPERATOR"]  # VIEWER can't approve anything

# Kinds of resources a policy can match. Kept small on purpose — the
# resource_pattern below narrows within a kind (e.g. kind=application,
# pattern=agent-safety). Adding a new kind here means the enforcement
# call-site knows to construct `{kind}:{id}` for its own resources.
# `model` ADDED 2026-11-02 for the Govern model platform. Without it a model could only
# ever be matched by the bare `*` wildcard, which defeats the point of resource_pattern:
# a policy meant for one model family would apply to every resource of every kind.
# The enforcement call-site constructs `model:<canonical_model_id>` (see
# core/model_id.py), so the pattern narrows on the canonical id -- not on an ARN, and not
# on a cross-region inference-profile form, because `us.`/`global.` prefixes of one
# logical model must not be three separate policy subjects.
#
# `agent`, `skill` and `custom` ADDED 2026-11-15, and their absence was a USER-REACHABLE
# HTTP 400, not a cosmetic gap. All three are already the ENFORCEMENT vocabulary -- three
# live route handlers call the engine with exactly these literals:
#     api/routes/agents.py           policy.evaluate(kind="agent",  action="register")
#     api/routes/skills.py           policy.evaluate(kind="skill",  action="register")
#     api/routes/custom_resources.py policy.evaluate(kind="custom", action="register")
# and `services/approval_policy_bootstrap.py` SEEDS a policy for each one. The bootstrap
# writes to DynamoDB directly, so it never passed through the check below; this list is
# consulted only on the authoring path. The consequence, which is the part worth recording:
# three of the nine seeded policies rendered an Edit button that could not succeed. The
# Secure -> Approval Policies form submits the whole row, `resource_kind` included, so
# pressing Save on "AVA Default: Skills register requires OPERATOR" sent
# `resource_kind="skill"` into `update_policy` below and came back
# `400 resource_kind must be one of [...]` -- and the kind dropdown could not even DISPLAY
# the row's current value, because its options come from `/reference`, which publishes this
# same list. An operator's only way out was to retarget the policy to a kind that happened
# to be listed.
# Adding them decides nothing new: the API now accepts the kinds its own engine already
# evaluates. The inverse half of the mismatch is still real and still named -- `harness` and
# `memory` are authorable here and seeded by nothing (see `UNSEEDED_KINDS` in
# tests/test_approval_policy_coverage.py), so a decision about either self-approves on a
# fresh deployment.
# `integration` ADDED 2026-12-23 for the Secure integration registry mutations
# (`secure/registry_gate.py`: integration:discover | verify | reconcile). Nothing is seeded for
# it and nothing may be: an unmatched action is fail-closed `require_approval` (ADMIN) in the
# engine, so the kind needs no policy to be safe, and a policy is only ever authored here.
# `llm_gateway_key` ADDED 2026-12-23 for Secure gateway virtual keys
# (`api/routes/llm_gateway.py`: llm_gateway_key:create | revoke | rotate) and `guardrail` for
# Secure Guardrail commands (register | update | invoke, existing verbs). Same rule as
# `integration`: nothing is seeded, an unmatched action is fail-closed ADMIN approval.
RESOURCE_KINDS = [
    "application", "harness", "memory", "mcp", "a2a", "identity", "model",
    "agent", "skill", "custom", "integration", "llm_gateway_key", "guardrail", "*",
]

# Coarse action verbs. Enforcement code turns its own operation into one of
# these when checking a policy. Everything not listed here today is
# authored as `*` (matches anything).
# `discover`, `verify`, `reconcile` are the integration-registry verbs (kind `integration`).
# `create`, `revoke`, `rotate` are the gateway virtual-key verbs (kind `llm_gateway_key`).
ACTION_VERBS = ["deploy", "delete", "invoke", "update", "register", "discover", "verify", "reconcile",
                "create", "revoke", "rotate", "*"]

_GLOB_CHARS = frozenset("*?[")


def _valid_action_pattern(pattern: str) -> bool:
    """A listed verb (or `*`), or a glob that matches at least one listed verb."""
    if pattern in ACTION_VERBS:
        return True
    if not (_GLOB_CHARS & set(pattern)):
        return False
    return any(fnmatch.fnmatchcase(v, pattern) for v in ACTION_VERBS if v != "*")


def _check_action_pattern(pattern: str) -> None:
    if not _valid_action_pattern(pattern):
        raise HTTPException(
            status_code=400,
            detail=f"action_pattern must be one of {ACTION_VERBS} or a glob matching one of them",
        )


def _check_match_inputs(req: "PolicyMatchRequest") -> None:
    """A match/preview names ONE concrete kind and verb; the wildcard is policy-only."""
    if req.resource_kind not in RESOURCE_KINDS or req.resource_kind == "*":
        raise HTTPException(status_code=400, detail=f"resource_kind must be one of {[k for k in RESOURCE_KINDS if k != '*']}")
    if req.action not in ACTION_VERBS or req.action == "*":
        raise HTTPException(status_code=400, detail=f"action must be one of {[v for v in ACTION_VERBS if v != '*']}")


class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = None
    resource_kind: str = Field(..., description="One of: " + ", ".join(RESOURCE_KINDS))
    resource_pattern: str = Field(
        default="*",
        description="Glob within the kind. e.g. 'agent-safety' or 'prod-*' or '*'",
    )
    action_pattern: str = Field(
        default="*",
        description="Glob over action verb. e.g. 'deploy' or 'delete' or '*'",
    )
    required_role: str = Field(default="ADMIN", description="ADMIN | OPERATOR")
    quorum: int = Field(default=1, ge=1, le=5, description="Number of approvals needed")
    sla_hours: int = Field(default=24, ge=1, le=168, description="Auto-expire after N hours")


class PolicyUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    resource_kind: Optional[str] = None
    resource_pattern: Optional[str] = None
    action_pattern: Optional[str] = None
    required_role: Optional[str] = None
    quorum: Optional[int] = Field(default=None, ge=1, le=5)
    sla_hours: Optional[int] = Field(default=None, ge=1, le=168)
    status: Optional[str] = Field(default=None, description="active | disabled")


class CodingPilotPreapproval(BaseModel):
    """The only client inputs to a pre-approval: one registry integration and one verb."""

    model_config = ConfigDict(extra="forbid")
    integration_id: str = Field(..., pattern=r"^sec-[0-9a-f]{16}$")
    verb: Literal["create", "revoke"]


class PolicyMatchRequest(BaseModel):
    resource_kind: str
    resource_id: str
    action: str


@router.get("/reference")
async def get_reference(_=RBACDepends(require_role(Role.VIEWER))):
    """Enum data the wizard needs."""
    return {
        "resource_kinds": RESOURCE_KINDS,
        "action_verbs": ACTION_VERBS,
        "ava_roles": AVA_ROLES,
    }


# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# AWS / DynamoDB / database I/O, which on the single uvicorn event loop starves every
# other request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.get("/list")
def list_policies(_=RBACDepends(require_role(Role.VIEWER))):
    if not settings.APPROVAL_POLICIES_TABLE_NAME:
        return {"policies": [], "warning": "APPROVAL_POLICIES_TABLE_NAME not configured"}
    try:
        resp = _table().scan()
        return {"policies": resp.get("Items", []) or []}
    except ClientError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{policy_id}")
def get_policy(policy_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    try:
        resp = _table().get_item(Key={"policy_id": policy_id})
        item = resp.get("Item")
        if not item:
            raise HTTPException(status_code=404, detail=f"Approval policy {policy_id} not found")
        return item
    except ClientError as e:
        raise HTTPException(status_code=500, detail=str(e))


# ─── Policy changes are approval-gated commands (F4, secure/policy_gate.py) ─────────────
#
# create / update (including disable) / delete never write here. They persist a
# server-defined `approval_policy:<op>` intent and answer 202; the write happens only
# when ANOTHER admin approves it (POST /approval-requests/{id}/approve dispatches the
# executor). Reads are unchanged.

policy_gate.table_provider = lambda: _table()


def _gate_error(e: "commands.CommandError") -> HTTPException:
    return HTTPException(status_code=e.status_code, detail=e.to_detail())


def _policy_command(request: Request, role: Any, idempotency_key: Optional[str], op: str, policy_id: str,
                    before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]], label: str):
    if not settings.APPROVAL_POLICIES_TABLE_NAME:
        raise HTTPException(status_code=503, detail="APPROVAL_POLICIES_TABLE_NAME not configured")
    try:
        actor = commands.actor_from_request(request, role)
        intent = policy_gate.submit(actor, op, policy_id, before, after,
                                    (idempotency_key or "").strip() or f"policy-{uuid.uuid4().hex}", label)
    except commands.CommandError as e:
        raise _gate_error(e) from None
    if intent.status == commands.PENDING:
        return JSONResponse(status_code=202, content={
            "status": "pending_approval", "approval_request_id": intent.intent_id, "action": intent.action,
            "target": intent.target, "policy_id": policy_id, "op": op,
            "required_role": intent.required_role, "quorum": intent.quorum, "expires_at": intent.expires_at,
            "message": "Policy change requested. It takes effect only after another ADMIN approves it; "
                       "nothing has been written.",
        })
    if intent.execution_state == commands.EXEC_SUCCEEDED:
        return {"status": "executed", "replayed": True, "approval_request_id": intent.intent_id, "policy_id": policy_id}
    raise HTTPException(status_code=409, detail={
        "code": "intent_not_executable", "approval_request_id": intent.intent_id,
        "message": f"policy change request is {intent.status} with execution {intent.execution_state}",
    })


def _read_or_404(policy_id: str) -> Dict[str, Any]:
    try:
        row = policy_gate.read_current(policy_id)
    except commands.CommandError as e:
        raise _gate_error(e) from None
    if not row:
        raise HTTPException(status_code=404, detail=f"Approval policy {policy_id} not found")
    return row


@router.post("", status_code=202)
def create_policy(
    req: PolicyCreate,
    request: Request,
    role=RBACDepends(require_role(Role.ADMIN)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Request a NEW policy (202). `mode` cannot be supplied: an authored policy is always
    require_approval at the stated role/quorum."""
    if req.resource_kind not in RESOURCE_KINDS:
        raise HTTPException(status_code=400, detail=f"resource_kind must be one of {RESOURCE_KINDS}")
    if req.required_role not in AVA_ROLES:
        raise HTTPException(status_code=400, detail=f"required_role must be one of {AVA_ROLES}")
    _check_action_pattern((req.action_pattern or "").strip())  # the model default is "*"; an explicit "" is refused, as on update
    key = (idempotency_key or "").strip() or f"policy-{uuid.uuid4().hex}"
    try:
        policy_id = policy_gate.policy_id_for(commands.actor_from_request(request, role).principal, key)
    except commands.CommandError as e:
        raise _gate_error(e) from None
    after: Dict[str, Any] = {
        "policy_id": policy_id,
        "name": req.name.strip(),
        "description": (req.description or "").strip(),
        "resource_kind": req.resource_kind,
        "resource_pattern": (req.resource_pattern or "*").strip(),
        "action_pattern": (req.action_pattern or "*").strip(),
        "required_role": req.required_role,
        "quorum": req.quorum,
        "sla_hours": req.sla_hours,
        "status": "active",
    }
    # A create is bound to "absent" (revision before=None) so a replay of the same key
    # after it ran still matches; the executor's write is conditional on absence.
    return _policy_command(request, role, key, "create", policy_id, None, after, after["name"])


@router.post("/coding-pilot", status_code=202)
def preapprove_coding_pilot_keys(
    req: CodingPilotPreapproval,
    request: Request,
    role=RBACDepends(require_role(Role.ADMIN)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Request (202) auto-approval of coding-pilot session keys on one integration.

    The one place a policy gets `mode=auto_approve` from the API. Everything but the
    integration and verb is fixed here, and another ADMIN approves it like any policy change."""
    from services import approval_policy_engine as engine

    key = (idempotency_key or "").strip() or f"policy-{uuid.uuid4().hex}"
    try:
        policy_id = policy_gate.policy_id_for(commands.actor_from_request(request, role).principal, key)
    except commands.CommandError as e:
        raise _gate_error(e) from None
    pattern = policy_gate.coding_scope(req.integration_id, req.verb)
    # The name is the queue row's label and justification: it tells the reviewer the scope.
    name = f"Auto-approve {policy_gate.CODING_KEY_KIND}:{req.verb} on {pattern}"
    after: Dict[str, Any] = {
        "policy_id": policy_id,
        "name": name,
        "description": f"Coding pilot session keys only: {req.verb} without a per-key approval on {req.integration_id}.",
        "resource_kind": policy_gate.CODING_KEY_KIND,
        "resource_pattern": pattern,
        "action_pattern": req.verb,
        "required_role": "ADMIN",
        "quorum": 1,
        "sla_hours": 24,
        "status": "active",
        "mode": engine.MODE_AUTO_APPROVE,
    }
    return _policy_command(request, role, key, "create", policy_id, None, after, name)


@router.patch("/{policy_id}")
def update_policy(
    policy_id: str,
    req: PolicyUpdate,
    request: Request,
    role=RBACDepends(require_role(Role.ADMIN)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Request a change (202), including disable. Bound to the row as it is now."""
    updates = {k: v for k, v in req.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="No fields to update")
    if "resource_kind" in updates and updates["resource_kind"] not in RESOURCE_KINDS:
        raise HTTPException(status_code=400, detail=f"resource_kind must be one of {RESOURCE_KINDS}")
    if "required_role" in updates and updates["required_role"] not in AVA_ROLES:
        raise HTTPException(status_code=400, detail=f"required_role must be one of {AVA_ROLES}")
    if "action_pattern" in updates:
        _check_action_pattern(str(updates["action_pattern"]).strip())
    if "status" in updates and updates["status"] not in ("active", "disabled"):
        raise HTTPException(status_code=400, detail="status must be 'active' or 'disabled'")
    before = _read_or_404(policy_id)
    after = {**(policy_gate.content(before) or {}), **updates, "policy_id": policy_id}
    # An update keeps `mode`, so moving an auto-approval into or out of the coding-pilot scope,
    # or widening it there, would grant a pre-approval the pilot endpoint never wrote.
    if before.get("mode") == "auto_approve" \
            and policy_gate.CODING_KEY_KIND in (before.get("resource_kind"), after.get("resource_kind")) \
            and any(after.get(f) != before.get(f) for f in ("resource_kind", "resource_pattern", "action_pattern")):
        raise HTTPException(status_code=400, detail="the scope of a coding-pilot auto-approval cannot be changed; "
                                                    "disable or delete it and request a new one")
    return _policy_command(request, role, idempotency_key, "update", policy_id, before, after,
                           str(after.get("name") or policy_id))


@router.delete("/{policy_id}", status_code=202)
def delete_policy(
    policy_id: str,
    request: Request,
    role=RBACDepends(require_role(Role.ADMIN)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Request deletion (202). Bound to the row as it is now."""
    before = _read_or_404(policy_id)
    return _policy_command(request, role, idempotency_key, "delete", policy_id, before, None,
                           str(before.get("name") or policy_id))


@router.post("/match")
def match_policies(req: PolicyMatchRequest, _=RBACDepends(require_role(Role.VIEWER))):
    """Return every ACTIVE policy that matches (resource_kind, resource_id, action).

    Enforcement call-sites will use this to decide whether an operation is
    permitted immediately or must open a request. Kept as an explicit
    endpoint so it can be unit-tested and observed independently of the
    actions that consume it. NOT WIRED YET into deploy/delete handlers.
    """
    _check_match_inputs(req)
    if not settings.APPROVAL_POLICIES_TABLE_NAME:
        # Not "no matches": nothing was read. An empty list here rendered as "no policy
        # applies" in the Simulate preview while the gate itself refuses (503).
        raise HTTPException(status_code=503, detail="APPROVAL_POLICIES_TABLE_NAME not configured; no policy could be read")
    try:
        resp = _table().scan()
        matches: List[Dict[str, Any]] = []
        for p in resp.get("Items", []) or []:
            if p.get("status") != "active":
                continue
            kind = p.get("resource_kind", "*")
            if kind not in ("*", req.resource_kind):
                continue
            if not fnmatch.fnmatchcase(req.resource_id, p.get("resource_pattern", "*")):
                continue
            if not fnmatch.fnmatchcase(req.action, p.get("action_pattern", "*")):
                continue
            matches.append(p)
        return {"matches": matches}
    except ClientError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/preview")
def preview_verdict(req: PolicyMatchRequest, _=RBACDepends(require_role(Role.VIEWER))):
    """NO-WRITE preview of what the gate would decide for (kind, resource_id, action).

    Replaces the production "Simulate request" that wrote a real queue row. Runs the SAME
    evaluator the protected routes use (`approval_policy_engine.evaluate`), so the answer
    includes priority resolution, the unmatched-gap rule and the server-derived approver
    role/quorum/SLA. The client supplies only the three match inputs. An unreadable store
    is a 503, never an empty preview.
    """
    from services import approval_policy_engine as engine

    _check_match_inputs(req)
    try:
        verdict = engine.evaluate(kind=req.resource_kind, resource_id=req.resource_id, action=req.action)
    except Exception as e:  # noqa: BLE001 - a preview of an unevaluable gate is an error
        raise HTTPException(status_code=503, detail=f"approval policy could not be evaluated ({type(e).__name__})")
    if not verdict.policy_read_ok:
        raise HTTPException(status_code=503, detail=verdict.reason or "approval policy store unreadable")
    return {
        "writes": False,
        "mode": verdict.mode,
        "governed": verdict.governed,
        "policy_id": verdict.policy_id,
        "policy_name": verdict.policy_name,
        "required_role": verdict.required_role,
        "quorum": verdict.quorum,
        "sla_hours": verdict.sla_hours,
        "reason": verdict.reason,
        "self_approval_allowed": False,
    }
