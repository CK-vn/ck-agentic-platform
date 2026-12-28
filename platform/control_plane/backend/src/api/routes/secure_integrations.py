"""Secure integration registry API: `/secure/integrations`.

GET routes are read-only: they list and show registered bindings and report failure,
emptiness or partial reads as explicit SourceResult states. They never create a binding,
never repair a record and never return a stub. `POST /discover` with `apply=false` is a
read-only dry run.

MUTATIONS ARE APPROVAL-GATED. Discovery apply, verify, protected qualification and reconcile never
write on the request path. They compute the read-only target (plan digest or binding
version), persist an approval intent through `secure.commands.prepare_command`, make a strict
durable audit event, and return 202 pending. The registry is written only by the executors in
`secure.registry_gate`, after quorum, through `commands.dispatch`: policy deny, unreadable
policy, pending, expired, unavailable approval store or audit, and any drift in the target
(HTTP 409 `requires_new_approval`) leave the registry untouched. A partial or unsettled write
is recorded as an `unknown` execution and must be reconciled, never re-run. See
docs/superpowers/specs/2026-12-23-secure-integration-mutation-gate.md. There is no request
flag or environment variable that skips the gate.

Secret ARNs appear only in the ADMIN view of one binding. No secret value is ever read
into a response: vendor clients receive an injected resolver and return parsed data only.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import hashlib

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from core.rbac import Role, authenticated_principal, require_role
from secure import audit, commands, registry_gate
from secure.contracts import AdminIntegration, PublicIntegration
from secure.protected_routes import Qualification
from secure.registry import (
    BindingInvalid, BindingNotFound, IntegrationRegistry, NotConfiguredStore, RegistryError,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/secure/integrations", tags=["secure-integrations"])

TABLE_ENV = "SECURE_INTEGRATIONS_TABLE_NAME"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _table_region() -> str:
    from core import region_config

    return region_config.table_region("SECURE_INTEGRATIONS")


def get_registry() -> IntegrationRegistry:
    """Read-side registry: a store and nothing else, so a GET cannot reach AWS inventory."""
    name = os.environ.get(TABLE_ENV, "").strip()
    if not name:
        return IntegrationRegistry(NotConfiguredStore(), now=_now)
    from core import aws_clients
    from secure.registry import DynamoIntegrationStore

    region = _table_region()
    return IntegrationRegistry(DynamoIntegrationStore(aws_clients.resource("dynamodb", region).Table(name)), now=_now, region=region)


def build_discovery_registry() -> IntegrationRegistry:
    """Read-only discovery registry: store + deployment/inventory readers. No vendor clients."""
    return registry_gate.build_registry(with_clients=False)


def get_discovery_registry_factory() -> Callable[[], IntegrationRegistry]:
    """Dependency that returns the builder without calling it, so a blocked command never
    constructs an AWS client (FastAPI resolves every Depends before the handler body runs)."""
    return build_discovery_registry


# ---------------------------------------------------------------------------
# SYNC ON PURPOSE: these handlers do blocking AWS / vendor HTTP I/O, so they are
# `def` and run in FastAPI's threadpool, not on the event loop.
# See tests/test_api_route_handlers_are_sync.py.
# ---------------------------------------------------------------------------


def _fail(exc: RegistryError) -> HTTPException:
    if isinstance(exc, BindingNotFound):
        return HTTPException(status_code=404, detail="integration_not_found")
    if isinstance(exc, BindingInvalid):
        return HTTPException(status_code=422, detail="binding_invalid")
    return HTTPException(status_code=503, detail=exc.code)


@router.get("")
def list_integrations(
    limit: int = Query(default=50, ge=1, le=100),
    cursor: str | None = Query(default=None, max_length=64),
    _role=Depends(require_role(Role.VIEWER)),
    registry: IntegrationRegistry = Depends(get_registry),
) -> Any:
    """SourceResult[list[PublicIntegration]]. Failure states are in the body, HTTP 200."""
    return registry.list_integrations(limit=limit, cursor=cursor)


@router.get("/{integration_id}")
def get_integration(
    integration_id: str,
    role: Role = Depends(require_role(Role.VIEWER)),
    registry: IntegrationRegistry = Depends(get_registry),
) -> Any:
    try:
        binding = registry.get_binding(integration_id)
    except RegistryError as exc:
        raise _fail(exc) from None
    return AdminIntegration.from_binding(binding) if role >= Role.ADMIN else PublicIntegration.from_binding(binding)


class DiscoverRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    apply: bool = False  # default is a read-only preview
    #: Exact deployment id. Limits the preview and the apply to that gateway; omitted means all.
    gateway_id: Optional[str] = Field(default=None, min_length=1, max_length=128)


class TargetVersion(BaseModel):
    """The binding_version the requester saw. The approval is bound to exactly this version."""

    model_config = ConfigDict(extra="forbid")
    expected_version: int = Field(..., ge=1)


class ProtectedVerifyRequest(TargetVersion):
    qualification: Qualification


def _gate_http(exc: "commands.CommandError") -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.to_detail())


def _stale() -> HTTPException:
    return HTTPException(status_code=409, detail={
        "code": registry_gate.REQUIRES_NEW_APPROVAL,
        "message": "The target changed since it was read. Nothing was written; request a new approval.",
    })


def _key(header: Optional[str], action: str, target: str, revision: str) -> str:
    """Caller's Idempotency-Key, else one derived from (action, target, revision): the same
    request for the same state replays the same intent instead of creating a second."""
    if isinstance(header, str) and header.strip():
        return header.strip()
    return "reg-" + hashlib.sha256(f"{action}|{target}|{revision}".encode()).hexdigest()[:40]


def _pending(intent: "commands.CommandIntent", extra: dict) -> JSONResponse:
    return JSONResponse(status_code=202, content={
        "status": "pending_approval", "approval_request_id": intent.intent_id, "action": intent.action,
        "target": intent.target, "required_role": intent.required_role, "quorum": intent.quorum,
        "expires_at": intent.expires_at, "message": "Approval required. Nothing has been written.", **extra,
    })


def _submit(request: Request, role: Role, action: str, target: str, revision: str, payload: dict, label: str,
            idempotency_key: Optional[str], extra: dict, scope_note: str = "") -> Any:
    """prepare -> strict audit -> (dispatch if auto-approved). Never writes the registry itself."""
    actor = commands.actor_from_request(request, role)
    try:
        intent = commands.prepare_command(
            actor, action, target, revision, _key(idempotency_key, action, target, revision),
            payload=payload, label=label, justification=f"{action} on {target}{scope_note}",
        )
    except commands.CommandError as exc:
        raise _gate_http(exc) from None
    if intent.created:
        try:
            audit.record(audit.REQUESTED, actor=actor.principal, intent_id=intent.intent_id, action=action, target=target,
                         details={"revision": revision, "status": intent.status, **extra})
        except audit.AuditUnavailable as exc:
            try:  # the request was not auditable: withdraw it instead of leaving an orphan intent
                commands.cancel_command(actor, intent.intent_id, comment="audit unavailable")
            except commands.CommandError:
                logger.error("could not withdraw intent %s after an audit failure", intent.intent_id)
            raise HTTPException(status_code=503, detail={"code": "audit_unavailable", "reason": exc.code,
                                                         "message": "The request could not be audited. Nothing was written."}) from None
    if action == registry_gate.ACTION_QUALIFY and not registry_gate.qualification_approval_allowed(intent):
        if intent.status == commands.PENDING:
            try:
                commands.cancel_command(actor, intent.intent_id, comment="qualification requires independent admin approval")
            except commands.CommandError as exc:
                raise _gate_http(exc) from None
        raise HTTPException(status_code=409, detail={"code": "protected_approval_required"})
    if intent.status == commands.PENDING:
        return _pending(intent, extra)
    if intent.status == commands.APPROVED and intent.execution_state == commands.EXEC_NONE:
        try:
            result = commands.dispatch(intent.intent_id)
        except commands.CommandError as exc:
            raise _gate_http(exc) from None
        except commands.DefinitiveFailure as exc:
            raise HTTPException(status_code=exc.status_code, detail={
                "code": exc.result.get("code", "failed"), "approval_request_id": intent.intent_id, "written": [],
                "message": "The command did not run to completion; nothing was written.",
            }) from None
        except registry_gate.RegistryCommandUnknown as exc:
            raise HTTPException(status_code=502, detail={
                "code": "command_outcome_unknown", "approval_request_id": intent.intent_id, "result": exc.result,
                "message": "The registry may have been partly written. Reconcile this request; do not retry it.",
            }) from None
        return {"status": "executed", "approval_request_id": intent.intent_id,
                "result": {k: str(v) for k, v in result.items() if not k.startswith("_")}}
    if intent.execution_state == commands.EXEC_SUCCEEDED:  # replay of a finished command: report, never re-run
        return {"status": "executed", "replayed": True, "approval_request_id": intent.intent_id,
                "result": dict(intent.row.get("execution_result") or {})}
    raise HTTPException(status_code=409, detail={
        "code": "intent_not_executable", "approval_request_id": intent.intent_id,
        "message": f"approval request is {intent.status} with execution {intent.execution_state}",
    })


@router.post("/discover")
def discover(
    req: DiscoverRequest,
    request: Request,
    role: Role = Depends(require_role(Role.ADMIN)),
    make_registry: Callable[[], IntegrationRegistry] = Depends(get_discovery_registry_factory),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> Any:
    """Preview (default) or request an approved apply of exactly the previewed plan.

    `gateway_id` limits both to the one deployed gateway with exactly that id."""
    gateway_id = req.gateway_id
    try:
        plan = make_registry().plan_discovery(gateway_id=gateway_id)  # read-only
    except RegistryError as exc:
        raise _fail(exc) from None
    if gateway_id is not None and not plan.candidates:
        raise HTTPException(status_code=404, detail={
            "code": "gateway_not_found",
            "message": "No deployed llm-gateway has exactly this gateway_id. Nothing was written.",
        })
    if not req.apply:
        logger.info("secure.integrations.discover actor=%r apply=False gateway_id=%r",
                    authenticated_principal(request), gateway_id)
        return plan.report()
    scope = {} if gateway_id is None else {"gateway_id": gateway_id}
    if not plan.entries:
        why = {} if gateway_id is None else {**scope, "candidates": [c.model_dump() for c in plan.candidates]}
        return {"status": "nothing_to_apply", "plan_digest": plan.plan_digest, "applied": False, **why}
    only = "" if gateway_id is None else f" for gateway {gateway_id} only"
    entries = [{"integration_id": e.integration_id, "action": e.action, "expected_version": e.expected_version} for e in plan.entries]
    return _submit(
        request, role, registry_gate.ACTION_DISCOVER, registry_gate.TARGET_REGISTRY, plan.plan_digest,
        {"op": "discover", "plan_digest": plan.plan_digest, "entries": entries, **scope},
        f"Apply integration discovery{only}", idempotency_key,
        {"plan_digest": plan.plan_digest, "entries": len(entries), **scope}, scope_note=only,
    )


def _binding_command(action: str, op: str, integration_id: str, body: TargetVersion, request: Request, role: Role,
                     registry: IntegrationRegistry, idempotency_key: Optional[str],
                     qualification: Optional[Qualification] = None) -> Any:
    try:
        binding = registry.get_binding(integration_id)
    except RegistryError as exc:
        raise _fail(exc) from None
    extra_payload = {}
    if qualification is None:
        revision = registry_gate.binding_revision(binding.id, body.expected_version)
    else:
        evidence = qualification.model_dump(mode="json")
        revision = registry_gate.qualification_revision(binding.id, body.expected_version, evidence)
        extra_payload["qualification"] = evidence
    if binding.binding_version != body.expected_version:
        # The requester's view is out of date: never create an intent for it. The one exception
        # is a retry of a request that already ran, which replays its recorded result.
        actor = commands.actor_from_request(request, role)
        iid = commands.intent_id_for(actor.principal, action, binding.id, _key(idempotency_key, action, binding.id, revision))
        try:
            prior = commands.get_intent(iid)
        except commands.NotFound:
            raise _stale() from None
        except commands.CommandError as exc:
            raise _gate_http(exc) from None
        if prior.execution_state == commands.EXEC_SUCCEEDED and (qualification is None or prior.revision == revision):
            return {"status": "executed", "replayed": True, "approval_request_id": prior.intent_id,
                    "result": dict(prior.row.get("execution_result") or {})}
        raise _stale()
    return _submit(
        request, role, action, binding.id, revision,
        {"op": op, "integration_id": binding.id, "expected_version": binding.binding_version, **extra_payload},
        f"{op} integration {binding.gateway_id}", idempotency_key,
        {"integration_id": binding.id, "expected_version": binding.binding_version},
    )


@router.post("/{integration_id}/verify")
def verify(
    integration_id: str,
    body: TargetVersion,
    request: Request,
    role: Role = Depends(require_role(Role.ADMIN)),
    registry: IntegrationRegistry = Depends(get_registry),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> Any:
    return _binding_command(registry_gate.ACTION_VERIFY, "verify", integration_id, body, request, role, registry, idempotency_key)


@router.post("/{integration_id}/verify-protected-route")
def verify_protected_route(
    integration_id: str,
    body: ProtectedVerifyRequest,
    request: Request,
    role: Role = Depends(require_role(Role.ADMIN)),
    registry: IntegrationRegistry = Depends(get_registry),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> Any:
    if body.qualification.integration_id != integration_id:
        raise HTTPException(status_code=422, detail={"code": "protected_qualification_mismatch"})
    return _binding_command(registry_gate.ACTION_QUALIFY, "qualify_protected_route", integration_id, body,
                            request, role, registry, idempotency_key, body.qualification)


@router.post("/{integration_id}/reconcile")
def reconcile(
    integration_id: str,
    body: TargetVersion,
    request: Request,
    role: Role = Depends(require_role(Role.ADMIN)),
    registry: IntegrationRegistry = Depends(get_registry),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> Any:
    return _binding_command(registry_gate.ACTION_RECONCILE, "reconcile", integration_id, body, request, role, registry, idempotency_key)
