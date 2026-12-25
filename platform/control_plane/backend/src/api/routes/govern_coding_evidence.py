"""Session-scoped gateway evidence and MCP tool execution for the coding pilot."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
import os
from typing import Literal
from uuid import uuid4

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict
from starlette.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from api.routes.govern_coding import (
    PilotUser, _CodingRoute, _bearer, get_service, require_device, require_pilot_developer, require_pilot_operator,
)
from core import region_scope
from services.govern_coding_gateway import CodingBinding, get_coding_gateway
from services.govern_coding_github import github_check_summary
from services.govern_coding_kiro import read_kiro_enterprise_policy
from services.govern_coding_mcp import (
    ApprovalError, CodingMcpAccess, CodingMcpTools, CodingToolApprovals,
    ToolDecision, ToolSession, handle_mcp_message, pilot_tools,
)
from services.govern_coding_service import CodingError, CodingService, now_epoch, require_pilot_subject

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/govern/coding", tags=["govern-coding"], route_class=_CodingRoute)
# Session records live in the control plane. Vendor evidence is scoped to the session key or pilot profile.
REGION_SCOPE = region_scope.declare("govern_coding_evidence", region_scope.CONTROL_PLANE, prefix="/govern/coding")
_MAX_MCP_BODY = 32 * 1024

# SYNC ON PURPOSE: the blocking database and gateway reads run in FastAPI's threadpool.
# The MCP POST streams the request body asynchronously and moves its I/O calls to that pool.


def _context(
    svc: CodingService, row: dict, *, active: bool = False,
) -> ToolSession:
    policy = svc._revision(row["policy_id"], row["policy_version"])
    if not policy["mcp_enabled"]:
        raise HTTPException(403, {"code": "mcp_not_enabled_by_policy"})
    if active:
        if row["state"] != "active":
            raise HTTPException(403, {"code": "coding_session_inactive"})
        device = svc._get(f"DEVICE#{row['device_id']}")
        if not device or device.get("token_revoked_at") or device["token_expires_epoch"] <= now_epoch():
            raise HTTPException(403, {"code": "coding_device_inactive"})
        assignment = svc._get(f"ASSIGN#{row['harness']}")
        if not assignment or (assignment["policy_id"], assignment["version"]) != (
            row["policy_id"], row["policy_version"],
        ):
            raise HTTPException(403, {"code": "coding_policy_changed"})
    return ToolSession(
        tenant=svc.tenant,
        session_id=row["session_id"],
        developer=row["owner"],
        policy_version=f"{row['policy_id']}:{row['policy_version']}",
        allowed_tools=frozenset(policy["allowed_tools"]),
        blocked_tools=frozenset(policy["blocked_tools"]),
    )


def _mcp_access(svc: CodingService) -> CodingMcpAccess:
    try:
        return CodingMcpAccess(svc.table, now_epoch, os.environ.get("CK_CODING_MCP_API_BASE_URL", ""))
    except ValueError:
        raise HTTPException(503, {"code": "mcp_gateway_not_configured"}) from None


def attach_mcp_grant(svc: CodingService, result: dict) -> dict:
    """Return a session only after all credentials required by its policy are issued."""
    if not result.pop("mcp_required"):
        return result
    row = svc.session(result["session_id"])
    try:
        context = _context(svc, row, active=True)
        expiration = now_epoch() + 3600
        if result.get("expires_at"):
            gateway_expiration = datetime.fromisoformat(result["expires_at"]).timestamp()
            expiration = min(expiration, int(gateway_expiration))
        grant = _mcp_access(svc).issue(context, expiration)
    except (HTTPException, CodingError, BotoCoreError, ClientError, ValueError) as exc:
        logger.warning("Coding MCP grant unavailable: %s", type(exc).__name__)
        if svc.revoke(result["session_id"], row["owner"]) != "revoked":
            raise CodingError(503, "mcp_grant_failed_cleanup_pending") from None
        raise CodingError(503, "mcp_grant_unavailable") from None
    return {**result, "mcp_gateway": {"url": grant.url, "token": grant.token}}


def _gateway_usage(row: dict, cursor: str | None = None) -> dict:
    if not row.get("binding"):
        reason = "native_model_route" if row["model_route"] == "native" else "gateway_binding_unavailable"
        return {"state": "not_configured", "reason": reason, "items": []}
    start = datetime.fromisoformat(row["created_at"])
    end = datetime.now(timezone.utc)
    findings = get_coding_gateway().usage(
        CodingBinding.from_dict(row["binding"]), max(start, end - timedelta(days=30)), end, cursor,
    )
    return {
        "state": findings.state, "reason": findings.source.reason,
        "items": findings.data or [], "next_cursor": findings.next_cursor,
        "fetched_at": findings.source.fetched_at,
    }


@router.get("/sessions/{session_id}/usage")
def session_usage(
    session_id: str, cursor: str | None = Query(None, pattern=r"^[1-9][0-9]{0,5}$"),
    user: PilotUser = Depends(require_pilot_developer), svc: CodingService = Depends(get_service),
):
    return _gateway_usage(svc.session(session_id, user.own_records_only), cursor)


@router.get("/sessions/{session_id}/kiro-policy")
def session_kiro_policy(
    session_id: str, user: PilotUser = Depends(require_pilot_developer),
    svc: CodingService = Depends(get_service),
):
    row = svc.session(session_id, user.own_records_only)
    if row["harness"] != "kiro-cli":
        return {"state": "not_configured", "reason": "not_a_kiro_session"}
    return read_kiro_enterprise_policy()


@router.get("/sessions/{session_id}/evidence")
def export_session_evidence(
    session_id: str, user: PilotUser = Depends(require_pilot_developer),
    svc: CodingService = Depends(get_service),
):
    row = svc.session(session_id, user.own_records_only)
    items: list[dict] = []
    cursor = None
    for _ in range(5):
        page = svc.events(session_id, user.own_records_only, 100, cursor)
        items.extend(page["items"])
        cursor = page.get("next_cursor")
        if not cursor:
            break
    fields = (
        "session_id", "device_id", "owner", "harness", "version", "policy_id",
        "policy_version", "model_route", "state", "created_at", "revoked_at",
    )
    pr = next((event["data"] for event in items
               if event.get("source") == "mcp_gateway" and event.get("data", {}).get("pr_url")), None)
    usage = _gateway_usage(row)
    items.extend({
        "event_id": f"model-{log.attempt_id}",
        "type": "model_request_observed",
        "source": "litellm",
        "observed_at": log.started_at.isoformat() if log.started_at else None,
        "policy_version": row["policy_version"],
        "request_id": log.logical_request_id,
        "data": {"model": log.model},
    } for log in usage["items"])
    items.sort(key=lambda event: event.get("observed_at") or "\uffff")
    usage_complete = usage["state"] in {"live", "empty"} or row["model_route"] == "native"
    return {
        "session": {key: row.get(key) for key in fields},
        "events": items,
        "complete": cursor is None and usage_complete,
        "next_cursor": cursor,
        "gateway_usage": usage,
        "ci": github_check_summary(pr["pr_url"], pr["commit_sha"]) if pr and pr.get("commit_sha") else None,
        "exported_at": datetime.now(timezone.utc),
    }


@router.post("/sessions/{session_id}/close")
def close_session(
    session_id: str, device: dict = Depends(require_device), svc: CodingService = Depends(get_service),
):
    session = svc.session(session_id, device["owner"])
    if session["device_id"] != device["device_id"]:
        raise HTTPException(404, {"code": "session_not_found"})
    return {"state": svc.revoke(session_id, device["owner"])}


async def _read_mcp_body(request: Request) -> object:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > _MAX_MCP_BODY:
            raise HTTPException(413, {"code": "mcp_body_too_large"})
        body.extend(chunk)
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise HTTPException(400, {"code": "mcp_json_invalid"}) from None


def _mcp_context(svc: CodingService, session_id: str, token: str) -> ToolSession:
    row = svc.session(session_id)
    require_pilot_subject(row["owner"])
    context = _context(svc, row, active=True)
    if not _mcp_access(svc).verify(context, token):
        raise HTTPException(401, {"code": "mcp_token_invalid"})
    return context


def require_mcp(
    session_id: str, request: Request, svc: CodingService = Depends(get_service),
) -> ToolSession:
    return _mcp_context(svc, session_id, _bearer(request))


@router.post("/sessions/{session_id}/mcp")
async def mcp_message(
    session_id: str, request: Request, context: ToolSession = Depends(require_mcp),
    svc: CodingService = Depends(get_service),
):
    # Desktop harnesses call this route directly. Browsers have no MCP grant.
    if request.headers.get("Origin"):
        raise HTTPException(403, {"code": "mcp_origin_rejected"})
    if request.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, {"code": "mcp_content_type_required"})
    body = await _read_mcp_body(request)

    def record(name: str, decision: ToolDecision) -> None:
        data = {"tool": name, "decision": decision.state, "reason": decision.reason}
        if name == "create_draft_pr" and decision.state == "allowed":
            data.update({
                "pr_number": decision.content["number"],
                "pr_url": decision.content["url"],
                "commit_sha": decision.content["head_sha"],
            })
        svc.record_event(
            session_id, event_id=uuid4().hex, type="mcp_tool_decision", source="mcp_gateway",
            observed_at=datetime.now(timezone.utc).isoformat(),
            data=data,
        )

    approvals = CodingToolApprovals(svc.table, now_epoch)

    def dispatch() -> tuple[int, dict | None]:
        # Recheck active policy after reading the request body.
        current = _context(svc, svc.session(session_id), active=True)
        if current != context:
            raise HTTPException(403, {"code": "coding_policy_changed"})
        require_pilot_subject(current.developer)
        return handle_mcp_message(body, CodingMcpTools(pilot_tools(), approvals), current, record)

    status, payload = await run_in_threadpool(dispatch)
    if payload is None:
        return Response(status_code=status)
    return JSONResponse(status_code=status, content=payload)


@router.get("/sessions/{session_id}/approvals")
def list_mcp_approvals(
    session_id: str, user: PilotUser = Depends(require_pilot_developer),
    svc: CodingService = Depends(get_service),
):
    row = svc.session(session_id, user.own_records_only)
    context = _context(svc, row)
    return {"items": CodingToolApprovals(svc.table, now_epoch).list(context)}


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["approve", "deny"]


@router.post("/sessions/{session_id}/approvals/{approval_id}")
def decide_mcp_approval(
    session_id: str, body: ApprovalDecision, approval_id: str = Path(pattern=r"^[0-9a-f]{64}$"),
    user: PilotUser = Depends(require_pilot_operator), svc: CodingService = Depends(get_service),
):
    context = _context(svc, svc.session(session_id), active=True)
    approved = body.decision == "approve"
    try:
        CodingToolApprovals(svc.table, now_epoch).decide(context, approval_id, user.subject, approve=approved)
    except ApprovalError as exc:
        raise HTTPException(409, {"code": str(exc)}) from None
    state = "approved" if approved else "denied"
    svc.record_event(
        session_id, event_id=uuid4().hex, type="mcp_approval_decision", source="mcp_gateway",
        observed_at=datetime.now(timezone.utc).isoformat(), data={"state": state, "actor": user.subject},
    )
    return {"state": state}
