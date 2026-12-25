"""Pilot coding control plane API.

Humans present a Cognito JWT and laptops present their own device credential. These routes do
not use `require_role`: under dev auth it can grant a role from a header, and the pilot needs
identity and role from one verified token. The dev-auth bypass therefore does nothing here.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.routing import APIRoute

from core import region_scope
from core.rbac import Role, _decode_jwt
from models.govern_coding import EnrollmentCreate, EnrollmentExchange, Heartbeat, PolicyPublish, SessionOpen
from services import govern_coding_service as coding

logger = logging.getLogger(__name__)


class _CodingRoute(APIRoute):
    """One error shape, and a store failure is reported as such rather than as an empty list."""

    def get_route_handler(self):
        handler = super().get_route_handler()

        async def run(request: Request):
            try:
                return await handler(request)
            except coding.CodingError as exc:
                raise HTTPException(exc.status, {"code": exc.code}) from None
            except (ClientError, BotoCoreError) as exc:
                logger.error("coding store failure: %s", type(exc).__name__)
                raise HTTPException(503, {"code": "coding_store_unavailable"}) from None

        return run


router = APIRouter(prefix="/govern/coding", tags=["govern-coding"], route_class=_CodingRoute)

# Region scope, declared for GET /govern/regions/scope. See core/region_scope.py.
REGION_SCOPE = region_scope.declare("govern_coding", region_scope.CONTROL_PLANE, prefix="/govern/coding")


def get_service() -> coding.CodingService:
    return coding.CodingService.from_env()


@dataclass(frozen=True)
class PilotUser:
    subject: str
    role: Role

    @property
    def own_records_only(self) -> Optional[str]:
        return None if self.role >= Role.OPERATOR else self.subject


def _bearer(request: Request) -> str:
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    if scheme != "Bearer" or not token:
        raise HTTPException(401, {"code": "bearer_credential_required"})
    return token


def require_pilot_developer(request: Request) -> PilotUser:
    token = _bearer(request)
    try:
        claims = _decode_jwt(token)
    except Exception as exc:  # noqa: BLE001 - every verification failure is the same 401
        logger.warning("coding pilot token rejected: %s", type(exc).__name__)
        raise HTTPException(401, {"code": "invalid_token"}) from None
    subject = claims.get("sub")
    if not subject:
        raise HTTPException(401, {"code": "invalid_token"})
    coding.require_pilot_subject(str(subject))
    groups = claims.get("cognito:groups") or []
    role = Role.ADMIN if "admin" in groups else Role.OPERATOR if "operator" in groups else Role.VIEWER
    return PilotUser(str(subject), role)


def require_pilot_operator(user: PilotUser = Depends(require_pilot_developer)) -> PilotUser:
    if user.role < Role.OPERATOR:
        raise HTTPException(403, {"code": "operator_role_required"})
    return user


def require_device(request: Request, svc: coding.CodingService = Depends(get_service)) -> dict:
    return svc.authenticate_device(_bearer(request))


def require_enrollment_code(body: EnrollmentExchange,
                            svc: coding.CodingService = Depends(get_service)) -> dict:
    """The code is the credential. The exchange transaction re-checks it as it consumes it."""
    return svc.pending_enrollment(body.code)


# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# DynamoDB and gateway I/O, which on the single uvicorn event loop starves every other
# request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.post("/enrollments")
def create_enrollment(body: EnrollmentCreate, user: PilotUser = Depends(require_pilot_developer),
                      svc: coding.CodingService = Depends(get_service)):
    return svc.create_enrollment(user.subject, body.device_name)


@router.post("/enrollments/exchange")
def exchange_enrollment(body: EnrollmentExchange, record: dict = Depends(require_enrollment_code),
                        svc: coding.CodingService = Depends(get_service)):
    return svc.exchange(body.code, record)


@router.get("/devices")
def list_devices(user: PilotUser = Depends(require_pilot_developer),
                 svc: coding.CodingService = Depends(get_service)):
    return {"items": svc.list_devices(user.own_records_only)}


@router.post("/devices/{device_id}/heartbeat")
def heartbeat(device_id: str, body: Heartbeat, device: dict = Depends(require_device),
              svc: coding.CodingService = Depends(get_service)):
    if device_id != device["device_id"]:
        raise HTTPException(403, {"code": "device_mismatch"})
    return svc.heartbeat(device, [h.model_dump() for h in body.harnesses], body.applied_policy_version)


@router.post("/devices/{device_id}/revoke")
def revoke_device(device_id: str, user: PilotUser = Depends(require_pilot_operator),
                  svc: coding.CodingService = Depends(get_service)):
    return svc.revoke_device(device_id, user.subject)


@router.post("/sessions")
def open_session(body: SessionOpen, device: dict = Depends(require_device),
                 svc: coding.CodingService = Depends(get_service)):
    from api.routes.govern_coding_evidence import attach_mcp_grant

    if body.device_id != device["device_id"]:
        raise HTTPException(403, {"code": "device_mismatch"})
    return attach_mcp_grant(svc, svc.open_session(device, body.harness, body.version))


@router.get("/sessions")
def list_sessions(user: PilotUser = Depends(require_pilot_developer),
                  svc: coding.CodingService = Depends(get_service)):
    return {"items": svc.list_sessions(user.own_records_only)}


@router.get("/sessions/{session_id}/events")
def session_events(session_id: str, limit: int = Query(50, ge=1, le=100), cursor: Optional[str] = None,
                   user: PilotUser = Depends(require_pilot_developer),
                   svc: coding.CodingService = Depends(get_service)):
    return svc.events(session_id, user.own_records_only, limit, cursor)


@router.post("/sessions/{session_id}/revoke")
def revoke_session(session_id: str, user: PilotUser = Depends(require_pilot_operator),
                   svc: coding.CodingService = Depends(get_service)):
    return {"state": svc.revoke(session_id, user.subject)}


@router.get("/policies")
def list_policies(user: PilotUser = Depends(require_pilot_developer),
                  svc: coding.CodingService = Depends(get_service)):
    return {"items": svc.list_policies()}


@router.post("/policies/{policy_id}/publish")
def publish_policy(body: PolicyPublish, policy_id: str = Path(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$"),
                   user: PilotUser = Depends(require_pilot_operator),
                   svc: coding.CodingService = Depends(get_service)):
    return svc.publish(policy_id, body.model_dump(mode="json"), user.subject)
