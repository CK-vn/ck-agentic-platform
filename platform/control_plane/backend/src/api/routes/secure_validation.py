"""Secure guardrail evaluation and runtime binding API (Secure T07).

    POST /secure/guardrails/evaluate                              OPERATOR, strict audit, paid test traffic
    GET  /secure/integrations/{id}/guardrail-binding              VIEWER, SourceResult of the effective binding
    POST /secure/integrations/{id}/guardrail-binding              OPERATOR, approval gate `guardrail:deploy` (record)
    POST /secure/integrations/{id}/guardrail-binding/rollout      OPERATOR, approval gate `guardrail:deploy` (apply)

`evaluate` is a standalone ApplyGuardrail call (the Playground). Its answer says
`gateway_enforcement_proof: false`: it shows what one guardrail version does to one text, not
that gateway inference is protected.

The binding POST never writes on the request path. It verifies the version is published and
READY, persists an approval intent (desired state, server-derived revision) and a strict
`requested` audit event, and returns 202. After approval the requester resubmits with the same
Idempotency-Key; the executor writes only the registry.

The rollout POST applies that desired binding to the running gateway through the existing
deployment pipeline (repackage + Step Functions, `deployments.redeploy_now`) with server-derived
template parameters only; its body is empty, so no YAML, ARN, image or parameter comes from the
client. Starting the pipeline is not enforcement: the GET stays `pending` / `rollout_pending`
until the gateway's own config, the running task image tag and the ECS rollout all match, and
`enforcement` stays `unverified` until a canary.

H (durable validation jobs) will add job routes here; this module holds no queue or worker.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from api.routes import guardrails as gr_route
from core import aws_clients
from core.rbac import Role, require_role
from secure import commands, guardrail_audit as audit, guardrails as sg
from secure.contracts import SourceMeta, live, not_configured, unavailable
from secure.registry import BindingInvalid, BindingNotFound, RegistryError, StoreNotConfigured

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/secure", tags=["secure-guardrails"])


# SYNC ON PURPOSE: these handlers do blocking AWS (Bedrock, SSM, DynamoDB) I/O, so they are
# `def` and run in FastAPI's threadpool, not on the event loop.
# See tests/test_api_route_handlers_are_sync.py.


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _registry():
    from api.routes.secure_integrations import get_registry

    return get_registry()


def _runtime_client(region: str):
    return aws_clients.client("bedrock-runtime", region)


def _ssm(region: str):
    return aws_clients.client("ssm", region)


def _ecs(region: str):
    return aws_clients.client("ecs", region)


def _http(e: sg.GuardrailError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=e.detail())


def _load(integration_id: str):
    try:
        return _registry().get_binding(integration_id)
    except BindingNotFound:
        raise HTTPException(status_code=404, detail="integration_not_found")
    except StoreNotConfigured:
        raise HTTPException(status_code=503, detail="registry_not_configured")
    except BindingInvalid:
        raise HTTPException(status_code=422, detail="binding_invalid")
    except RegistryError as exc:
        raise HTTPException(status_code=503, detail=exc.code)


# --------------------------------------------------------------------------- evaluate


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    template_id: str = Field(..., min_length=1, max_length=128)
    version: str = Field(..., min_length=1, max_length=8, description="published number, or DRAFT with is_test")
    direction: Literal["INPUT", "OUTPUT"] = "INPUT"
    text: str = Field(..., min_length=1, max_length=20000)
    is_test: bool = True
    binding_id: Optional[str] = Field(default=None, max_length=128, description="evaluate the version this integration binds")


@router.post("/guardrails/evaluate")
def evaluate(req: EvaluateRequest, request: Request, role=Depends(require_role(Role.OPERATOR))) -> Any:
    actor = gr_route._actor(request, role)
    svc = gr_route.get_service()
    template = gr_route._tracked(svc, req.template_id)
    try:
        ev = sg.evaluate_guardrail(actor, req.binding_id, template.guardrail_id, req.version, req.direction, req.text,
                                   req.is_test, runtime=_runtime_client(svc.governed_region),
                                   get_binding=lambda i: _load(i), now=_now)
    except sg.GuardrailError as e:
        raise _http(e)
    return ev.model_dump(mode="json")


# --------------------------------------------------------------------------- effective binding


@router.get("/integrations/{integration_id}/guardrail-binding")
def get_guardrail_binding(integration_id: str, _=Depends(require_role(Role.VIEWER))) -> Any:
    """SourceResult: desired binding (registry) vs runtime (the gateway's own config) and rollout."""
    from secure import gateway as gw
    from secure.clients import VendorFailure

    meta = SourceMeta(system="ck-integration-registry", region="n/a", fetched_at=_now(), complete=True)
    try:
        binding = _registry().get_binding(integration_id)
    except BindingNotFound:
        raise HTTPException(status_code=404, detail="integration_not_found")
    except StoreNotConfigured:
        return not_configured(meta, "table_not_configured")
    except (BindingInvalid, RegistryError) as exc:
        return unavailable(meta, getattr(exc, "code", "binding_invalid"))
    meta = SourceMeta(system="ssm", gateway_id=binding.gateway_id, region=binding.region, fetched_at=_now(), complete=True)
    try:
        config, version = gw.read_config(binding, _ssm)
    except VendorFailure as exc:
        return unavailable(meta, exc.code)
    eff = sg.effective_binding(binding, config, version)
    tag, obs, reason = None, None, None
    if eff["desired"]:
        try:
            _b, _d, _dep, _t, tag = sg._rollout_target(integration_id)
        except sg.GuardrailError as e:
            reason = e.code  # the expected image cannot be derived: never reported as a match
        modified = _config_modified(binding)
        obs = sg.runtime_observation(_ecs(binding.region), binding, tag, modified)
    data = {**sg.with_observation(eff, obs, tag), "rollout_target_issue": reason}
    return live(data, meta.model_copy(update={"last_success_at": _now()}))


def _config_modified(binding):
    try:
        return _ssm(binding.region).get_parameter(Name=binding.config_parameter_arn)["Parameter"].get("LastModifiedDate")
    except Exception:  # noqa: BLE001 - unknown: the observation then cannot confirm "after"
        return None


# --------------------------------------------------------------------------- bind


class BindRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # team_id, key, guardrail version strings ... are refused

    template_id: str = Field(..., min_length=1, max_length=128)
    numeric_version: int = Field(..., ge=1)
    mode: Literal["enforce", "observe"] = "enforce"
    scope: Literal["global", "team", "key"] = "global"


@router.post("/integrations/{integration_id}/guardrail-binding")
def bind_guardrail(
    integration_id: str, req: BindRequest, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
) -> JSONResponse:
    actor = gr_route._actor(request, role)
    key = gr_route._idem(idempotency_key)
    svc = gr_route.get_service()
    template = gr_route._tracked(svc, req.template_id)
    binding = _load(integration_id)
    try:
        intent, payload = sg.plan_guardrail_binding(
            actor, integration_id, req.scope, req.numeric_version, req.mode, guardrail_id=template.guardrail_id,
            idempotency_key=key, binding=binding, bedrock=svc.bedrock_client)
    except sg.GuardrailError as e:
        raise _http(e)
    except commands.CommandError as e:
        raise gr_route._gate_http(e)
    if intent.created:
        try:
            audit.record(audit.REQUESTED, actor=actor.principal, intent_id=intent.intent_id, action=sg.ACT_DEPLOY,
                         target=integration_id, details={"revision": intent.revision, "status": intent.status,
                                                         "guardrail_id": template.guardrail_id,
                                                         "numeric_version": req.numeric_version, "mode": req.mode,
                                                         "binding_revision": payload["binding"]["revision"]})
        except audit.AuditUnavailable as exc:
            try:
                commands.cancel_command(actor, intent.intent_id, comment="audit unavailable")
            except commands.CommandError:
                logger.error("could not withdraw intent %s after an audit failure", intent.intent_id)
            raise HTTPException(status_code=503, detail={"code": "audit_unavailable", "reason": exc.code,
                                                         "message": "The request could not be audited. Nothing was done."}) from None
    return gr_route._run_intent(intent, extra={"binding_revision": payload["binding"]["revision"],
                                               "rollout": "registry only; redeploy the gateway to enforce"})


@router.post("/integrations/{integration_id}/guardrail-binding/rollout")
def rollout_guardrail_binding(
    integration_id: str, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
) -> JSONResponse:
    """Apply the integration's desired binding to its gateway (approval-gated redeploy).

    No body is read. Everything the rollout writes is derived on the server from the registry
    binding, the gateway's own deployment record and the template."""
    actor = gr_route._actor(request, role)
    key = gr_route._idem(idempotency_key)
    svc = gr_route.get_service()
    try:
        intent, payload = sg.plan_guardrail_rollout(actor, integration_id, idempotency_key=key, bedrock=svc.bedrock_client)
    except sg.GuardrailError as e:
        raise _http(e)
    except commands.CommandError as e:
        raise gr_route._gate_http(e)
    if intent.created:
        try:
            audit.record(audit.REQUESTED, actor=actor.principal, intent_id=intent.intent_id, action=sg.ACT_DEPLOY,
                         target=integration_id, details={"op": "rollout", "revision": intent.revision, "status": intent.status,
                                                         "deployment_id": payload["deployment_id"],
                                                         "binding_revision": payload["binding"]["revision"],
                                                         "image_tag": payload["image_tag"]})
        except audit.AuditUnavailable as exc:
            try:
                commands.cancel_command(actor, intent.intent_id, comment="audit unavailable")
            except commands.CommandError:
                logger.error("could not withdraw intent %s after an audit failure", intent.intent_id)
            raise HTTPException(status_code=503, detail={"code": "audit_unavailable", "reason": exc.code,
                                                         "message": "The request could not be audited. Nothing was done."}) from None
    return gr_route._run_intent(intent, extra={"binding_revision": payload["binding"]["revision"],
                                               "enforcement": "pending_readback"})
