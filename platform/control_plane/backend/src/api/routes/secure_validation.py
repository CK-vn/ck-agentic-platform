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

Durable validation jobs (Secure T09). Nothing here runs a job: the routes write a row, queue an id
and read rows back. The run happens in `secure.worker` (Lambda).

    POST /secure/datasets                              OPERATOR  new immutable dataset (version 1)
    POST /secure/datasets/{id}/versions                OPERATOR  new immutable version of your dataset
    GET  /secure/datasets, /secure/datasets/{id}/versions/{n}    VIEWER   yours (ADMIN: any); no text
    POST /secure/gateway-inference-keys                OPERATOR  stage YOUR scoped key as a write-only reference
    POST /secure/validation-runs                       OPERATOR  202 pending approval, or 202 + job; Idempotency-Key required
    GET  /secure/validation-runs, /secure/validation-runs/{id}   VIEWER   SourceResult from the store
    GET  /secure/jobs/{id}                             VIEWER    SourceResult of the job alone
    POST /secure/jobs/{id}/cancel | retry | reconcile  OPERATOR  owner or ADMIN, strict audit first

A job that is not yours reads exactly like one that does not exist (404). Every state change a
client can ask for is audited strictly BEFORE it is written (503 and nothing changed otherwise).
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
from secure import commands, guardrail_audit as audit, guardrails as sg, jobs, validation as val
from secure.contracts import SourceMeta, live, not_configured, partial, unavailable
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
    image, obs, reason = None, None, None
    if eff["desired"]:
        try:
            _b, _d, _dep, _t, image = sg._rollout_target(integration_id)
        except sg.GuardrailError as e:
            reason = e.code  # the expected image cannot be derived: never reported as a match
        modified = _config_modified(binding)
        obs = sg.runtime_observation(_ecs(binding.region), binding, image.digest if image else None, modified)
    data = {**sg.with_observation(eff, obs, image), "rollout_target_issue": reason}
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


# =========================================================================== durable validation jobs (T09)


def _job_http(e: jobs.JobError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=e.detail())


def _ops_meta() -> SourceMeta:
    return SourceMeta(system="ck-secure-operations", region="n/a", fetched_at=_now(), complete=True)


def _source(data: Any, job_state: Optional[str] = None) -> Any:
    """A job read is `live` (what the store holds), or `partial` for a run that finished incompletely.

    A job whose state is `failed` is still a successful READ: the store answered. The failure is in
    the data, never turned into an empty or zero result."""
    meta = _ops_meta().model_copy(update={"last_success_at": _now()})
    if job_state in (jobs.PARTIAL, jobs.DEAD_LETTERED):
        return partial(data, meta, "run_incomplete" if job_state == jobs.PARTIAL else "run_dead_lettered").model_dump(mode="json")
    return live(data, meta).model_dump(mode="json")


def _store_unavailable(exc: jobs.StoreFailure) -> Any:
    return unavailable(_ops_meta(), exc.code).model_dump(mode="json")


@router.post("/datasets")
def create_dataset(declaration: val.DatasetDeclaration, request: Request,
                   idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
                   role=Depends(require_role(Role.OPERATOR))) -> JSONResponse:
    actor = gr_route._actor(request, role)
    key = gr_route._idem(idempotency_key)
    try:
        row = jobs.create_dataset_version(actor, declaration, key)
    except jobs.JobError as e:
        raise _job_http(e)
    return JSONResponse(status_code=201, content=jsonable(row))


@router.post("/datasets/{dataset_id}/versions")
def create_dataset_version(dataset_id: str, declaration: val.DatasetDeclaration, request: Request,
                           idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
                           role=Depends(require_role(Role.OPERATOR))) -> JSONResponse:
    actor = gr_route._actor(request, role)
    key = gr_route._idem(idempotency_key)
    try:
        row = jobs.create_dataset_version(actor, declaration, key, dataset_id=dataset_id)
    except jobs.JobError as e:
        raise _job_http(e)
    return JSONResponse(status_code=201, content=jsonable(row))


@router.get("/datasets")
def list_my_datasets(request: Request, role=Depends(require_role(Role.VIEWER))) -> Any:
    actor = gr_route._actor(request, role)
    try:
        return _source(jobs.list_datasets(actor))
    except jobs.StoreFailure as exc:
        return _store_unavailable(exc)
    except jobs.JobError as e:
        raise _job_http(e)


@router.get("/datasets/{dataset_id}/versions/{version}")
def get_dataset(dataset_id: str, version: int, request: Request, role=Depends(require_role(Role.VIEWER))) -> Any:
    actor = gr_route._actor(request, role)
    try:
        row = jobs.get_dataset_version(actor, dataset_id, version)
    except jobs.StoreFailure as exc:
        return _store_unavailable(exc)
    if row is None:
        raise HTTPException(status_code=404, detail="dataset_not_found")
    return _source(row)


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")  # no team_id, kind, budget or actor from the client

    template_id: str = Field(..., min_length=1, max_length=128)
    version: str = Field(..., min_length=1, max_length=8, description="published number, or DRAFT (test traffic)")
    direction: Literal["INPUT", "OUTPUT"] = "INPUT"
    dataset_id: str = Field(..., min_length=1, max_length=64)
    dataset_version: int = Field(..., ge=1)
    integration_id: Optional[str] = Field(default=None, max_length=128, description="bind to this integration's guardrail version and Langfuse project")
    mode: Literal["standalone", "gateway_inference"] = Field(
        default="standalone", description="standalone: ApplyGuardrail only. gateway_inference: real requests through the integration's gateway with your scoped key (opt-in)")
    model: Optional[str] = Field(default=None, max_length=128, description="gateway_inference: the model your key allows")
    key_reference: Optional[str] = Field(default=None, max_length=512, description="gateway_inference: the reference returned by POST /secure/gateway-inference-keys")


class KeyStageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    virtual_key: str = Field(..., min_length=8, max_length=512)


@router.post("/gateway-inference-keys")
def stage_gateway_inference_key(req: KeyStageRequest, request: Request, role=Depends(require_role(Role.OPERATOR))) -> JSONResponse:
    """Store YOUR scoped virtual key as a write-only secret and return a reference. The key is never echoed, never put in a
    job, an approval row, a queue message or a log; a reference no run claims is deleted after 24 hours."""
    from secure import access, gateway_keys as gk

    gr_route._actor(request, role)  # verified identity and role, or 401/403
    actor = access.principal_from_request(request)
    try:
        d = jobs.deps_provider()
        if not d.config.gateway_inference:
            raise HTTPException(status_code=409, detail={"code": "gateway_inference_not_enabled",
                                                         "message": "gateway inference runs are an opt-in capability and are not enabled here"})
        out = gk.stage(d, actor, req.virtual_key, region=d.config.region)
    except gk.KeyRefusal as e:
        raise HTTPException(status_code=e.status, detail={"code": e.code, "message": e.message})
    except jobs.JobError as e:
        raise _job_http(e)
    return JSONResponse(status_code=201, content=out)


@router.post("/validation-runs")
def submit_validation_run(req: RunRequest, request: Request,
                          idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
                          role=Depends(require_role(Role.OPERATOR))) -> JSONResponse:
    """Admit a run behind the approval gate (`guardrail:invoke`).

    202 `status: pending`: waiting for approval, nothing queued or reserved; send the same request with the same
    Idempotency-Key once approved. 202 with a job: admitted and queued. The kind comes from `mode` and the dataset, the actor
    from the verified token."""
    actor = gr_route._actor(request, role)
    key = gr_route._idem(idempotency_key)
    svc = gr_route.get_service()
    template = gr_route._tracked(svc, req.template_id)
    try:
        ref = jobs.payload_ref_for(actor, req.dataset_id, req.dataset_version)
        meta = jobs.get_dataset_version(actor, req.dataset_id, req.dataset_version)
        gateway = req.mode == "gateway_inference"
        target = {"guardrail_id": template.guardrail_id, "version": req.version, "direction": req.direction,
                  "template_id": req.template_id, "integration_id": req.integration_id}
        if gateway:
            target.update(model=req.model, key_ref=req.key_reference)
        elif req.model or req.key_reference:
            raise jobs.JobError(400, "gateway_fields_on_standalone_run", "model and key_reference belong to mode=gateway_inference; this run would not use them")
        kind = jobs.KIND_GATEWAY if gateway else jobs.KIND_PREFIX + meta["evaluation_kind"]
        job = jobs.submit_job(actor, kind, f"{template.guardrail_id}:{req.version}", ref, key, target=target)
    except jobs.ApprovalRequired as pending:
        return gr_route._pending_response(pending.intent, {"mode": req.mode, "message": "Waiting for approval. Nothing has been queued, reserved or sent. "
                                                           "After approval, send the same request again with the same Idempotency-Key."})
    except commands.CommandError as e:
        raise gr_route._gate_http(e)
    except jobs.JobError as e:
        raise _job_http(e)
    except jobs.StoreFailure as exc:
        raise HTTPException(status_code=503, detail={"code": exc.code, "message": "the operations store is unavailable; nothing was queued"})
    return JSONResponse(status_code=202, content=jsonable(job.model_dump(mode="json")),
                        headers={"Location": f"/api/v1/secure/validation-runs/{job.id}"})


@router.get("/validation-runs")
def list_validation_runs(request: Request, role=Depends(require_role(Role.VIEWER))) -> Any:
    actor = gr_route._actor(request, role)
    try:
        return _source(jobs.list_jobs(actor))
    except jobs.StoreFailure as exc:
        return _store_unavailable(exc)
    except jobs.JobError as e:
        raise _job_http(e)


@router.get("/validation-runs/{job_id}")
def get_validation_run(job_id: str, request: Request, role=Depends(require_role(Role.VIEWER))) -> Any:
    """The job, its per-case ledger (no text) and its score ledger, read from the store on every call."""
    actor = gr_route._actor(request, role)
    try:
        detail = jobs.get_job_detail(actor, job_id)
    except jobs.StoreFailure as exc:
        return _store_unavailable(exc)
    if detail is None:
        raise HTTPException(status_code=404, detail="job_not_found")
    return _source({"job": detail["job"].model_dump(mode="json"), "cases": detail["cases"], "scores": detail["scores"]}, detail["job"].state)


@router.get("/jobs/{job_id}")
def get_job(job_id: str, request: Request, role=Depends(require_role(Role.VIEWER))) -> Any:
    actor = gr_route._actor(request, role)
    try:
        job = jobs.get_job(actor, job_id)
    except jobs.StoreFailure as exc:
        return _store_unavailable(exc)
    if job is None:
        raise HTTPException(status_code=404, detail="job_not_found")
    return _source(job.model_dump(mode="json"), job.state)


def _job_command(fn: Any, job_id: str, request: Request, role: Any, status: int = 200) -> JSONResponse:
    actor = gr_route._actor(request, role)
    try:
        job = fn(actor, job_id)
    except jobs.JobError as e:
        raise _job_http(e)
    except jobs.StoreFailure as exc:
        raise HTTPException(status_code=503, detail={"code": exc.code, "message": "the operations store is unavailable; the outcome is not known"})
    return JSONResponse(status_code=status, content=jsonable(job.model_dump(mode="json")))


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, request: Request, role=Depends(require_role(Role.OPERATOR))) -> JSONResponse:
    return _job_command(jobs.cancel_job, job_id, request, role)


@router.post("/jobs/{job_id}/retry")
def retry_job(job_id: str, request: Request, role=Depends(require_role(Role.OPERATOR))) -> JSONResponse:
    return _job_command(jobs.retry_job, job_id, request, role, status=202)


@router.post("/jobs/{job_id}/reconcile")
def reconcile_job(job_id: str, request: Request, role=Depends(require_role(Role.OPERATOR))) -> JSONResponse:
    return _job_command(jobs.reconcile_job, job_id, request, role)


def jsonable(obj: Any) -> Any:
    from fastapi.encoders import jsonable_encoder

    return jsonable_encoder(obj)
