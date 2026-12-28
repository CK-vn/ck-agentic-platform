"""LLM Gateway (LiteLLM) API routes.

Endpoints surface the deployed gateway's runtime state — instances, config,
virtual keys, spend, and audit — to the Control Plane UI. The gateway itself
is provisioned by the `llm-gateway` Terraform template; this router talks to
the deployment via AWS (ECS / SSM / Secrets Manager / CloudWatch / DDB) and
proxies the LiteLLM admin API for live state where it makes sense.

Wherever the deployment doesn't yet exist (or AWS access isn't wired), routes
return a minimal stub payload so the UI can render — same pattern as
policies.py and guardrails.py.
"""

from __future__ import annotations

import logging
import re
import os
import time
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

from core import aws_clients
from core import region_config
from core.config import settings
from core.rbac import Role, authenticated_principal, require_role
from core.safe_url import safe_https_url
from secure.secrets import REDACTED, SecretInputError, redact_secret_values

if TYPE_CHECKING:  # annotations only; core.safe_fetch is imported where it is used
    from core.safe_fetch import SafeResponse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/llm-gateway", tags=["llm-gateway"])

# Exact LiteLLM release deployed by the llm-gateway template. Must match the
# template's `litellm_version` default, which rejects floating tags. v1.106.6
# includes the fixes for CVE-2026-114612, GHSA-g5ff-637f-6q2m, GHSA-hhww-mrg2-969h.
DEFAULT_LITELLM_VERSION = "v1.106.6"


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class GatewayInstance(BaseModel):
    id: str
    name: str
    endpoint: str
    admin_ui_url: str
    status: str
    region: str
    environment: str
    enabled_models: List[str] = Field(default_factory=list)
    attached_guardrail_id: Optional[str] = None
    langfuse_attached: bool = False
    deployed_at: Optional[str] = None
    config_parameter_name: Optional[str] = None
    cluster_name: Optional[str] = None
    service_name: Optional[str] = None
    audit_log_group: Optional[str] = None
    # Server-side only: used to resolve the master key for admin API calls. Excluded from
    # every serialized response, so no browser sees where the master key lives.
    master_key_secret_arn: Optional[str] = Field(default=None, exclude=True)


class DeployRequest(BaseModel):
    project_name: str = "llm-gateway"
    aws_region: str = "us-east-1"
    environment: str = "dev"
    # Write-only. DeploymentService swaps it for a backend-created secret reference before
    # anything is persisted. Supply this or master_key_secret_arn, not both.
    master_key: Optional[str] = ""
    master_key_secret_arn: Optional[str] = ""
    enabled_models: Optional[List[str]] = None
    attach_guardrail_id: Optional[str] = ""
    # A published numeric version (Secure T07). DRAFT is mutable and the template refuses it.
    attach_guardrail_version: Optional[str] = ""
    langfuse_host: Optional[str] = ""
    existing_vpc_id: Optional[str] = ""
    cognito_user_pool_id: Optional[str] = ""
    litellm_version: Optional[str] = DEFAULT_LITELLM_VERSION


class ConfigUpdate(BaseModel):
    config_yaml: str = Field(..., description="Full rendered config.yaml")


class VirtualKeyCreate(BaseModel):
    name: str
    team_id: Optional[str] = None
    models: Optional[List[str]] = None
    max_budget: Optional[float] = None
    budget_duration: Optional[str] = "30d"
    tpm_limit: Optional[int] = None
    rpm_limit: Optional[int] = None
    metadata: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _aws_region() -> str:
    return getattr(settings, "AWS_REGION", os.getenv("AWS_REGION", "us-east-1"))


def _gateway_id_from_settings() -> Optional[str]:
    """Configured default gateway id (set by the deploy pipeline).
    Falls back to 'local-gateway' when LITELLM_GATEWAY_URL is set
    so docker-compose setups always surface an instance."""
    gw_id = getattr(settings, "LLM_GATEWAY_ID", None) or os.getenv("LLM_GATEWAY_ID")
    if gw_id:
        return gw_id
    # If a gateway URL is configured but no explicit ID, use a synthetic one
    if os.getenv("LITELLM_GATEWAY_URL"):
        return "local-gateway"
    return None


def _stub_instance(gateway_id: str) -> GatewayInstance:
    return GatewayInstance(
        id=gateway_id,
        name=gateway_id,
        endpoint=os.getenv("LLM_GATEWAY_ENDPOINT", "") or os.getenv("LITELLM_GATEWAY_URL", ""),
        admin_ui_url=os.getenv("LLM_GATEWAY_ADMIN_URL", ""),
        status="NOT_DEPLOYED" if not (os.getenv("LLM_GATEWAY_ENDPOINT", "") or os.getenv("LITELLM_GATEWAY_URL", "")) else "DEPLOYED",
        region=_aws_region(),
        environment="dev",
        enabled_models=[],
        attached_guardrail_id=None,
        langfuse_attached=False,
        deployed_at=None,
    )


# Body cap for the LiteLLM admin-API JSON calls (config, models, virtual keys,
# spend, audit).
#
# safe_fetch's 5 MiB default is sized for a caller-supplied agent card. These are
# our own gateway's admin documents, and /spend/logs plus /global/spend/report
# return one row per request, so a 30-day window on a busy gateway is legitimately
# tens of MiB. `urlopen(...).read()` was unbounded; a cap still has to exist here
# (an unbounded read of a compromised responder is a memory DoS), but it has to be
# above the real answer, and going over it has to be an error - see _gateway_fetch.
#
# Every _gateway_json call site inherits it from that function's default - eight of
# them today: /v1/models, /key/generate, the key-list read (/key/list, then
# /key/info), the two per-key /key/info lookups, the spend report, the model-level
# spend report, and audit. get_config's /config/yaml attempts are the exception and
# pass it by hand, because they want the response object rather than just the
# parsed body. Grep for both names before adding another admin call.
_ADMIN_API_MAX_BYTES = 32 * 1024 * 1024

# How much of an upstream error body may reach a client-visible field.
_ERROR_SNIPPET_CHARS = 2000


def _gateway_fetch(
    url: str,
    *,
    timeout: float,
    require_ok: bool = True,
    **kwargs: Any,
) -> "SafeResponse":
    """Call the configured gateway. No redirect, so the master key cannot be replayed.

    `fetch_internal` and not `fetch`: the endpoint is platform configuration, and
    depending on the deployment topology it is either a private ALB address
    (`infrastructure/modules/litellm`) or a public CloudFront domain
    (`templates/llm-gateway`). The address class therefore is not a useful gate on
    this value at all, in either direction. What `fetch_internal` buys us is the
    redirect refusal: `urllib`'s redirect handler forwards every header except
    content-length and content-type, so a 302 from the gateway - or from anything
    else answering on that address - replayed the `Authorization: Bearer <master
    key>` these calls carry to whatever host the Location header named. A gateway
    of ours never redirects.

    The trust assumption this rests on, stated plainly because nothing here checks
    it: `url` is built from `outputs.gateway_endpoint` (our own deployment record)
    or `LLM_GATEWAY_ENDPOINT` / `LITELLM_GATEWAY_URL`. Both are platform-written.
    A caller-supplied URL must go through `safe_fetch.fetch`, not through here.

    `require_ok` restores what `urlopen` did: it raised HTTPError on 4xx/5xx, and
    the callers below rely on that to fall through to the next API path or to a
    stub payload. `fetch_internal` returns the response instead, so a 404 body
    would otherwise be parsed as data. Only the playground relay, which hands the
    gateway's own error body back to the UI, passes require_ok=False.
    """
    from core import safe_fetch

    resp = safe_fetch.fetch_internal(url, timeout=timeout, **kwargs)
    if require_ok and not (200 <= resp.status < 300):
        raise safe_fetch.SafeFetchError("http_status_error", f"status={resp.status} url={url}")
    if resp.truncated:
        # A body cut at max_bytes is not a smaller answer, it is a broken one, and
        # every caller below swallows the parse failure it causes: get_spend then
        # reports total_usd 0.0 and get_audit rows [], neither distinguishable in
        # the UI from a real zero. Refuse instead, the way safe_fetch.fetch_json
        # does, so the failure is visible rather than plausible.
        raise safe_fetch.SafeFetchError("response_too_large", f"body exceeded max_bytes for {url}")
    return resp


def _gateway_json(url: str, *, timeout: float, max_bytes: int = _ADMIN_API_MAX_BYTES, **kwargs: Any) -> Any:
    """_gateway_fetch plus JSON parsing, for the callers that only want a body.

    Every caller is reading a LiteLLM admin document, so the cap defaults to
    _ADMIN_API_MAX_BYTES rather than safe_fetch's agent-card-sized 5 MiB.
    """
    return _gateway_fetch(url, timeout=timeout, max_bytes=max_bytes, **kwargs).json()


def _fetch_reason(exc: BaseException) -> str:
    """The part of a fetch failure that is safe to put in a response body.

    `SafeFetchError.reason` is a stable category; `str(exc)` and `.detail` name
    the host and the resolved address, and echoing those back would turn a
    refusal into the port scan it just prevented. Logs get _fetch_log_detail.

    Duck-typed rather than isinstance, so formatting an error cannot itself raise
    an import error inside the except block that is trying to report one.
    """
    reason = getattr(exc, "reason", None)
    return reason if isinstance(reason, str) and reason else type(exc).__name__


def _log_safe(text: str) -> str:
    """Flatten control characters before a string reaches a log line.

    Fetch details carry the URL that failed, and two of the URLs below embed a key
    hash the gateway handed us (`/key/info?key=...`). A CR/LF in there forges a
    whole log record, so anything this process did not author gets flattened.
    """
    return "".join(ch if ch.isprintable() else " " for ch in text)


def _fetch_log_detail(exc: BaseException) -> str:
    """Logs only. Carries the host and resolved address _fetch_reason drops."""
    detail = getattr(exc, "detail", None)
    if isinstance(detail, str) and detail:
        return _log_safe(f"{_fetch_reason(exc)} ({detail})")
    return _log_safe(str(exc))


def _upstream_error_text(resp: "SafeResponse") -> str:
    """The part of a non-2xx gateway body worth showing the operator.

    LiteLLM puts the useful sentence ("model not found", "budget exceeded") in
    `error.message`, so prefer that. Anything else - a CloudFront 502 page, an
    nginx banner, a LiteLLM traceback - is relayed only as a bounded snippet:
    this is upstream content going straight into a client-visible field, and the
    body can be megabytes of HTML.
    """
    try:
        body = resp.json()
    except Exception:
        body = None

    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict) and isinstance(error.get("message"), str) and error["message"]:
            return error["message"][:_ERROR_SNIPPET_CHARS]
        if isinstance(error, str) and error:
            return error[:_ERROR_SNIPPET_CHARS]
        upstream_detail = body.get("detail")
        if isinstance(upstream_detail, str) and upstream_detail:
            return upstream_detail[:_ERROR_SNIPPET_CHARS]

    return resp.text[:_ERROR_SNIPPET_CHARS] or f"status {resp.status}"


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# AWS / DynamoDB / database I/O, which on the single uvicorn event loop starves every
# other request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.get("/health")
def health(_=Depends(require_role(Role.VIEWER))) -> Dict[str, Any]:
    """Probe the configured gateway endpoint. Returns deployed=false when
    the gateway isn't provisioned yet."""
    endpoint = os.getenv("LLM_GATEWAY_ENDPOINT", "") or os.getenv("LITELLM_GATEWAY_URL", "")
    if not endpoint:
        return {"deployed": False, "status": "not_deployed"}

    try:
        # Try /health/liveliness first, fall back to /health
        for path in ["/health/liveliness", "/health"]:
            try:
                if _gateway_fetch(f"{endpoint}{path}", timeout=5).status == 200:
                    return {"deployed": True, "status": "ok", "endpoint": endpoint}
            except Exception:
                continue
        return {"deployed": True, "status": "degraded", "endpoint": endpoint}
    except Exception as exc:  # pragma: no cover — best-effort probe
        logger.debug("LLM gateway health probe failed: %s", exc)
        return {"deployed": True, "status": "unreachable", "endpoint": endpoint}


# ---------------------------------------------------------------------------
# Instances (one per deployment)
# ---------------------------------------------------------------------------

@router.get("/instances", response_model=List[GatewayInstance])
def list_instances(_=Depends(require_role(Role.VIEWER))) -> List[GatewayInstance]:
    """List deployed LLM Gateway instances. In local mode (LOCAL_MODE=true),
    returns a stub instance without calling DynamoDB. In production mode,
    reads from the deployments DDB table."""
    return _list_instances_internal()


def _list_instances_internal() -> List[GatewayInstance]:
    """Internal helper — fetches instances without auth check."""

    # Local mode: skip DynamoDB entirely — only Bedrock calls go to AWS
    # LOCAL_MODE is set only in docker-compose.yaml, never in ECS task definitions
    if os.getenv("LOCAL_MODE", "").lower() in ("true", "1", "yes"):
        gid = _gateway_id_from_settings() or "local-gateway"
        return [_stub_instance(gid)]

    try:
        # table_region("DEPLOYMENTS") for the table specifically, not _aws_region(). The
        # tier is the same (this is AVA's own deployments table), but _aws_region() reads
        # AWS_REGION with no way to override it per table, so DEPLOYMENTS_TABLE_REGION was
        # honoured by litellm.py's read of this exact table and ignored here. The two
        # readers then scanned different regions and this one returned no gateway
        # instances - an empty list, not an error. _aws_region() stays correct for the
        # ssm / ecs / s3 / logs clients below, which are the gateway's own infra.
        ddb = aws_clients.resource("dynamodb", region_config.table_region("DEPLOYMENTS"))
        table_name = getattr(settings, "DEPLOYMENTS_TABLE_NAME", None) or os.getenv("DEPLOYMENTS_TABLE_NAME")
        if not table_name:
            return []

        table = ddb.Table(table_name)
        resp = table.scan(
            FilterExpression="template_id = :t",
            ExpressionAttributeValues={":t": "llm-gateway"},
        )
        out: List[GatewayInstance] = []
        for item in resp.get("Items", []):
            outputs = item.get("outputs") or {}
            params = item.get("parameters") or {}
            out.append(GatewayInstance(
                id=item.get("deployment_id", item.get("id", "unknown")),
                name=item.get("project_name", "llm-gateway"),
                endpoint=safe_https_url(outputs.get("gateway_endpoint")),
                admin_ui_url=safe_https_url(outputs.get("admin_ui_url")),
                status=str(item.get("status", "UNKNOWN")),
                region=str(item.get("region", _aws_region())),
                environment=str(params.get("environment", "dev")),
                enabled_models=list(params.get("enabled_models", []) or []),
                attached_guardrail_id=str(params.get("attach_guardrail_id", "")) or None,
                langfuse_attached=bool(params.get("langfuse_host")),
                deployed_at=str(item.get("created_at", "")) or None,
                config_parameter_name=str(outputs.get("config_parameter_name", "")) or None,
                cluster_name=str(outputs.get("cluster_name", "")) or None,
                service_name=str(outputs.get("service_name", "")) or None,
                audit_log_group=str(outputs.get("audit_log_group_name", "")) or None,
                master_key_secret_arn=str(outputs.get("master_key_secret_arn", "")) or None,
            ))

        # GET is read-only: an empty table is reported as empty. The auto-registration that
        # used to write a synthetic deployment row here is gone (Secure DATA-02); bindings
        # come from explicit registry discovery instead.
        return out
    except Exception:
        # A failed read is not "a stub gateway": say it failed.
        logger.exception("LLM gateway instance read failed")
        raise HTTPException(status_code=503, detail="gateway_inventory_unavailable")


@router.get("/instances/{gateway_id}", response_model=GatewayInstance)
def get_instance(gateway_id: str, _=Depends(require_role(Role.VIEWER))) -> GatewayInstance:
    return _get_instance_by_id(gateway_id)


def _get_instance_by_id(gateway_id: str) -> GatewayInstance:
    """Internal helper to look up a gateway instance (no auth check)."""
    for inst in _list_instances_internal():
        if inst.id == gateway_id or inst.name == gateway_id:
            return inst
    raise HTTPException(status_code=404, detail="Gateway not found")


# ---------------------------------------------------------------------------
# Deploy (delegates to the existing Step Functions / CodeBuild deploy pipeline)
# ---------------------------------------------------------------------------

@router.post("/deploy")
def deploy(
    req: DeployRequest,
    request: Request,
    role=Depends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
) -> Any:
    """Deploy the `llm-gateway` template — only as an approved `application:deploy`
    command (F1). Pending approval answers 202 and writes nothing: no Secrets Manager
    secret, bucket, deployment row or pipeline. The master key is a write-only input: it
    is never stored with the request; after approval the requester resubmits it with the
    same Idempotency-Key."""
    from api.routes import deployments as gate
    from models.deployment import Deployment
    from secure import build_boundary

    if req.attach_guardrail_id and not re.fullmatch(r"[1-9][0-9]{0,7}", req.attach_guardrail_version or ""):
        raise HTTPException(status_code=400, detail="attach_guardrail_version must be a published numeric version; DRAFT is never bound to gateway traffic")
    if req.master_key_secret_arn:
        _check_master_key_reference(req, request, role)
    refused = build_boundary.user_pool_refusal(
        "llm-gateway", {"cognito_user_pool_id": req.cognito_user_pool_id}, settings.COGNITO_USER_POOL_ID
    ) or (req.existing_vpc_id and gate._network_refusal("llm-gateway", {"existing_vpc_id": req.existing_vpc_id}))
    if refused:
        raise HTTPException(status_code=409, detail=refused)
    template = gate.get_catalog().get_template("llm-gateway")
    # A missing template is reported by the revision, as before.
    image = gate._require_released_gateway_image(template, {"litellm_version": req.litellm_version}) if template else {}
    outcome = gate.gated_deploy(
        request, role, idempotency_key, op="llm_gateway", target="llm-gateway",
        request_body=req.model_dump(mode="json"), label=req.project_name,
        justification=f"Deploy LLM Gateway '{req.project_name}'", server_fields=lambda: image,
    )
    if not isinstance(outcome, Deployment):
        return outcome
    return {"deployment_id": outcome.deployment_id, "status": outcome.status, "project_name": req.project_name}


def _check_master_key_reference(req: "DeployRequest", request: Request, role: Any) -> None:
    """The reference is approved by value, so prove its owner and purpose before the request
    is stored. `externalize_secret_parameters` proves it again at execution."""
    from secure import commands as _commands
    from secure import deploy_inputs
    from services import deployment_service

    try:
        deploy_inputs.staged_references(
            "llm-gateway", {"master_key": req.master_key, "master_key_secret_arn": req.master_key_secret_arn},
            owner=_commands.actor_from_request(request, role).principal, region=req.aws_region,
            account=deployment_service._get_current_account)
    except _commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail())
    except SecretInputError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _deploy_gateway_now(req: "DeployRequest", created_by: str):
    """The deploy itself: only reachable from the admitted `application:deploy` executor."""
    try:
        from models.deployment import DeploymentCreate
        from services.deployment_service import DeploymentService

        svc = DeploymentService(
            table_name=settings.DEPLOYMENTS_TABLE_NAME,
            region=_aws_region(),
        )

        parameters: Dict[str, Any] = {
            "project_name": req.project_name,
            "aws_region": req.aws_region,
            "environment": req.environment,
            "master_key": req.master_key or "",
            "master_key_secret_arn": req.master_key_secret_arn or "",
            "litellm_version": req.litellm_version or DEFAULT_LITELLM_VERSION,
        }
        if req.enabled_models:
            parameters["enabled_models"] = req.enabled_models
        if req.attach_guardrail_id:
            if not re.fullmatch(r"[1-9][0-9]{0,7}", req.attach_guardrail_version or ""):
                raise HTTPException(status_code=400, detail="attach_guardrail_version must be a published numeric version; DRAFT is never bound to gateway traffic")
            parameters["attach_guardrail_id"] = req.attach_guardrail_id
            parameters["attach_guardrail_version"] = req.attach_guardrail_version
            parameters["require_mandatory_guardrail"] = True
        if req.langfuse_host:
            parameters["langfuse_host"] = req.langfuse_host
        if req.existing_vpc_id:
            parameters["existing_vpc_id"] = req.existing_vpc_id
        if req.cognito_user_pool_id:
            parameters["cognito_user_pool_id"] = req.cognito_user_pool_id

        return svc.create_deployment(DeploymentCreate(
            deployment_name=req.project_name,
            template_id="llm-gateway",
            iac_type="terraform",
            aws_region=req.aws_region,
            parameters=parameters,
        ), created_by=created_by)
    except SecretInputError as exc:
        # Raised by the externalization before any write: definitive, sanitized.
        from secure import commands as _commands

        raise _commands.DefinitiveFailure("Invalid secret input", status_code=400) from exc


def _execute_gateway_deploy(lease) -> Dict[str, Any]:
    from api.routes.deployments import _merge_write_only

    req = DeployRequest(**_merge_write_only(lease.payload["request"], lease.transient))
    deployment = _deploy_gateway_now(req, lease.requested_by)
    return {"deployment_id": deployment.deployment_id, "execution_arn": deployment.execution_arn or "",
            "_deployment": deployment}


def _gateway_deploy_revision(payload: Dict[str, Any]) -> str:
    from api.routes import deployments

    template = deployments.get_catalog().get_template("llm-gateway")
    if not template:
        raise HTTPException(status_code=404, detail="llm-gateway template not found")
    image = deployments._require_released_gateway_image(template, {"litellm_version": payload["request"].get("litellm_version")})
    if payload.get("server") != image:
        from secure import commands as _commands

        raise _commands.RequiresNewApproval("the released gateway image is not the one this request names; nothing was "
                                            "written, a new approval is required")
    return deployments.bound_revision(payload, paths=[template.path],
                                      extra={"template": [template.metadata.id, getattr(template.metadata, "version", "")]})


def _register_gateway_deploy() -> None:
    from secure import deploy_admission

    deploy_admission.register_op("llm_gateway", _execute_gateway_deploy, _gateway_deploy_revision)


# Only the canonical module registers: a second copy of this file loaded under another
# name (as one test does with stubbed settings) must not replace the production executor.
if __name__ == "api.routes.llm_gateway":
    _register_gateway_deploy()


# ---------------------------------------------------------------------------
# Config (SSM Parameter is the source of truth, ECS reads it on boot)
# ---------------------------------------------------------------------------

def _sanitize_config_yaml(text: str) -> tuple[str, bool]:
    """Replace literal secret values in a LiteLLM config with a marker.

    `os.environ/NAME` references are kept: they are how the shipped config names its
    secrets, and they carry no value. Unchanged text is returned byte-identical so an
    operator's formatting survives a read/edit/write round trip.
    """
    import re

    try:
        import yaml

        parsed = yaml.safe_load(text)
        if isinstance(parsed, (dict, list)):
            red, changed = redact_secret_values(parsed)
            if not changed:
                return text, False
            return yaml.safe_dump(red, default_flow_style=False, sort_keys=False), True
    except Exception:
        pass
    # Not parseable as a mapping: redact `key: value` lines by name instead.
    from secure.secrets import is_sensitive_name

    changed = False
    out = []
    for line in text.splitlines(keepends=True):
        m = re.match(r"^(\s*-?\s*)([A-Za-z0-9_]+)(\s*:\s*)(\S.*?)(\s*)$", line)
        if m and is_sensitive_name(m.group(2)) and not m.group(4).strip("'\"").startswith("os.environ/"):
            line = f"{m.group(1)}{m.group(2)}{m.group(3)}{REDACTED}{m.group(5)}"
            changed = True
        out.append(line)
    return "".join(out), changed


@router.get("/{gateway_id}/config")
def get_config(gateway_id: str, _=Depends(require_role(Role.VIEWER))) -> Dict[str, Any]:
    """Gateway config with literal secret values redacted (`redacted: true` when any were)."""
    result = _read_config(gateway_id)
    text, changed = _sanitize_config_yaml(str(result.get("config_yaml", "")))
    return {**result, "config_yaml": text, "redacted": changed}


def _read_config(gateway_id: str) -> Dict[str, Any]:
    inst = _get_instance_by_id(gateway_id)
    logger.info(
        "get_config: id=%s config_parameter_name=%r endpoint=%r",
        inst.id, inst.config_parameter_name, inst.endpoint,
    )

    # Local mode: read config from mounted file (no AWS calls)
    local_config_path = os.getenv("LITELLM_LOCAL_CONFIG_PATH", "")
    if os.getenv("LOCAL_MODE", "").lower() in ("true", "1", "yes") and local_config_path and os.path.isfile(local_config_path):
        with open(local_config_path, "r", encoding="utf-8") as f:
            return {"config_yaml": f.read(), "version": 0}

    # Primary path: read from SSM Parameter (production / Terraform-deployed gateways)
    if inst.config_parameter_name:
        try:
            ssm = aws_clients.client("ssm", _aws_region())
            resp = ssm.get_parameter(Name=inst.config_parameter_name)
            return {"config_yaml": resp["Parameter"]["Value"], "version": resp["Parameter"]["Version"]}
        except Exception:
            # Reason only, same discipline as _fetch_reason: a ParameterNotFound or
            # AccessDeniedException stringifies with the SSM parameter name and the
            # account id, and this route is Role.VIEWER.
            logger.exception("Failed to read LLM Gateway config from SSM")
            raise HTTPException(status_code=500, detail="Config read from SSM failed")

    # Fallback: read config directly from the running gateway (local dev / docker-compose)
    endpoint = inst.endpoint or os.getenv("LITELLM_GATEWAY_URL", "")
    master_key = os.getenv("LITELLM_MASTER_KEY", "")
    s3_bucket = os.getenv("LITELLM_CONFIG_S3_BUCKET", "")
    s3_prefix = os.getenv("LITELLM_CONFIG_S3_PREFIX", "litellm")
    logger.info("get_config fallback: endpoint=%r master_key_set=%s s3_bucket=%r", endpoint, bool(master_key), s3_bucket)

    # Try S3 first (most reliable for AWS deployments)
    if s3_bucket:
        try:
            s3 = aws_clients.client("s3", _aws_region())
            s3_key = f"{s3_prefix}/config-latest.yaml"
            logger.info("Reading config from S3: s3://%s/%s", s3_bucket, s3_key)
            resp = s3.get_object(Bucket=s3_bucket, Key=s3_key)
            config_yaml = resp["Body"].read().decode("utf-8")
            return {"config_yaml": config_yaml, "version": 0}
        except Exception as exc:
            logger.warning("S3 config read failed: %s", exc)

    # Fallback: read from LiteLLM admin API
    if endpoint:
        import json

        # Try multiple auth header styles and API paths (varies by LiteLLM version)
        last_exc: Optional[BaseException] = None

        config_attempts = [
            # LiteLLM main-latest: GET /config/yaml needs config_info body (unusual but how litellm works)
            {"method": "GET", "path": "/config/yaml", "data": b'{"config_info": true}', "content_type": "application/json"},
            # Some versions need it as a POST
            {"method": "POST", "path": "/config/yaml", "data": b'{"config_info": true}', "content_type": "application/json"},
            # Query param variant
            {"method": "GET", "path": "/config/yaml?config_info=true", "data": None, "content_type": None},
            # Older LiteLLM path
            {"method": "GET", "path": "/get/config/yaml", "data": None, "content_type": None},
        ]

        for attempt in config_attempts:
            try:
                url = f"{endpoint}{attempt['path']}"
                hdrs = {"Authorization": f"Bearer {master_key}"} if master_key else {}
                if attempt["content_type"]:
                    hdrs["Content-Type"] = attempt["content_type"]
                logger.info("Attempting config read: %s %s", attempt["method"], url)
                # max_bytes explicitly: this is one of the admin-API reads
                # _ADMIN_API_MAX_BYTES exists for, and it is the only one that stays
                # on _gateway_fetch rather than _gateway_json (the success log below
                # reports the body size, so it needs the response, not just the
                # body). Without this argument it silently kept safe_fetch's 5 MiB
                # default, which _gateway_fetch's truncation refusal turns into a 502
                # for every attempt - so the only admin read that has to opt into the
                # cap by hand was also the only one that could not exceed 5 MiB.
                resp = _gateway_fetch(
                    url,
                    method=attempt["method"],
                    headers=hdrs,
                    body=attempt["data"],
                    timeout=10,
                    max_bytes=_ADMIN_API_MAX_BYTES,
                )
                logger.info(
                    "Config read SUCCESS from %s %s (status=%s, len=%d)",
                    attempt["method"], url, resp.status, len(resp.body),
                )
                body = resp.json()
                config_data = body.get("config", body)
                if isinstance(config_data, dict):
                    try:
                        import yaml
                        config_yaml = yaml.dump(config_data, default_flow_style=False, sort_keys=False)
                    except ImportError:
                        config_yaml = json.dumps(config_data, indent=2)
                else:
                    config_yaml = str(config_data)
                return {"config_yaml": config_yaml, "version": 0}
            except Exception as exc:
                logger.warning(
                    "Config read attempt %s %s%s failed: %s",
                    attempt["method"], endpoint, attempt["path"], _fetch_log_detail(exc),
                )
                last_exc = exc
                continue

        raise HTTPException(
            status_code=502,
            detail=f"Config read from gateway failed after trying all paths: {_fetch_reason(last_exc)}",
        )

    raise HTTPException(status_code=404, detail="No config source available: no SSM parameter and no gateway endpoint")


@router.put("/{gateway_id}/config")
def update_config(gateway_id: str, req: ConfigUpdate, _=Depends(require_role(Role.OPERATOR))) -> Dict[str, Any]:
    """Write a new config.yaml to SSM and trigger an ECS service redeploy
    so the proxy picks it up. This keeps the container image immutable and
    every edit lands in CloudTrail.

    CLOSED: an arbitrary-YAML write plus forceNewDeployment is a protected production change
    with no approval, no validated config and no audit. It answers 503 before any SSM, S3,
    ECS or gateway call until a gated, validated config command exists. Config changes go
    through a reviewed template deploy (approval-gated) instead."""
    raise HTTPException(status_code=503, detail={
        "code": "approval_gate_not_configured", "action": "llm_gateway.config.update",
        "message": "Gateway config writes are unavailable here. Change config through a reviewed, approval-gated deploy.",
    })


# ---------------------------------------------------------------------------
# Models exposed by the gateway (from LiteLLM /v1/models)
# ---------------------------------------------------------------------------

@router.get("/{gateway_id}/models")
def list_models(gateway_id: str, _=Depends(require_role(Role.VIEWER))) -> List[Dict[str, Any]]:
    inst = _get_instance_by_id(gateway_id)
    if not inst.endpoint:
        return []

    master_key = _resolve_master_key(inst)
    try:
        payload = _gateway_json(
            f"{inst.endpoint}/v1/models",
            headers={"Authorization": f"Bearer {master_key}"} if master_key else {},
            timeout=8,
        )
        models = payload.get("data", [])
        # Fix owned_by — LiteLLM defaults to "openai" for all models
        for m in models:
            m["owned_by"] = _infer_model_owner(m.get("id", ""))
        # De-duplicate: the gateway config has both display aliases (e.g., "Claude Haiku 4.5")
        # and raw Bedrock model ID aliases (e.g., "us.anthropic.claude-haiku-4-5-20251001-v1:0")
        # for routing purposes. The UI should only show display aliases (human-readable names).
        models = _filter_display_models(models)
        return models
    except Exception as exc:
        logger.warning("Failed to fetch /v1/models: %s", _fetch_log_detail(exc))
        # Fallback: surface the configured list so the UI never shows empty
        return [{"id": m, "object": "model", "owned_by": _infer_model_owner(m)} for m in inst.enabled_models]


def _filter_display_models(models: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """De-duplicate raw Bedrock model IDs *only when* human-readable display
    aliases are also present.

    Some gateway configs register both a display alias (e.g., "Claude Haiku 4.5")
    and a raw Bedrock ID / cross-region inference profile
    (e.g., "us.anthropic.claude-haiku-4-5-20251001-v1:0") for the same model. In
    that case the UI should show only the display aliases.

    However, many configs use the inference-profile IDs *as* the model names and
    have no separate display aliases. Filtering those out would leave the UI
    empty, so if every model looks like a raw ID we keep them all.
    """
    import re

    # Raw Bedrock model IDs / cross-region inference profiles start with a
    # dot-separated provider prefix (us.anthropic.*, us.amazon.*, openai.*, ...).
    raw_id_pattern = re.compile(
        r"^(us\.|eu\.|apac\.|global\.|openai\.|anthropic\.|amazon\.|meta\.|mistral\.|cohere\.)"
    )

    display = [m for m in models if not raw_id_pattern.match(m.get("id", ""))]
    # Only drop the raw IDs when there are display aliases to fall back on.
    # Otherwise (raw-ID-only configs) return the full list so the UI isn't empty.
    return display if display else models


# ---------------------------------------------------------------------------
# Virtual keys (LiteLLM admin endpoint /key/generate)
# ---------------------------------------------------------------------------

@router.post("/{gateway_id}/virtual-keys")
def create_virtual_key(
    gateway_id: str,
    req: VirtualKeyCreate,
    request: Request,
    _=Depends(require_role(Role.OPERATOR)),
) -> Dict[str, Any]:
    # CLOSED: this minted an unbounded key with the master key and no approval. Keys are
    # issued only by POST /integrations/{id}/virtual-keys (bounded, gated, audited).
    raise HTTPException(status_code=503, detail={
        "code": "approval_gate_not_configured", "action": "llm_gateway.key.create.legacy",
        "message": "Use /llm-gateway/integrations/{integration_id}/virtual-keys: keys are bounded and approval-gated.",
    })


_KEY_VALUE_FIELDS = ("key", "api_key", "master_key", "token")


def _sanitize_key_record(item: Any) -> Dict[str, Any]:
    """VIEWER-safe key metadata: no key material, hashed token reduced to a suffix."""
    if not isinstance(item, dict):
        return {}
    out = {k: v for k, v in item.items() if k not in _KEY_VALUE_FIELDS}
    token = item.get("token")
    if isinstance(token, str) and token:
        out["token_suffix"] = token[-6:]
    red, _ = redact_secret_values(out)
    return red


@router.get("/{gateway_id}/virtual-keys")
def list_virtual_keys(gateway_id: str, _=Depends(require_role(Role.VIEWER))) -> List[Dict[str, Any]]:
    return [_sanitize_key_record(i) for i in _list_virtual_keys_raw(gateway_id)]


def _list_virtual_keys_raw(gateway_id: str) -> List[Dict[str, Any]]:
    inst = _get_instance_by_id(gateway_id)
    if not inst.endpoint:
        return []

    master_key = _resolve_master_key(inst)
    try:
        # Try /key/list first, then /key/info
        for path in ["/key/list", "/key/info"]:
            try:
                payload = _gateway_json(
                    f"{inst.endpoint}{path}",
                    headers={"Authorization": f"Bearer {master_key}"},
                    timeout=10,
                )

                # Normalize response to list
                if isinstance(payload, dict):
                    items = payload.get("keys", payload.get("data", []))
                elif isinstance(payload, list):
                    items = payload
                else:
                    continue

                # If items are already dicts with key_alias, return directly
                if items and isinstance(items[0], dict):
                    return items

                # Items are key hash strings — fetch full info for each
                result = []
                for key_hash in items:
                    if not isinstance(key_hash, str) or not key_hash:
                        continue
                    try:
                        key_info = _gateway_json(
                            f"{inst.endpoint}/key/info?key={key_hash}",
                            headers={"Authorization": f"Bearer {master_key}"},
                            timeout=5,
                        )
                        if isinstance(key_info, dict):
                            # /key/info returns {"info": {...}, "key": "..."} or just the object
                            info = key_info.get("info", key_info)
                            result.append(info)
                        elif isinstance(key_info, list) and key_info:
                            result.append(key_info[0] if isinstance(key_info[0], dict) else {"token": key_hash})
                    except Exception:
                        result.append({"token": key_hash, "key_alias": key_hash[:12] + "..."})
                return result
            except Exception as exc:
                logger.warning("Key list path %s failed: %s", path, _fetch_log_detail(exc))
                continue
        return []
    except Exception as exc:
        logger.warning("Falling back to empty key list: %s", _fetch_log_detail(exc))
        return []


def _infer_model_owner(model_name: str) -> str:
    """Map a model display name to its provider for the owned_by field."""
    name_lower = model_name.lower()
    if "claude" in name_lower or "anthropic" in name_lower:
        return "anthropic"
    if "gpt" in name_lower or "openai" in name_lower:
        return "openai"
    if "nova" in name_lower or "amazon" in name_lower or "titan" in name_lower:
        return "amazon"
    if "mistral" in name_lower:
        return "mistral"
    if "llama" in name_lower or "meta" in name_lower:
        return "meta"
    if "cohere" in name_lower or "command" in name_lower:
        return "cohere"
    return "bedrock"


def _resolve_master_key(inst: GatewayInstance) -> str:
    """Fetch the gateway master key from Secrets Manager — never echo it back.

    Resolution order:
      1. The instance's own master_key_secret_arn (from the deployment record's
         DDB outputs) — this is the authoritative per-gateway source and works
         for any dynamically-deployed gateway without static wiring.
      2. LLM_GATEWAY_MASTER_KEY_SECRET_ARN env var (static override).
      3. Plaintext env vars (LLM_GATEWAY_MASTER_KEY / LITELLM_MASTER_KEY) —
         local dev / docker-compose.
    """
    secret_arn = (
        getattr(inst, "master_key_secret_arn", None)
        or os.getenv("LLM_GATEWAY_MASTER_KEY_SECRET_ARN", "")
    )
    if not secret_arn:
        # Check multiple env var names (deployment configs vary)
        return (
            os.getenv("LLM_GATEWAY_MASTER_KEY", "")
            or os.getenv("LITELLM_MASTER_KEY", "")
        )

    try:
        import json as _json

        sm = aws_clients.client("secretsmanager", _aws_region())
        secret_str = sm.get_secret_value(SecretId=secret_arn)["SecretString"]
        try:
            data = _json.loads(secret_str)
        except (ValueError, TypeError):
            # Secret stored as a plaintext key string, not JSON.
            return secret_str
        return data.get("master_key") or data.get("api_key") or ""
    except Exception as exc:
        logger.warning("Failed to resolve master key from secret %s: %s", secret_arn, exc)
        return ""


# ---------------------------------------------------------------------------
# Spend (LiteLLM /spend/keys + /spend/users), or empty when not deployed
# ---------------------------------------------------------------------------

@router.get("/{gateway_id}/spend")
def get_spend(
    gateway_id: str,
    days: int = Query(default=30, ge=1, le=90),
    _=Depends(require_role(Role.VIEWER)),
) -> Dict[str, Any]:
    inst = _get_instance_by_id(gateway_id)
    if not inst.endpoint:
        return {"days": days, "total_usd": 0.0, "by_key": [], "by_model": []}

    master_key = _resolve_master_key(inst)
    try:
        start = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
        end = datetime.utcnow().strftime("%Y-%m-%d")

        # Fetch overall spend from /spend/logs (daily aggregation)
        spend_paths = [
            f"/global/spend/report?start_date={start}&end_date={end}",
            f"/spend/logs?start_date={start}&end_date={end}",
            "/global/spend",
        ]
        total = 0.0
        by_key: List[Dict[str, Any]] = []
        by_model: List[Dict[str, Any]] = []

        for path in spend_paths:
            try:
                url = f"{inst.endpoint}{path}"
                logger.info("Attempting spend fetch: %s", url)
                payload = _gateway_json(
                    url, headers={"Authorization": f"Bearer {master_key}"}, timeout=10
                )
                logger.info("Spend fetch succeeded from %s", path)

                # Normalize response
                if isinstance(payload, dict) and "data" in payload:
                    payload = payload["data"]
                if isinstance(payload, list):
                    skip_fields = {"users", "models", "model", "spend", "startTime", "endTime", "call_type", "None"}
                    key_spend: Dict[str, float] = {}
                    for entry in payload:
                        if not isinstance(entry, dict):
                            continue
                        total += float(entry.get("spend", 0) or 0)
                        for k, v in entry.items():
                            if k in skip_fields:
                                continue
                            if isinstance(v, (int, float)) and v > 0:
                                key_spend[k] = key_spend.get(k, 0) + v
                    by_key = [{"api_key": k, "spend": s} for k, s in sorted(key_spend.items(), key=lambda x: -x[1])]
                elif isinstance(payload, dict):
                    total = float(payload.get("total_spend", 0.0))
                    by_key = payload.get("spend_per_key", [])
                    by_model = payload.get("spend_per_model", [])
                break  # success, stop trying paths
            except Exception as path_exc:
                logger.warning("Spend path %s failed: %s", path, _fetch_log_detail(path_exc))
                continue

        # Fetch model-level spend separately (different endpoint)
        if not by_model:
            model_paths = [
                f"/global/spend/models?start_date={start}&end_date={end}",
                f"/spend/logs?start_date={start}&end_date={end}&group_by=model",
            ]
            for mpath in model_paths:
                try:
                    mpayload = _gateway_json(
                        f"{inst.endpoint}{mpath}",
                        headers={"Authorization": f"Bearer {master_key}"},
                        timeout=10,
                    )
                    if isinstance(mpayload, list):
                        model_spend_map: Dict[str, float] = {}
                        for entry in mpayload:
                            if isinstance(entry, dict):
                                m = entry.get("model", entry.get("models", ""))
                                if isinstance(m, list):
                                    m = m[0] if m else ""
                                s = float(entry.get("spend", entry.get("total_spend", 0)) or 0)
                                if m and s > 0:
                                    model_spend_map[m] = model_spend_map.get(m, 0) + s
                        by_model = [{"model": m, "spend": s} for m, s in sorted(model_spend_map.items(), key=lambda x: -x[1])]
                    if by_model:
                        break
                except Exception:
                    continue

        # Resolve key hashes to human-readable names
        if by_key:
            for entry in by_key:
                key_hash = entry.get("api_key", "")
                if key_hash and len(key_hash) > 20 and key_hash != "litellm_proxy_master_key":
                    try:
                        key_info = _gateway_json(
                            f"{inst.endpoint}/key/info?key={key_hash}",
                            headers={"Authorization": f"Bearer {master_key}"},
                            timeout=5,
                        )
                        info = key_info.get("info", key_info) if isinstance(key_info, dict) else {}
                        alias = info.get("key_alias") or info.get("key_name", "")
                        if alias:
                            entry["key_alias"] = alias
                    except Exception:
                        pass
                elif key_hash == "litellm_proxy_master_key":
                    entry["key_alias"] = "Master Key"

        return {"days": days, "total_usd": total, "by_key": by_key, "by_model": by_model}
    except Exception as exc:
        logger.warning("Spend fetch failed, returning zeros: %s", _fetch_log_detail(exc))
        return {"days": days, "total_usd": 0.0, "by_key": [], "by_model": []}


# ---------------------------------------------------------------------------
# Audit — pulls from CloudWatch Logs (AWS) or LiteLLM spend/logs API (local)
# ---------------------------------------------------------------------------

@router.get("/{gateway_id}/audit")
def get_audit(
    gateway_id: str,
    hours: int = Query(default=24, ge=1, le=168),
    limit: int = Query(default=100, ge=1, le=500),
    _=Depends(require_role(Role.VIEWER)),
) -> Dict[str, Any]:
    """Fetch request-level audit data.

    Two modes:
      1. CloudWatch Logs Insights — used when audit_log_group is configured
         (AWS deployments provisioned via Terraform).
      2. LiteLLM API fallback — queries /spend/logs for request-level records
         stored in the gateway's Postgres DB. Works for docker-compose / local
         dev and as a resilient fallback when CloudWatch isn't available.

    Returns a structured response with source indicator so the UI can adapt.
    """
    inst = _get_instance_by_id(gateway_id)

    # ---- Mode 1: CloudWatch Logs Insights (AWS deployments) ----
    if inst.audit_log_group:
        try:
            logs = aws_clients.client("logs", _aws_region())
            now = datetime.now(timezone.utc)
            start = now - timedelta(hours=hours)

            q = logs.start_query(
                logGroupName=inst.audit_log_group,
                startTime=int(start.timestamp()),
                endTime=int(now.timestamp()),
                queryString=(
                    "fields @timestamp, @message "
                    "| filter @message like /\\\"request_id\\\"/ "
                    f"| sort @timestamp desc | limit {limit}"
                ),
            )
            qid = q["queryId"]
            for _ in range(20):
                time.sleep(0.5)
                result = logs.get_query_results(queryId=qid)
                if result.get("status") == "Complete":
                    break
            rows: List[Dict[str, Any]] = []
            for row in result.get("results", []):
                entry = {f["field"]: f["value"] for f in row if not f["field"].startswith("@ptr")}
                rows.append(entry)
            return {"source": "cloudwatch", "log_group": inst.audit_log_group, "rows": rows}
        except Exception as exc:
            logger.warning("CloudWatch audit fetch failed, trying LiteLLM fallback: %s", exc)
            # Fall through to Mode 2

    # ---- Mode 2: LiteLLM API fallback (local dev / docker-compose / resilience) ----
    endpoint = inst.endpoint or os.getenv("LITELLM_GATEWAY_URL", "")
    if not endpoint:
        return {"source": "none", "log_group": None, "rows": []}

    master_key = _resolve_master_key(inst)
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=hours)
    start_date = start.strftime("%Y-%m-%d %H:%M:%S")
    end_date = now.strftime("%Y-%m-%d %H:%M:%S")

    # Try multiple LiteLLM endpoints for request-level logs
    audit_paths = [
        f"/spend/logs?start_date={start_date}&end_date={end_date}",
        f"/global/spend/logs?start_date={start_date}&end_date={end_date}",
        "/spend/logs",
    ]

    for path in audit_paths:
        try:
            url = f"{endpoint}{path}"
            logger.info("Attempting audit fetch from LiteLLM API: %s", url)
            payload = _gateway_json(
                url,
                headers={"Authorization": f"Bearer {master_key}"} if master_key else {},
                timeout=15,
            )

            # Normalize response — LiteLLM returns a list of spend log entries
            entries = payload if isinstance(payload, list) else payload.get("data", [])

            # Transform to structured audit rows
            rows = []
            for entry in entries[:limit]:
                if not isinstance(entry, dict):
                    continue
                row: Dict[str, Any] = {
                    "request_id": entry.get("request_id", ""),
                    "timestamp": entry.get("startTime") or entry.get("start_time") or entry.get("created_at", ""),
                    "model": entry.get("model", ""),
                    "api_key": entry.get("api_key", ""),
                    "key_alias": entry.get("key_alias") or entry.get("key_name", ""),
                    "status": _audit_status(entry),
                    "tokens": {
                        "prompt": entry.get("prompt_tokens") or entry.get("input_tokens", 0),
                        "completion": entry.get("completion_tokens") or entry.get("output_tokens", 0),
                        "total": entry.get("total_tokens", 0),
                    },
                    "spend_usd": float(entry.get("spend", 0) or 0),
                    "end_user": entry.get("end_user") or entry.get("user", ""),
                    "team_id": entry.get("team_id", ""),
                    "cache_hit": entry.get("cache_hit") or entry.get("cache_key") is not None,
                }
                # Include response time if available
                start_time = entry.get("startTime") or entry.get("start_time", "")
                end_time = entry.get("endTime") or entry.get("end_time", "")
                if start_time and end_time:
                    try:
                        from datetime import datetime as _dt
                        # Try ISO format parsing (stdlib, no dateutil dependency)
                        st = _dt.fromisoformat(str(start_time).replace("Z", "+00:00"))
                        et = _dt.fromisoformat(str(end_time).replace("Z", "+00:00"))
                        row["duration_ms"] = int((et - st).total_seconds() * 1000)
                    except Exception:
                        pass
                rows.append(row)

            # Sort by timestamp descending
            rows.sort(key=lambda r: r.get("timestamp", ""), reverse=True)
            return {"source": "litellm_api", "log_group": None, "rows": rows}
        except Exception as exc:
            logger.warning("Audit path %s failed: %s", path, _fetch_log_detail(exc))
            continue

    return {"source": "none", "log_group": None, "rows": []}


def _audit_status(entry: Dict[str, Any]) -> str:
    """Derive a human-friendly status from a spend log entry."""
    if entry.get("error"):
        return "error"
    if entry.get("status") and str(entry["status"]).lower() in ("success", "200"):
        return "success"
    if entry.get("completion_tokens") or entry.get("output_tokens"):
        return "success"
    if entry.get("status"):
        return str(entry["status"]).lower()
    return "unknown"


# ---------------------------------------------------------------------------
# Playground — proxies chat completions through the backend so the browser
# doesn't need direct access to the internal ALB.
# ---------------------------------------------------------------------------

class PlaygroundRequest(BaseModel):
    model: str
    messages: List[Dict[str, str]]
    max_tokens: int = 600
    # Required in practice: the playground never falls back to the gateway master key.
    virtual_key: Optional[str] = None


@router.post("/{gateway_id}/playground")
def playground(
    gateway_id: str,
    req: PlaygroundRequest,
    request: Request,
    _=Depends(require_role(Role.OPERATOR)),
) -> Dict[str, Any]:
    """Proxy a chat completion request to the LiteLLM gateway.

    The browser can't reach the internal ALB directly, so this endpoint relays the
    request with the caller's own scoped virtual key. An omitted key is rejected; it is
    NEVER replaced by the gateway master key, which would bypass the key's model
    allowlist, budget and expiry.

    ATTRIBUTES THE SPEND TO THE PERSON WHO ASKED FOR IT. Every request through this
    proxy reaches Bedrock as the gateway's own ECS task role, so the invocation log
    sees one shared workload identity no matter who was typing -- measured on the
    reference account 2026-11-23, that single role accounted for 58 of ~90 logged
    Bedrock calls. No amount of caller-attribution work on the Bedrock side can split
    that back out, because the information is gone before the call is made.

    LiteLLM already records per-end-user spend and `GET /{gateway_id}/audit` already
    reads it (`entry.get("end_user") or entry.get("user")`). The field was simply never
    populated on the way in, so that column read empty. Sending `user` is the
    OpenAI-compatible spelling, which LiteLLM maps to `end_user` in its spend log.
    """
    auth_key = (req.virtual_key or "").strip()
    if not auth_key:
        raise HTTPException(status_code=400, detail="A scoped virtual key is required; the master key is never used")
    actor = authenticated_principal(request)
    if not actor:
        raise HTTPException(status_code=401, detail="Verified identity required")
    inst = _get_instance_by_id(gateway_id)
    endpoint = inst.endpoint or os.getenv("LITELLM_GATEWAY_URL", "")
    if not endpoint:
        raise HTTPException(status_code=503, detail="Gateway endpoint unavailable")

    try:
        import json

        # The VERIFIED token's identity, never the x-user-email header: in production
        # that header is ignored for authorization, so trusting it for attribution would
        # let a caller charge their spend to someone else by setting a string.
        # None when unauthenticated, and the key is OMITTED rather than sent empty -- an
        # empty `user` would create a nameless end-user bucket in LiteLLM's spend log that
        # looks like a real one.
        body: Dict[str, Any] = {
            "model": req.model,
            "messages": req.messages,
            "max_tokens": req.max_tokens,
        }
        if actor:
            body["user"] = actor
        payload = json.dumps(body)

        # require_ok=False: a non-2xx body is the useful part here. LiteLLM explains
        # a bad model id or an exhausted budget in it, and the UI shows that text.
        # That is the gateway's own content, not the target address `urlopen` used
        # to leak, so relaying it is unchanged.
        #
        # A body over the cap is refused by _gateway_fetch, which raises
        # response_too_large rather than handing back JSON that lost its tail. This
        # relay was always one buffered read, so nothing here streams.
        resp = _gateway_fetch(
            f"{endpoint}/v1/chat/completions",
            method="POST",
            body=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {auth_key}",
            },
            timeout=60,
            require_ok=False,
        )
        if not (200 <= resp.status < 300):
            raise HTTPException(
                status_code=502,
                detail=f"Gateway request failed: {_upstream_error_text(resp)}",
            )
        return resp.json()
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Playground request failed: %s", _fetch_log_detail(exc))
        raise HTTPException(status_code=502, detail=f"Gateway request failed: {_fetch_reason(exc)}")


# ===========================================================================
# Registry-bound gateway API (Secure T03/T05/T06)
#
# `/integrations/{integration_id}/...` resolves ONE verified registry binding and talks
# only to that binding's endpoint with that binding's own master-key secret. Reads return
# SourceResult (a failed read is `unavailable`, never "no keys" / "no models" / $0). Key
# create, revoke and rotate are protected commands: verified actor -> approval gate
# (`secure.commands`) -> single-use executor. The legacy `/{gateway_id}/...` routes above
# are kept for existing callers; the CK gateway screens use only these.
# ===========================================================================

from dataclasses import dataclass  # noqa: E402
from typing import Callable  # noqa: E402

from fastapi import Header  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

from secure import audit, policy_gate  # noqa: E402
from secure import commands  # noqa: E402
from secure import gateway as gw  # noqa: E402
from secure.access import same_principal  # noqa: E402
from secure.clients import VendorFailure  # noqa: E402
from secure.contracts import IntegrationBinding, SourceMeta, empty, live, not_configured, partial, unavailable  # noqa: E402
from secure.registry import BindingInvalid, BindingNotFound, RegistryError, StoreNotConfigured  # noqa: E402
from secure.telemetry import correlate_usage  # noqa: E402

KEY_CREATE_ACTION = "llm_gateway_key:create"
KEY_REVOKE_ACTION = "llm_gateway_key:revoke"
KEY_ROTATE_ACTION = "llm_gateway_key:rotate"
#: Coding-pilot session keys: the same executors under a server-only kind (secure.policy_gate).
CODING_KEY_CREATE_ACTION = f"{policy_gate.CODING_KEY_KIND}:create"
CODING_KEY_REVOKE_ACTION = f"{policy_gate.CODING_KEY_KIND}:revoke"
CODING_ALIAS_PREFIX = "ck-coding-"
_CODING_ALIAS = re.compile(rf"{CODING_ALIAS_PREFIX}[0-9a-f]{{40}}")
#: Not a secret: a marker that only the requester's own (re)submission supplies, so a key
#: minted after approval is shown once to the person who asked for it, never to the
#: approver whose vote triggered the dispatch.
KEY_RECIPIENT = "key_recipient_session"


@dataclass
class GatewayRuntime:
    """Factories for one request. Tests replace `_runtime`; production builds AWS clients."""

    admin: Callable[[IntegrationBinding], "gw.GatewayAdmin"]
    litellm: Callable[[IntegrationBinding], Any]
    langfuse: Callable[[IntegrationBinding], Any]
    ssm: Callable[[str], Any]
    bedrock: Callable[[str], Any]
    now: Callable[[], datetime]


def _default_runtime() -> GatewayRuntime:
    from secure.clients import AwsSecretResolver
    from secure.clients.langfuse import LangfuseClient
    from secure.clients.litellm import LiteLLMClient

    resolver = AwsSecretResolver()
    return GatewayRuntime(
        admin=lambda b: gw.GatewayAdmin(b, resolve_secret=resolver),
        litellm=lambda b: LiteLLMClient(b, resolve_secret=resolver),
        langfuse=lambda b: LangfuseClient(b, resolve_secret=resolver),
        ssm=lambda region: aws_clients.client("ssm", region),
        bedrock=lambda region: aws_clients.client("bedrock", region),
        now=lambda: datetime.now(timezone.utc),
    )


_runtime: Callable[[], GatewayRuntime] = _default_runtime


def _registry():
    from api.routes.secure_integrations import get_registry

    return get_registry()


def _read_binding(integration_id: str, rt: GatewayRuntime):
    """(binding, None) or (None, SourceResult explaining why not). For read routes."""
    meta = SourceMeta(system="ck-integration-registry", region=_aws_region(), fetched_at=rt.now(), complete=True)
    try:
        return _registry().get_binding(integration_id), None
    except BindingNotFound:
        raise HTTPException(status_code=404, detail="integration_not_found")
    except StoreNotConfigured:
        return None, not_configured(meta, "table_not_configured")
    except BindingInvalid:
        return None, unavailable(meta, "binding_invalid")
    except RegistryError as exc:
        return None, unavailable(meta, exc.code)


def _write_binding(integration_id: str) -> IntegrationBinding:
    try:
        return _registry().get_binding(integration_id)
    except BindingNotFound:
        raise HTTPException(status_code=404, detail="integration_not_found")
    except BindingInvalid:
        raise HTTPException(status_code=422, detail="binding_invalid")
    except RegistryError as exc:
        raise HTTPException(status_code=503, detail=exc.code)


def _meta(binding: IntegrationBinding, rt: GatewayRuntime, system: str = "litellm", **kw: Any) -> SourceMeta:
    return SourceMeta(system=system, gateway_id=binding.gateway_id, region=binding.region, fetched_at=rt.now(), complete=True, **kw)


# --------------------------------------------------------------------------- reads


@router.get("/integrations/{integration_id}/virtual-keys")
def list_binding_keys(
    integration_id: str,
    request: Request,
    cursor: Optional[str] = Query(default=None, max_length=8),
    role: Role = Depends(require_role(Role.VIEWER)),
) -> Any:
    """SourceResult[list[KeyView]]. VIEWER sees alias, masked suffix, bounds and state only."""
    rt = _runtime()
    binding, failed = _read_binding(integration_id, rt)
    if failed:
        return failed
    res = rt.admin(binding).list_keys(cursor)
    if res.data is None:
        return res
    now = rt.now()
    privileged = role >= Role.OPERATOR
    views = [gw.view_of(r, now=now, key_id=r.get("token"), privileged=privileged) for r in res.data]
    return res.model_copy(update={"data": views})


@router.get("/integrations/{integration_id}/models")
def list_binding_models(integration_id: str, _=Depends(require_role(Role.VIEWER))) -> Any:
    """SourceResult[list[ModelStatus]]: configured (SSM config), served (/v1/models) and
    Bedrock access (read-only availability; an agreement is never accepted here)."""
    rt = _runtime()
    binding, failed = _read_binding(integration_id, rt)
    if failed:
        return failed
    try:
        config, _version = gw.read_config(binding, rt.ssm)
    except VendorFailure as exc:
        return unavailable(_meta(binding, rt, "ssm"), exc.code)
    served = rt.litellm(binding).list_models()
    served_ids = set(served.data) if served.data is not None else None
    configured = {m["model_name"]: (m.get("litellm_params") or {}).get("model") for m in config.get("model_list") or []
                  if isinstance(m, dict) and isinstance(m.get("model_name"), str)}
    names = sorted(set(configured) | (served_ids or set()))[:50]  # ponytail: one availability call per model, bounded
    bedrock = rt.bedrock(binding.region)
    rows = []
    for name in names:
        fm = gw.foundation_model_id(configured.get(name) or "")
        access, reason = gw.bedrock_access(bedrock, fm) if fm else ("unverified", "not_a_bedrock_model")
        is_served = None if served_ids is None else name in served_ids
        rows.append(gw.ModelStatus(
            model=name, configured=name in configured, served=is_served, bedrock_model_id=fm,
            access=access, access_reason=reason, state=gw.model_state(name in configured, is_served, access),
        ))
    meta = _meta(binding, rt, last_success_at=rt.now())
    if served_ids is None:
        return partial(rows, meta, f"served_models_{served.source.reason or 'unavailable'}"[:80])
    if not rows:
        return empty(rows, meta)
    return live(rows, meta)


@router.get("/integrations/{integration_id}/usage")
def get_binding_usage(
    integration_id: str,
    days: int = Query(default=7, ge=1, le=30),
    _=Depends(require_role(Role.VIEWER)),
) -> Any:
    """SourceResult[UsageSummary]: LiteLLM owns usage/spend, Langfuse only trace coverage."""
    rt = _runtime()
    binding, failed = _read_binding(integration_id, rt)
    if failed:
        return failed
    start, end = gw.window(days, rt.now())
    lite = rt.litellm(binding).list_usage(start, end)
    lf = rt.langfuse(binding).list_observations(start, end) if binding.langfuse_endpoint else None
    return correlate_usage(lite, lf, now=rt.now())


@router.get("/integrations/{integration_id}/telemetry")
def get_binding_telemetry(integration_id: str, _=Depends(require_role(Role.VIEWER))) -> Any:
    """SourceResult: what the stored config declares for callbacks/redaction, plus rollout.

    `desired_revision` is the SSM parameter version read now; `observed_revision` is what
    the registry last reconciled from the running ECS deployment. Declared is not
    delivered: tracing stays unverified until the end-to-end canary."""
    rt = _runtime()
    binding, failed = _read_binding(integration_id, rt)
    if failed:
        return failed
    try:
        config, version = gw.read_config(binding, rt.ssm)
    except VendorFailure as exc:
        return unavailable(_meta(binding, rt, "ssm"), exc.code)
    posture = gw.posture_of(config, version)
    observed = binding.observed_revision
    data = {
        **posture.model_dump(),
        "desired_revision": version,
        "observed_revision": observed,
        "rollout_state": "unknown" if version is None or observed is None else ("in_sync" if version == observed else "pending"),
        "langfuse_project_id": binding.langfuse_project_id,
        "tracing": "unverified",
    }
    return live(data, _meta(binding, rt, "ssm", project_id=binding.langfuse_project_id, last_success_at=rt.now()))


# --------------------------------------------------------------------------- key commands


class BindingKeyCreate(gw.KeySpec):
    """Body for key creation. extra=forbid: team_id, metadata, guardrails, key... are refused."""


def _gate(e: "commands.CommandError") -> HTTPException:
    return HTTPException(status_code=e.status_code, detail=e.to_detail())


def _require_key(header: Optional[str]) -> str:
    key = (header or "").strip()
    if not key:
        raise HTTPException(status_code=400, detail="Idempotency-Key header is required for key commands")
    return key


def _pending(intent: "commands.CommandIntent") -> JSONResponse:
    write_only = commands.write_only_fields(intent.row)
    return JSONResponse(status_code=202, content={
        "status": "pending_approval" if intent.status == commands.PENDING else "awaiting_write_only_inputs",
        "approval_request_id": intent.intent_id, "action": intent.action, "target": intent.target,
        "required_role": intent.required_role, "quorum": intent.quorum, "expires_at": intent.expires_at,
        "policy_id": intent.policy_id, "policy_name": intent.row.get("policy_name", ""), "governed": intent.governed,
        "write_only_fields": write_only, "idempotency_key": intent.idempotency_key if write_only else None,
        "message": "Approval required before this key operation runs. No key has been issued or changed."
        + (" After approval, resubmit the same request with this Idempotency-Key to receive the key." if write_only else ""),
    })


def _run(intent: "commands.CommandIntent", transient: Optional[Dict[str, Any]] = None) -> Any:
    if intent.status == commands.PENDING:
        return _pending(intent)
    if intent.status == commands.APPROVED and intent.execution_state == commands.EXEC_NONE:
        try:
            result = commands.dispatch(intent.intent_id, transient=transient)
        except commands.CommandError as e:
            raise _gate(e)
        except commands.DefinitiveFailure as e:
            raise HTTPException(status_code=e.status_code, detail={
                "code": e.result.get("code") or str(e)[:80], "message": str(e), "approval_request_id": intent.intent_id,
                "audit": e.result.get("audit"), "written": False})
        except HTTPException:
            raise
        except RotationIncomplete as e:
            raise HTTPException(status_code=502, detail={
                "code": "rotation_incomplete", "approval_request_id": intent.intent_id, "ledger": e.result,
                "message": _rotation_message(e.result)})
        except Exception:
            # The executor's outcome is recorded as `unknown`; it is never retried blindly.
            raise HTTPException(status_code=502, detail={"code": "outcome_unknown", "approval_request_id": intent.intent_id,
                                                         "message": "The gateway call did not confirm; reconcile before retrying."})
        return {k: v for k, v in result.items() if k != "_key"} | ({"key": result["_key"], "show_once": True} if "_key" in result else {})
    if intent.execution_state == commands.EXEC_SUCCEEDED:
        # Replay of a finished command. The plaintext key was shown once and is not kept.
        return {"status": "already_executed", "approval_request_id": intent.intent_id,
                "result": dict(intent.row.get("execution_result") or {})}
    raise HTTPException(status_code=409, detail={
        "code": "intent_not_executable", "approval_request_id": intent.intent_id,
        "message": f"approval request is {intent.status} with execution {intent.execution_state}",
    })


def _key_fingerprint(info: Dict[str, Any]) -> Dict[str, Any]:
    """Approval-relevant key state. Spend is excluded: it moves on every request."""
    md = gw.metadata_of(info)
    return {k: info.get(k) for k in ("key_alias", "models", "max_budget", "budget_duration", "rpm_limit", "tpm_limit",
                                       "expires", "blocked", "status")} | {
        "owner": md.get(gw.CK_OWNER), "integration": md.get(gw.CK_INTEGRATION)}


def _create_revision(payload: Dict[str, Any]) -> str:
    b = _write_binding(payload["integration_id"])
    revision = {"binding_version": b.binding_version, "spec": payload["spec"], "owner": payload["owner"]}
    if "protected_admission" in payload:
        revision["protected_admission"] = payload["protected_admission"]
    return commands.revision_of(revision)


def _key_revision(payload: Dict[str, Any]) -> str:
    b = _write_binding(payload["integration_id"])
    info = _runtime().admin(b).key_info(payload["key_id"])
    if info is None:
        raise commands.RevisionMismatch("the key no longer exists")
    return commands.revision_of({"binding_version": b.binding_version, "key_id": payload["key_id"], "key": _key_fingerprint(info)})


# --------------------------------------------------------------------------- strict audit
#
# Every key command is durably audited (secure.audit.append_strict): REQUESTED after the
# intent is stored (unauditable -> intent withdrawn, 503, nothing issued), STARTED before
# the first LiteLLM call (unauditable -> definite failure, nothing written), then
# SUCCEEDED / FAILED / UNKNOWN. A final event that cannot be made durable cannot undo the
# gateway write, so it is reported as `audit: incomplete`, never by repeating the command.
# Context carries ids and reason codes only: never a key, endpoint, ARN or vendor text.

KEY_AUDIT_SOURCE = "ck-llm-gateway"
KEY_REQUESTED = "secure.gateway.key.requested"
KEY_STARTED = "secure.gateway.key.started"
KEY_SUCCEEDED = "secure.gateway.key.succeeded"
KEY_FAILED = "secure.gateway.key.failed"
KEY_UNKNOWN = "secure.gateway.key.unknown"


def _key_audit(event: str, *, actor: str, intent_id: str, action: str, target: str, details: Dict[str, Any]) -> None:
    from models.govern_audit import AuditCategory

    # Key commands are production configuration changes: is_test is False and immutable.
    audit.append_strict(audit.command_event(event, source=KEY_AUDIT_SOURCE, category=AuditCategory.CONFIG, actor=actor,
                                            intent_id=intent_id, action=action, target=target, details=details),
                        created_by=actor or "unknown")


def _final(event: str, lease: "commands.ExecutionLease", details: Dict[str, Any]) -> str:
    try:
        _key_audit(event, actor=lease.requested_by, intent_id=lease.intent_id, action=lease.action,
                   target=lease.target, details=details)
        return "recorded"
    except audit.AuditUnavailable:
        logger.error("final key audit %s for %s was not durable", event, lease.intent_id)
        return "incomplete"


def _audited(execute: Callable[["commands.ExecutionLease"], Dict[str, Any]]):
    def run(lease: "commands.ExecutionLease") -> Dict[str, Any]:
        try:
            _key_audit(KEY_STARTED, actor=lease.requested_by, intent_id=lease.intent_id, action=lease.action,
                       target=lease.target, details={"revision": lease.revision, "lease_id": lease.lease_id})
        except audit.AuditUnavailable as exc:
            raise commands.DefinitiveFailure("audit_unavailable", {"code": "audit_unavailable", "reason": exc.code}, 503) from None
        try:
            result = execute(lease)
        except commands.DefinitiveFailure as exc:
            exc.result["audit"] = _final(KEY_FAILED, lease, {"outcome": "no_write", "code": str(exc)[:80]})
            raise
        except BaseException as exc:
            ledger = {k: v for k, v in (getattr(exc, "result", None) or {}).items() if k != "_key"}
            _final(KEY_UNKNOWN, lease, {"outcome": "unknown", "code": type(exc).__name__, **ledger})
            raise
        safe = {k: v for k, v in result.items() if k in ("status", "key_id", "old_key_id", "old_key_revoked")}
        result["audit"] = _final(KEY_SUCCEEDED, lease, {"outcome": "succeeded", **safe})
        return result

    return run


def _definitive(exc: VendorFailure) -> bool:
    """A 4xx (other than 408/429) is LiteLLM refusing: nothing was written."""
    return exc.status is not None and 400 <= exc.status < 500 and exc.status not in (408, 429)


def _key_bounds(spec_fields: dict[str, Any]) -> gw.KeySpec:
    try:
        return gw.KeySpec(**spec_fields)
    except Exception:
        raise commands.DefinitiveFailure("key bounds no longer valid", {"code": "bounds_invalid"}, 409) from None


def _require_served_models(rt: GatewayRuntime, binding: IntegrationBinding, spec: gw.KeySpec) -> None:
    """Refuse issuance if a requested model was withdrawn while the request waited."""
    served = rt.litellm(binding).list_models()
    if served.data is None:
        raise commands.DefinitiveFailure("served models unavailable", {"code": "models_unavailable"}, 503)
    if set(spec.models) - set(served.data):
        raise commands.DefinitiveFailure("a requested model is no longer served", {"code": "model_not_served"}, 409)


def _revalidate(rt: GatewayRuntime, binding: IntegrationBinding, spec_fields: dict[str, Any]) -> gw.KeySpec:
    spec = _key_bounds(spec_fields)
    _require_served_models(rt, binding, spec)
    return spec


def _execute_create(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    p = lease.payload
    rt = _runtime()
    binding = _write_binding(p["integration_id"])
    spec = _revalidate(rt, binding, p["spec"])
    return _generate_key(rt, binding, spec, p["owner"])


def _generate_key(rt: GatewayRuntime, binding: IntegrationBinding, spec: gw.KeySpec, owner: str,
                  protected_coding: tuple[str, int] | None = None) -> dict[str, Any]:
    params = {"protected_coding_session": protected_coding[0]} if protected_coding else {}
    try:
        out = rt.admin(binding).generate(spec, owner=owner, **params)
    except VendorFailure as exc:
        if _definitive(exc):
            raise commands.DefinitiveFailure(f"LiteLLM refused the key: {exc.code}", status_code=502)
        raise
    view = gw.view_of({**out, "key_name": out.get("key_name") or f"sk-...{out['key'][-4:]}"}, now=rt.now(),
                      key_id=out["token_id"], privileged=True)
    # scope=actor: no verified principal->team/use-case source exists, so a key is owned by
    # its requester only and never claims team or use-case authorization.
    result = {"status": "created", "key_id": out["token_id"], "scope": "actor",
              "key_view": view.model_dump(), "_key": out["key"]}
    if protected_coding:
        result["guardrail_revision"] = protected_coding[1]
    return result


class RotationIncomplete(RuntimeError):
    """Rotation stopped with the old key not confirmed revoked. Recorded `unknown` (reconcile),
    never retried; the replacement's plaintext is never returned."""

    def __init__(self, result: Dict[str, Any]):
        super().__init__(result["code"])
        self.result = result


def _rotation_message(ledger: Dict[str, Any]) -> str:
    """What actually happened to the withheld replacement, from the read-back ledger."""
    if ledger.get("replacement_revoked") is True:
        return ("The old key was not confirmed revoked, so the replacement was withheld; its revocation was "
                "confirmed by read-back. Reconcile the old key; do not retry.")
    return ("The old key was not confirmed revoked, so the replacement was withheld. Revoking the replacement was "
            "attempted but NOT confirmed: it may still be active. Reconcile both keys; do not retry.")


def _revoked(admin: "gw.GatewayAdmin", key_id: str) -> bool:
    """Delete, then believe only the read-back: True when LiteLLM now reports it deleted."""
    try:
        admin.delete(key_id)
    except VendorFailure:
        pass
    try:
        info = admin.key_info(key_id)
    except VendorFailure:
        return False
    return info is None or info.get("status") == "deleted"


def _execute_revoke(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    p = lease.payload
    admin = _runtime().admin(_write_binding(p["integration_id"]))
    try:
        admin.delete(p["key_id"])
    except VendorFailure as exc:
        if _definitive(exc):
            raise commands.DefinitiveFailure(f"LiteLLM refused the revoke: {exc.code}", status_code=502)
        raise
    info = admin.key_info(p["key_id"])  # read-back: the outcome is what the gateway now says
    if info is not None and info.get("status") != "deleted":
        raise RuntimeError("revoke_not_confirmed")  # recorded as unknown; reconcile
    return {"status": "revoked", "key_id": p["key_id"]}


def _execute_rotate(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    p = lease.payload
    rt = _runtime()
    now = rt.now()
    admin = rt.admin(_write_binding(p["integration_id"]))
    info = admin.key_info(p["key_id"])
    if info is not None and _CODING_ALIAS.fullmatch(str(info.get("key_alias") or "")):
        raise commands.DefinitiveFailure("coding session keys cannot be rotated", {"code": "coding_key_rotation_forbidden"}, 403)
    if info is None or gw.key_state(info, now) != "active":
        raise commands.DefinitiveFailure("only an active key can be rotated", status_code=409)
    seconds = gw.remaining_seconds(info, now)
    remaining_budget = (gw._num(info.get("max_budget")) or 0) - (gw._num(info.get("spend")) or 0)
    if seconds is None or seconds < 60 or remaining_budget <= 0:
        # No unbounded replacement, and rotation never refills a spent budget.
        raise commands.DefinitiveFailure("key has no remaining lifetime or budget to carry over", status_code=409)
    try:
        bounds = gw.spec_from_row(info).model_dump()
    except Exception:
        raise commands.DefinitiveFailure("key is not bounded; revoke it and create a bounded key", {"code": "unbounded_key"}, 409)
    spec = _revalidate(rt, _write_binding(p["integration_id"]), bounds)
    try:
        out = admin.generate(spec, owner=p["owner"], rotated_from=p["key_id"], max_budget=round(remaining_budget, 6),
                             duration=f"{seconds}s", alias=gw.rotated_alias(spec.alias, now))
    except VendorFailure as exc:
        if _definitive(exc):
            raise commands.DefinitiveFailure(f"LiteLLM refused the replacement: {exc.code}", status_code=502)
        raise
    new_id = out["token_id"]
    if _revoked(admin, p["key_id"]):
        view = gw.view_of({**out, "key_name": out.get("key_name") or f"sk-...{out['key'][-4:]}"}, now=now,
                          key_id=new_id, privileged=True)
        return {"status": "rotated", "key_id": new_id, "old_key_id": p["key_id"], "old_key_revoked": True,
                "scope": "actor", "key_view": view.model_dump(), "_key": out["key"]}
    # The old key may still be live: releasing the replacement would let both spend (up to
    # twice the remaining budget). Withhold it, revoke it, and leave a reconcile ledger.
    raise RotationIncomplete({
        "code": "rotation_incomplete", "old_key_id": p["key_id"], "old_key_revoked": False,
        "replacement_key_id": new_id, "replacement_revoked": _revoked(admin, new_id),
    })


def _not_a_session_key() -> "commands.DefinitiveFailure":
    return commands.DefinitiveFailure("not a coding session key", {"code": "not_a_session_key"}, 403)


def _execute_coding_create(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    """One model, a session alias, owned by the requester. Anything else is a console key."""
    from services.govern_coding_gateway import enforce_protected_issuance

    p = lease.payload
    spec_fields, owner = p.get("spec") or {}, p.get("owner")
    if (not _CODING_ALIAS.fullmatch(str(spec_fields.get("alias") or "")) or len(spec_fields.get("models") or []) != 1
            or not isinstance(owner, str) or not same_principal(owner, lease.requested_by)):
        raise _not_a_session_key()
    rt = _runtime()
    binding = _write_binding(p["integration_id"])
    spec = _key_bounds(spec_fields)
    protected_coding = enforce_protected_issuance(
        lease, binding, spec, validate_models=lambda: _require_served_models(rt, binding, spec),
    )
    return _generate_key(rt, binding, spec, owner, protected_coding)


def _execute_coding_revoke(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    """Deletes only the session key the intent names: same alias, same developer, CK-managed."""
    p = lease.payload
    info = _runtime().admin(_write_binding(p["integration_id"])).key_info(p["key_id"])
    if info is None or info.get("status") == "deleted":
        return {"status": "revoked", "key_id": p["key_id"]}  # gone already: nothing to delete
    md = gw.metadata_of(info)
    alias, owner = str(p.get("key_alias") or ""), md.get(gw.CK_OWNER)
    if (not _CODING_ALIAS.fullmatch(alias) or info.get("key_alias") != alias
            or md.get(gw.CK_MANAGED) is not True or md.get(gw.CK_INTEGRATION) != p["integration_id"]
            or not isinstance(owner, str) or not same_principal(owner, str(p.get("key_owner") or ""))):
        raise _not_a_session_key()
    return _execute_revoke(lease)


# Only the canonical module registers: a harness that exec's a private copy of this file
# (tests/test_llm_gateway_master_key.py) must not re-point the process-wide executors.
if __name__ == "api.routes.llm_gateway":
    commands.register_executor(KEY_CREATE_ACTION, _audited(_execute_create), _create_revision)
    commands.register_executor(KEY_REVOKE_ACTION, _audited(_execute_revoke), _key_revision)
    commands.register_executor(KEY_ROTATE_ACTION, _audited(_execute_rotate), _key_revision)
    commands.register_executor(CODING_KEY_CREATE_ACTION, _audited(_execute_coding_create), _create_revision)
    commands.register_executor(CODING_KEY_REVOKE_ACTION, _audited(_execute_coding_revoke), _key_revision)


def _audit_requested(actor: "commands.Actor", intent: "commands.CommandIntent", details: Dict[str, Any]) -> None:
    """REQUESTED, durably, for a newly stored intent. Unauditable -> withdraw it, 503."""
    if not intent.created:
        return
    try:
        _key_audit(KEY_REQUESTED, actor=commands.normalize_principal(actor.principal), intent_id=intent.intent_id,
                   action=intent.action, target=intent.target, details={"status": intent.status, **details})
    except audit.AuditUnavailable as exc:
        try:
            commands.cancel_command(actor, intent.intent_id, comment="audit unavailable")
        except commands.CommandError:
            logger.error("could not withdraw key intent %s after an audit failure", intent.intent_id)
        raise HTTPException(status_code=503, detail={"code": "audit_unavailable", "reason": exc.code,
                                                     "message": "The request could not be audited. No key was issued or changed."}) from None


def _actor(request: Request, role: Role) -> "commands.Actor":
    try:
        return commands.actor_from_request(request, role)
    except commands.CommandError as e:
        raise _gate(e)


@router.post("/integrations/{integration_id}/virtual-keys")
def create_binding_key(
    integration_id: str,
    req: BindingKeyCreate,
    request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role: Role = Depends(require_role(Role.OPERATOR)),
) -> Any:
    """Issue a bounded key for the verified caller. The plaintext is returned once, to them."""
    actor = _actor(request, role)
    key = _require_key(idempotency_key)
    binding = _write_binding(integration_id)
    served = _runtime().litellm(binding).list_models()
    if served.data is None:
        raise HTTPException(status_code=503, detail=f"models_unavailable:{served.source.reason}")
    unknown = sorted(set(req.models) - set(served.data))
    if unknown:
        raise HTTPException(status_code=400, detail={"code": "model_not_served", "models": unknown})
    owner = commands.normalize_principal(actor.principal)
    payload = {"op": "create", "integration_id": binding.id, "owner": owner,
               "spec": gw.KeySpec(**req.model_dump()).model_dump(), "write_only_fields": [KEY_RECIPIENT]}
    try:
        intent = commands.prepare_command(
            actor, KEY_CREATE_ACTION, binding.id, _create_revision(payload), key, payload=payload,
            label=f"{binding.gateway_id}: key {req.alias}",
            justification=f"Issue virtual key '{req.alias}' on gateway {binding.gateway_id}",
        )
    except commands.CommandError as e:
        raise _gate(e)
    _audit_requested(actor, intent, {"integration_id": binding.id})
    return _run(intent, transient={KEY_RECIPIENT: True})


def _key_command(integration_id: str, key_id: str, request: Request, role: Role, idempotency_key: Optional[str],
                 action: str, verb: str) -> Any:
    actor = _actor(request, role)
    key = _require_key(idempotency_key)
    if not gw.KEY_ID.match(key_id):
        raise HTTPException(status_code=404, detail="key_not_found")
    binding = _write_binding(integration_id)
    try:
        info = _runtime().admin(binding).key_info(key_id)
    except VendorFailure as exc:
        raise HTTPException(status_code=503, detail=f"key_state_unavailable:{exc.code}")
    if info is None or info.get("status") == "deleted":
        raise HTTPException(status_code=404, detail="key_not_found")
    md = gw.metadata_of(info)
    if md.get(gw.CK_INTEGRATION) not in (None, binding.id):
        raise HTTPException(status_code=404, detail="key_not_found")  # another gateway's key
    owner = md.get(gw.CK_OWNER)
    is_owner = isinstance(owner, str) and same_principal(owner, actor.principal) and md.get(gw.CK_MANAGED) is True
    if not is_owner and role < Role.ADMIN:
        raise HTTPException(status_code=403, detail="only the key owner or an ADMIN can change this key")
    if action == KEY_ROTATE_ACTION and _CODING_ALIAS.fullmatch(str(info.get("key_alias") or "")):
        raise HTTPException(status_code=403, detail={"code": "coding_key_rotation_forbidden"})
    payload = {"op": verb, "integration_id": binding.id, "key_id": key_id,
               "owner": commands.normalize_principal(actor.principal)}
    if action == KEY_ROTATE_ACTION:
        payload["write_only_fields"] = [KEY_RECIPIENT]
    try:
        intent = commands.prepare_command(
            actor, action, f"{binding.id}/{key_id}", _key_revision(payload), key, payload=payload,
            label=f"{binding.gateway_id}: {verb} key {info.get('key_alias') or key_id[-6:]}",
            justification=f"{verb.capitalize()} virtual key on gateway {binding.gateway_id}",
        )
    except commands.CommandError as e:
        raise _gate(e)
    _audit_requested(actor, intent, {"integration_id": binding.id, "key_id": key_id})
    return _run(intent, transient={KEY_RECIPIENT: True} if action == KEY_ROTATE_ACTION else None)


@router.delete("/integrations/{integration_id}/virtual-keys/{key_id}")
def revoke_binding_key(
    integration_id: str, key_id: str, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role: Role = Depends(require_role(Role.OPERATOR)),
) -> Any:
    return _key_command(integration_id, key_id, request, role, idempotency_key, KEY_REVOKE_ACTION, "revoke")


@router.post("/integrations/{integration_id}/virtual-keys/{key_id}/rotate")
def rotate_binding_key(
    integration_id: str, key_id: str, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role: Role = Depends(require_role(Role.OPERATOR)),
) -> Any:
    return _key_command(integration_id, key_id, request, role, idempotency_key, KEY_ROTATE_ACTION, "rotate")


class BindingPlaygroundRequest(BaseModel):
    """extra=forbid: no client metadata, user, callbacks, guardrails or tags ride along."""

    model_config = {"extra": "forbid"}
    model: str = Field(min_length=1, max_length=128)
    messages: List[Dict[str, str]] = Field(min_length=1, max_length=50)
    max_tokens: int = Field(default=600, ge=1, le=4096)
    virtual_key: str = Field(min_length=1, max_length=512)


@router.post("/integrations/{integration_id}/playground")
def binding_playground(
    integration_id: str, req: BindingPlaygroundRequest, request: Request, _=Depends(require_role(Role.OPERATOR)),
) -> Dict[str, Any]:
    """Chat completion through ONE binding with the caller's scoped key (never the master)."""
    auth_key = (req.virtual_key or "").strip()
    if not auth_key:
        raise HTTPException(status_code=400, detail="A scoped virtual key is required; the master key is never used")
    actor = authenticated_principal(request)
    if not actor:
        raise HTTPException(status_code=401, detail="Verified identity required")
    binding = _write_binding(integration_id)
    import json
    import uuid

    # Server-stamped provenance. LiteLLM v1.106.6 persists request `metadata.spend_logs_metadata`
    # into the spend-log row; the playground is test traffic by definition. Only CK's own
    # headers are sent: nothing from the browser request (e.g. x-litellm-disable-callbacks)
    # is forwarded.
    ck_request_id = f"ck-{uuid.uuid4().hex}"
    stamp = {"ck_request_id": ck_request_id, "ck_is_test": True, "ck_integration_id": binding.id}
    try:
        resp = _gateway_fetch(
            f"{binding.gateway_endpoint}/v1/chat/completions", method="POST",
            body=json.dumps({"model": req.model, "messages": req.messages, "max_tokens": req.max_tokens, "user": actor,
                             "metadata": {"spend_logs_metadata": stamp}}),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {auth_key}"},
            timeout=60, require_ok=False,
        )
    except Exception as exc:
        logger.warning("Binding playground request failed: %s", _fetch_log_detail(exc))
        raise HTTPException(status_code=502, detail=f"Gateway request failed: {_fetch_reason(exc)}")
    if not (200 <= resp.status < 300):
        raise HTTPException(status_code=502, detail={"code": f"upstream_{resp.status}", "message": _upstream_error_text(resp),
                                                     "ck_request_id": ck_request_id})
    out = resp.json()
    return {**out, "ck_request_id": ck_request_id} if isinstance(out, dict) else {"response": out, "ck_request_id": ck_request_id}
