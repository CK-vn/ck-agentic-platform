"""Deployment CRUD API routes"""

from fastapi import APIRouter, HTTPException, Query, Request, Response, UploadFile, File as FastAPIFile, Header
from pydantic import BaseModel
from typing import Callable, Optional, List, Dict, Any
import asyncio
import hashlib
import re
import logging
import json
import time
import base64
import os
import subprocess
import glob as globmod
import uuid
import threading
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from datetime import datetime
from models.deployment import (
    Deployment,
    DeploymentCreate,
    DeploymentResponse,
    DeploymentStatus,
    ProvisioningEvidence,
    StatusHistoryEntry,
    classify_provisioning_evidence,
)
from services.deployment_service import DeploymentService, _get_current_account
from services import foundry_bundle, output_ownership, state_lock, teardown
from services.s3_delivery_service import S3DeliveryService, record_bundle, upload_bundle
from services.template_catalog import TemplateCatalog
from services.pipeline_service import PipelineService
from services.template_job_service import has_pipeline_jobs
from services import langfuse_provisioning
from core.config import settings
from fastapi import Depends as RBACDepends
from core.rbac import Role, audit_actor, require_role
from core import aws_clients
from core.security_utils import mask_aws_error
from core.deployment_outputs import mask_outputs
from core.safe_url import safe_https_url
from secure import commands
from secure import app_factory_gate, build_boundary, deploy_admission, deploy_inputs
from secure import secrets as secure_secrets

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/deployments", tags=["deployments"])

_catalog = None

# In-memory store for async test results (safe for single-task ECS)
_test_results: dict[str, dict] = {}
_test_results_lock = threading.Lock()
_executor = ThreadPoolExecutor(max_workers=4)
_TEST_RESULT_TTL_SECONDS = 600  # 10 minutes


def _client_safe_error(summary: str, deployment_id: Optional[str] = None) -> str:
    """Log the exception under a correlation id and return the only text a caller may read.

    Must be called from inside an `except` block: `logger.exception` is what carries the
    traceback to the log, and the log is the only place the exception text goes.

    `str(e)` is not ours to hand out. Every call these routes wrap is a boto3 call, and
    botocore renders a `ClientError` with the service's own message copied verbatim, which
    for an AccessDenied is AWS's "User: <caller arn> is not authorized to perform:
    <action> on resource: <target arn>" - the account id, the ECS task role, and the
    bucket, state machine or log group. It used to reach the 500 body at ten sites in this
    file, and four of those also persisted it (see _fail_deployment).

    `summary` must stay a fixed literal, because it is interpolated before it reaches
    logging and a CR/LF in it would forge a log record. `deployment_id` is passed
    separately for that reason; it is safe to log because it is minted server-side
    (models/deployment.py, `default_factory=lambda: str(uuid.uuid4())`) and every caller
    below has already resolved it against DynamoDB, so it is a uuid rather than the
    caller's string by the time it gets here.
    """
    error_ref = uuid.uuid4().hex[:12]
    if deployment_id:
        logger.exception("%s [error_ref=%s deployment=%s]", summary, error_ref, deployment_id)
    else:
        logger.exception("%s [error_ref=%s]", summary, error_ref)
    return (
        f"{summary} (error_ref={error_ref}). The full traceback is in the backend logs "
        "under that error_ref."
    )


def _fail_deployment(svc: DeploymentService, deployment_id: str, summary: str) -> str:
    """Mark a deployment FAILED with a correlation id, and return the caller-safe text.

    `error_message` is not a private field. `GET /deployments/{id}/status` returns it
    verbatim and is gated at Role.VIEWER, so persisting `str(e)` there was the same
    disclosure as putting it in the 500 body, arriving one GET later and outliving the
    request. Both halves take the identical string from `_client_safe_error` so the
    stored record and the response cannot drift into disagreeing about what happened.

    A bookkeeping failure must never hide the real cause: if `update_status` itself raises
    - an invalid state transition, or a DynamoDB error - it is logged and swallowed and
    the caller still gets the original failure. One of the four call sites already did
    this with a nested try and the other three did not, so a failed transition there
    replaced a 500 naming the real problem with a ValueError from `update_status`. Having
    one owner for "record the failure" is what makes that consistent.
    """
    message = _client_safe_error(summary, deployment_id)
    try:
        svc.update_status(deployment_id, DeploymentStatus.FAILED, error_message=message)
    except Exception:
        logger.exception("Could not mark deployment %s FAILED", deployment_id)
    return message


def _no_destroy_path_refusal(deployment, template) -> "tuple[ProvisioningEvidence, str]":
    """The verdict and the 409 body for a destroy request against a template that has no
    destroy path. Both come back together so the log line and the response cannot end up
    describing two different classifications of the same record.

    WHY THIS IS NOT THE MIRROR OF THE CREATE GATE. `create_deployment` answers "no
    lifecycle jobs" by skipping the Step Functions pipeline, because a jobless template's
    deployment genuinely IS the S3 bundle delivery. There is no equivalent for destroy:
    packaging a bundle to S3 deletes nothing, so skipping the pipeline here would return
    200 and leave every resource the deployment created running and unowned. A silent
    non-deletion is far more dangerous than a loud failure, so this path keeps failing —
    it just stops failing opaquely. Before this, `start_destroy_pipeline` raised
    "Template '<id>' has no offboarding job defined" inside the try/except below, which
    turned it into a generic 500 "Destroy pipeline failed" AND marked the deployment
    FAILED, i.e. mutated the record on a request that did nothing.

    Three distinguishable outcomes, because "we cannot destroy this" and "there is nothing
    to destroy" are different facts and an operator acts differently on each. The third —
    "the record cannot tell us" — is deliberately NOT folded into the second: assuming the
    benign reading of an unmeasured input is how a live resource gets orphaned.

    Only two values are interpolated, and both have a constrained shape, so the string
    needs no masking and cannot forge a log record: `deployment_id` is minted server-side
    (`models/deployment.py`, `default_factory=lambda: str(uuid.uuid4())`) and
    `template.metadata.id` has passed `TemplateMetadata.validate_id` (alphanumeric plus
    hyphens). `deployment_name`, `error_message`, `failed_stage`, `s3_bucket`,
    `execution_arn` and `target_role_arn` are all deliberately absent — they are
    caller- or pipeline-supplied and two of them routinely hold an ARN.
    """
    verdict, reason = classify_provisioning_evidence(deployment)
    deployment_id = deployment.deployment_id
    template_id = template.metadata.id

    no_path = (
        f"template '{template_id}' declares no pipeline jobs, so there is no offboarding "
        "job for the destroy pipeline to run, and there is no S3-only destroy path"
    )

    if verdict is ProvisioningEvidence.NEVER_PROVISIONED:
        return verdict, (
            f"Nothing to destroy for deployment {deployment_id}: {no_path}. Its record "
            f"shows no infrastructure was ever provisioned ({reason}), so its deployment "
            "was the S3 bundle delivery alone and the bundle under its recorded s3_key is "
            "the only artifact. The record is left in its current status rather than "
            "reported as destroyed, because no teardown ran."
        )

    if verdict is ProvisioningEvidence.UNKNOWN:
        return verdict, (
            f"Cannot determine what deployment {deployment_id} provisioned, so refusing to "
            f"destroy it: {no_path}. Its record cannot say whether any infrastructure was "
            f"provisioned ({reason}), and unknown is not nothing. Confirm against the "
            "target account and region recorded on the deployment, remove any resources "
            "with the IaC under the template's deployment-pattern directory (terraform "
            "destroy / cdk destroy), then retire the record."
        )

    return verdict, (
        f"Cannot destroy deployment {deployment_id}: {no_path}. Its record shows "
        f"infrastructure was provisioned ({reason}), so reporting success here would "
        "leave those resources running and unowned. Remove them with the IaC under the "
        "template's deployment-pattern directory (terraform destroy / cdk destroy) "
        "against the account and region recorded on the deployment, then retire the "
        f"record. Giving template '{template_id}' an offboarding job is what would make "
        "this endpoint able to do it."
    )


#: Length of the account-derived tag baked into foundation-stack resource names. Six is
#: not a preference — it is what the tightest name cap in the Langfuse module leaves once
#: the fixed `fdn-` prefix and the module's own suffixes are subtracted. The arithmetic is
#: re-derived in full in `create_deployment` below; this constant and that comment must
#: move together.
_ACCOUNT_TAG_LEN = 6


def _account_name_tag(account_id: str) -> str:
    """Six stable characters that tell one account's foundation stack from another's,
    without putting a digit of the account id into a resource name.

    The prefix of ``sha256(<twelve digits>)``. Three properties the call site depends on:

    * **Stable and idempotent per account.** Pure function of the account id, no salt, no
      clock, no randomness — so the same account yields the same tag on every deploy, which
      is what makes the generated names addressable at all. A per-call random value would
      give two deploys in one account two different names and nothing could find either.
    * **Inside the same six-character budget** as the digit suffix it replaces, so no name
      cap moves. Lowercase hex, which every sanitiser and name charset downstream already
      accepts (S3 bucket names are lowercase-only; `[a-f]` is as legal as `[0-9]` to the
      ALB target-group, ElastiCache replication-group and ECS/IAM/RDS name rules).
    * **No account digits.** Nothing in a response, a log, a screenshot, a shared dashboard
      or a regex sweep of any of those reveals a digit of the account id.

    WHAT THIS IS NOT, STATED RATHER THAN IMPLIED. It is not a secret and it is not a
    one-way function in any useful sense, because the input space is tiny: an account id is
    twelve digits, so 10**12 candidates, and enumerating 10**12 SHA-256 digests is minutes
    of commodity GPU work. A six-hex-character prefix therefore narrows the account id to
    roughly 10**12 / 16**6, about 6e4 candidates, for anyone who bothers to build the
    table. That is FEWER surviving candidates than the 10**6 the old six-digit suffix left
    — so this is not "strictly less disclosure by every measure". What it removes is the
    entire class of INCIDENTAL disclosure (a partial account id matched by eye, by a
    grep, or against a half-known account), and it removes the account id from the data
    itself, which is what makes the field safe to render. It does not withstand a
    deliberate preimage search.

    The only form that would is a keyed HMAC with an install-scoped salt. Deliberately not
    taken here: the salt becomes a piece of key material whose loss makes every already
    deployed stack unaddressable by the control plane, which is a key-management decision
    and not this function's to make.

    COLLISIONS. 16**6 = 16,777,216 tags. By the birthday bound, P(any two accounts sharing
    a tag) is about 1 - exp(-n(n-1)/(2 * 16**6)): ~0.03% at 100 accounts, ~3% at 1,000,
    near-certain at 10,000. A collision is COSMETIC, not harmful, and the reason is that
    the tag's whole job is to separate ACCOUNTS: every resource it names is scoped per
    account and region (ALB target group, ElastiCache replication group, ECS cluster, IAM
    role, RDS cluster identifier), so two accounts sharing a tag still occupy separate
    namespaces and neither deploy can see the other's names. The one globally-named
    resource in the module — `aws_s3_bucket.langfuse` — carries its own
    `random_string.suffix`, so it is disambiguated without reference to this tag. And for
    comparison the scheme this replaces had a 10**6 space, 16.8x smaller, so collision
    probability goes DOWN, not up.

    Raises:
        ValueError: if `account_id` is not the twelve-digit shape. An unmeasured input is
            EXCLUDED, never defaulted. Hashing a blank or truncated value would return six
            characters that look exactly as measured as a real tag — `sha256("")` begins
            `e3b0c4` — and would then be baked into live resource names. The caller treats
            this the same way it treats an STS failure: no tag, and a warning.
    """
    candidate = (account_id or "").strip()
    if len(candidate) != 12 or not candidate.isdigit():
        # The rejected value is NOT quoted. Only its length, which is the thing that
        # failed, and a length is not an identifier.
        raise ValueError(
            "cannot derive an account name tag: expected a twelve-digit account id, "
            f"got {len(candidate)} character(s) of a non-account shape"
        )
    return hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:_ACCOUNT_TAG_LEN]


def get_catalog():
    global _catalog
    if _catalog is None:
        extra = [settings.REFERENCE_IMPLEMENTATIONS_DIR] if settings.REFERENCE_IMPLEMENTATIONS_DIR else []
        _catalog = TemplateCatalog(templates_dir=settings.TEMPLATES_DIR, extra_dirs=extra)
    return _catalog


def get_deploy_svc():
    def _build():
        return DeploymentService(
            table_name=settings.DEPLOYMENTS_TABLE_NAME,
            region=settings.AWS_REGION,
        )

    return aws_clients.process_cached("deployments:get_deploy_svc", _build)


def get_s3_svc():
    def _build():
        return S3DeliveryService(region=settings.AWS_REGION)

    return aws_clients.process_cached("deployments:get_s3_svc", _build)


def get_pipeline_svc():
    def _build():
        return PipelineService(
            state_machine_arn=settings.STATE_MACHINE_ARN,
            region=settings.AWS_REGION,
        )

    return aws_clients.process_cached("deployments:get_pipeline_svc", _build)


# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# AWS / DynamoDB / database I/O, which on the single uvicorn event loop starves every
# other request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.post("", status_code=201, response_model=DeploymentResponse)
def create_deployment(
    req: DeploymentCreate,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    _=RBACDepends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Gate, then deploy. Secure T04.

    Read-only validation runs first. Then a durable intent (server-derived policy terms,
    actor, request revision, idempotency key) is persisted through `secure.commands`
    BEFORE any side effect: no bucket, Langfuse project, S3 archive or Step Functions
    execution exists until the intent is approved and claimed exactly once.

    * policy deny -> 403; policy unreadable/raising -> 503; nothing written.
    * policy auto_approve (the seeded `application/deploy` default) -> intent recorded
      `approved` by policy, executed immediately, 201 as before.
    * approval required -> 202 with the approval request id; the deploy runs when the
      final approving vote lands (POST /approval-requests/{id}/approve).
    """
    _refuse_app_factory(req.template_id)
    catalog = get_catalog()
    template = catalog.get_template(req.template_id)
    if not template:
        raise HTTPException(status_code=404, detail=f"Template not found: {req.template_id}")
    _refuse_new_build(template, req)

    # Fail before creating a bucket or persisting user-supplied credentials when
    # the asynchronous infrastructure runner has not been configured.
    if has_pipeline_jobs(template) and not settings.STATE_MACHINE_ARN.strip():
        raise HTTPException(
            status_code=503,
            detail="Infrastructure deployment is not configured. Ask the platform administrator to enable the deployment pipeline.",
        )

    # Validate required parameters
    for param in template.metadata.parameters or []:
        if param.required and param.name not in req.parameters:
            raise HTTPException(status_code=400, detail=f"Required parameter missing: {param.name}")
    unused = _other_project_name(template, req.parameters)
    if unused:
        raise HTTPException(status_code=400, detail=unused)

    # WHAT MAY CARRY A SECRET IS THE TEMPLATE'S CONTRACT (`deploy_inputs.template_inputs`),
    # not a guess from this request. An input that is sensitive (declared so by the template,
    # or by name or value) and has no Secrets Manager contract is refused HERE: it would end up
    # in the approval row, the deployment row and the archive. A supported raw input
    # (master_key, langfuse_admin_password) is split out and held in memory for this request
    # only; the durable intent stores the field NAMES. Auto-approved: executed now with the
    # in-memory values. Pending: after approval the requester resubmits the same request with
    # the same Idempotency-Key.
    schema = _template_contract(template)
    body = req.model_dump(mode="json")
    try:
        deploy_inputs.check_request(schema, body)
        request_body, secrets = deploy_inputs.split_raw(schema, body, _WRITE_ONLY)
        deploy_inputs.staged_references(
            req.template_id, req.parameters, owner=commands.actor_from_request(request, _).principal,
            region=req.aws_region, account=_get_current_account)
        payload = {"op": "create", "request": request_body, "write_only_fields": sorted(secrets)}
        facts = _create_facts(template, schema, request_body)
        if facts:
            payload["server"] = facts
        revision = _create_revision(payload)
        holder = _deployment_holding_the_fixed_name(template, req.template_id, req.target_account_id)
        # A replayed request reports its own run; only a new one is a second deployment.
        if holder and not _is_replay(request, _, idempotency_key, req.template_id):
            raise HTTPException(status_code=409, detail=_already_deployed(holder))
        busy = state_lock.check(
            get_deploy_svc(), template_id=req.template_id, deployment_id="", deployment_name=req.deployment_name,
            parameters=req.parameters, region=req.aws_region, action="deploy") if has_pipeline_jobs(template) else None
        if busy and not _is_replay(request, _, idempotency_key, req.template_id):
            raise HTTPException(status_code=409, detail=busy)
    except commands.CommandError as e:
        raise _gate_http(e)
    except secure_secrets.SecretInputError as e:
        raise _input_refused(e)
    except ValueError as e:  # a foundation dependency is not delivered: same 400 as before
        raise HTTPException(status_code=400, detail=str(e))
    intent = _submit(
        request, _, idempotency_key, target=req.template_id, revision=revision, payload=payload,
        label=req.deployment_name, justification=f"Deploy '{req.template_id}' as '{req.deployment_name}'",
        scope_use_case_id=req.scope_use_case_id)
    outcome = _run_intent(intent, transient=secrets)
    if not isinstance(outcome, Deployment):
        return outcome  # 202 pending: no deployment exists yet
    return DeploymentResponse(**outcome.dict())


# ─── Approval gate plumbing (Secure T04) ─────────────────────────────────────────────

_DEPLOY_ACTION = "application:deploy"
_DELETE_ACTION = "application:delete"

#: Field names treated as write-only secrets wherever they appear in a request.
_SECRET_NAME_RE = re.compile(
    r"(secret|password|passwd|passphrase|master_?key|api_?key|access_?key|token|"
    r"private_?key|credential|salt)",
    re.IGNORECASE,
)
#: SUPPORTED REFERENCE FIELDS — the only parameters whose value may be persisted although
#: the name mentions a secret: lane B's `<input>_secret_arn` alias for each declared
#: TEMPLATE_SECRET_INPUTS entry, holding an ARN that passes B's `validate_reference`
#: (Secrets Manager, ck-secure-input/). Anything else secret-looking stays write-only,
#: including every raw field whatever its value. Whether the actor may USE the referenced
#: secret is B's `verify_reference_scope` at execution, not this check.
_WRITE_ONLY = "__write_only__"


def _is_secret_reference(template_id: str, name: str, value: Any) -> bool:
    if name not in {secure_secrets.reference_name(n) for n in secure_secrets.TEMPLATE_SECRET_INPUTS.get(template_id, {})}:
        return False
    try:
        secure_secrets.validate_reference(value)
        return True
    except secure_secrets.SecretInputError:
        return False


def _legacy_raw_secrets(deployment, template) -> List[str]:
    """Secret inputs a record from before the input contract still holds RAW (names)."""
    return deploy_inputs.stored_secrets(template, deployment.parameters or {})


def _fixed_project_name(template) -> Optional[str]:
    """The project name of a template whose IaC takes no other one (a one-value enum).

    It names every resource and the Terraform state, so there is one deployment per account."""
    for p in template.metadata.parameters or []:
        if p.name == "project_name" and p.enum and len(p.enum) == 1:
            return str(p.enum[0])
    return None


def _other_project_name(template, parameters: Dict[str, Any]) -> Optional[str]:
    """Why `parameters` names a project this template would not use, else None."""
    fixed = _fixed_project_name(template)
    if fixed is None or parameters.get("project_name", fixed) == fixed:
        return None
    return (f"project_name is fixed to '{fixed}' for this template: omit it or send that value. "
            "Another name would not be applied to any resource.")


def _deployment_holding_the_fixed_name(template, template_id: str, target_account_id: Optional[str]) -> Optional[str]:
    """The record already using a fixed-name template's resources in that account, if any."""
    if _fixed_project_name(template) is None:
        return None
    return next((d.deployment_id for d in teardown.all_records(get_deploy_svc())
                 if d.template_id == template_id and (d.target_account_id or "") == (target_account_id or "")
                 and teardown.status_of(d) != DeploymentStatus.DESTROYED.value), None)


def _already_deployed(deployment_id: str) -> str:
    return (f"Deployment {deployment_id} already uses this template's fixed resource names and state in "
            "this account; redeploy it instead of creating a second one.")


def _is_replay(request, role, idempotency_key: Optional[str], target: str) -> bool:
    """Whether this principal already submitted this Idempotency-Key for `target`."""
    actor = commands.actor_from_request(request, role)
    try:
        commands.get_intent(commands.intent_id_for(
            actor.principal, _DEPLOY_ACTION, target, _idempotency_key(idempotency_key)))
    except commands.NotFound:
        return False
    return True


def _template_contract(template) -> "deploy_inputs.OpInputs":
    """What the template accepts, read from its files now. Unreadable means no deploy."""
    try:
        return deploy_inputs.template_inputs(template)
    except Exception as e:  # noqa: BLE001 - unparsable IaC may be hiding a sensitive input
        logger.error("Template %s: inputs could not be read: %s", template.metadata.id, type(e).__name__)
        raise HTTPException(status_code=503, detail="The template's inputs could not be read; nothing was written") from None


def _require_released_gateway_image(template, parameters: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Refuse a gateway deploy that has no released image before anybody approves it (review F6).
    Terraform refuses it too; there is no fallback to an image tag or to a build. Destroy is not gated.

    Returns {"gateway_image": ...}, the image an approval binds and shows; {} for other templates."""
    if template.metadata.id != "llm-gateway":
        return {}
    from secure import guardrails, litellm_pin

    try:
        return {"gateway_image": guardrails.expected_image(template.path, (parameters or {}).get("litellm_version"))._asdict()}
    except litellm_pin.PinError as e:
        raise HTTPException(status_code=409, detail={"code": e.code, "message": str(e)}) from None
    except OSError:
        raise HTTPException(status_code=503, detail={"code": "runtime_overlay_missing", "message": "The gateway template's runtime files could not be read."}) from None


def _create_facts(template, schema: "deploy_inputs.OpInputs", request: Dict[str, Any]) -> Dict[str, Any]:
    """Server facts a create uses, read-only: foundation outputs and the secret behind each
    Langfuse reference. They are approved with the request and the executor uses THIS copy.
    Raises ValueError when a dependency is not delivered."""
    facts: Dict[str, Any] = {}
    if template.metadata.dependencies:
        facts["dependency_outputs"] = deploy_inputs.safe_outputs(
            get_deploy_svc().resolve_dependencies(template.metadata.dependencies), schema)
    if template.metadata.id == "llm-gateway":
        facts.update(_require_released_gateway_image(template, request.get("parameters")))
        references = deploy_inputs.gateway_langfuse_references(
            request.get("parameters") or {}, region=request["aws_region"], account=_get_current_account)
        if references:
            facts["references"] = references
    if _traces_to_langfuse(facts.get("dependency_outputs") or {}):
        facts.setdefault("references", {})[deploy_inputs.LANGFUSE_REF] = langfuse_provisioning.require_project(
            _project_use_case(request["template_id"], request["deployment_name"]),
            region=request.get("aws_region") or settings.AWS_REGION, account=_get_current_account())
    return deploy_inputs.snapshot(facts)


def _traces_to_langfuse(foundation_outputs: Dict[str, Any]) -> bool:
    return bool(foundation_outputs.get("langfuse_host") and foundation_outputs.get("langfuse_secret_name"))


def _project_use_case(template_id: str, deployment_name: str) -> str:
    """The use case whose Langfuse project a template deployment traces to."""
    return template_id.replace("foundry-", "") if template_id.startswith("foundry-") else deployment_name


def _names_secret(value: Any) -> bool:
    """True when any (nested) key in `value` names a secret."""
    if isinstance(value, dict):
        return any(_SECRET_NAME_RE.search(str(k)) or _names_secret(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_names_secret(v) for v in value)
    return False


def _split_write_only(body: Dict[str, Any], template) -> "tuple[Dict[str, Any], Dict[str, Any]]":
    """(request safe to persist, {dotted field: secret value}) for a deploy request.

    Secret = a parameter the template marks `input_type: password`, or any field whose
    name (or ANY nested key) looks like a credential. The single exemption is a supported
    reference parameter holding a valid secret reference (see `_is_secret_reference`); nested
    objects are never exempted, they are write-only whole. Redacted values are replaced
    by a marker so the stored request shows that a write-only input exists without
    carrying it.
    """
    password_params = {
        p.name for p in ((template.metadata.parameters or []) if template is not None else [])
        if str(getattr(p, "input_type", "") or "").lower() == "password"
    }
    template_id = template.metadata.id if template is not None else ""
    safe = dict(body)
    secrets: Dict[str, Any] = {}

    params = dict(safe.get("parameters") or {})
    for name, value in list(params.items()):
        if value in (None, "") or (
            name not in password_params and _is_secret_reference(template_id, name, value)
        ):
            continue
        if name in password_params or _SECRET_NAME_RE.search(name) or _names_secret(value):
            secrets[f"parameters.{name}"] = value
            params[name] = _WRITE_ONLY
    safe["parameters"] = params
    for name, value in list(safe.items()):
        if name == "parameters" or value in (None, ""):
            continue
        if _SECRET_NAME_RE.search(name) or _names_secret(value):
            secrets[name] = value
            safe[name] = _WRITE_ONLY
    return safe, secrets


def _merge_write_only(body: Dict[str, Any], transient: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(body)
    out["parameters"] = dict(out.get("parameters") or {})
    for field_name, value in transient.items():
        if field_name.startswith("parameters."):
            out["parameters"][field_name.split(".", 1)[1]] = value
        else:
            out[field_name] = value
    return out


def _gate_http(e: "commands.CommandError") -> HTTPException:
    return HTTPException(status_code=e.status_code, detail=e.to_detail())


def _refuse_app_factory(template_id: Optional[str]) -> None:
    try:
        app_factory_gate.refuse_template(template_id)
    except commands.CommandError as e:
        raise _gate_http(e) from None


def _refuse_new_build(template, req: DeploymentCreate) -> None:
    """Raises when the build pipeline may not build this (secure.build_boundary). A template
    without pipeline jobs is only packaged, so nothing of it is built here."""
    refused = has_pipeline_jobs(template) and (
        build_boundary.template_refusal(req.template_id, req.iac_type)
        or build_boundary.user_pool_refusal(req.template_id, req.parameters, settings.COGNITO_USER_POOL_ID)
        or _network_refusal(req.template_id, req.parameters))
    if refused:
        raise HTTPException(status_code=409, detail=refused)


def _network_refusal(template_id: str, parameters: Optional[Dict[str, Any]], *, destroying: bool = False,
                     svc: Optional[DeploymentService] = None) -> Optional[Dict[str, Any]]:
    """`svc`: the caller's own deployment service, so that it judges the records it works on."""
    if build_boundary.state_root(template_id) and not (parameters or {}).get("existing_vpc_id"):
        return None                                          # neither rule applies; do not read every record
    records = teardown.all_records(svc or get_deploy_svc())
    return (build_boundary.peer_network_refusal(template_id, records, settings.BUILD_PEER_DEPLOYMENT_IDS, destroying=destroying)
            or build_boundary.shared_vpc_refusal(template_id, parameters, records, settings.CONTROL_PLANE_VPC_ID))


def _refuse_existing_build(deployment, *, destroying: bool = False) -> None:
    """The same for a redeploy or destroy. `cli.teardown_inventory` runs it over every record."""
    refused = (build_boundary.record_refusal(deployment, settings.COGNITO_USER_POOL_ID)
               or _network_refusal(deployment.template_id, deployment.parameters, destroying=destroying))
    if refused:
        logger.warning("Refusing a build for deployment %s: %s", deployment.deployment_id, refused["code"])
        raise HTTPException(status_code=409, detail=refused)


def _idempotency_key(header: Optional[str]) -> str:
    """Caller's Idempotency-Key, else a fresh one (no dedupe: identical deploys stay legal)."""
    return (header.strip() if isinstance(header, str) else "") or f"auto-{uuid.uuid4().hex}"


def _template_content_digest(path: Any) -> str:
    """sha256 over every file under the template directory (relative path + bytes).

    Binds an approval to the executable template CONTENT, not its metadata version: a
    template edited without a version bump is a different command. A missing directory
    digests as "missing", which still changes when the directory reappears.
    """
    root = str(path or "")
    if not root or not os.path.isdir(root):
        return "missing"
    h = hashlib.sha256()
    # ponytail: full re-read per prepare/claim; templates are small source trees. Cache by
    # (path, max mtime) if a large template makes this measurable.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in (".git", ".terraform", "node_modules", "__pycache__"))
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            h.update(os.path.relpath(full, root).encode() + b"\0")
            with open(full, "rb") as fh:
                h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def _create_revision(payload: Dict[str, Any]) -> str:
    """Revision of a create: non-secret request + template content + execution config.

    Execution config = the server settings the executor injects (control-plane VPC,
    state machine). The input contract and the server facts are checked again against the
    CURRENT template and platform: a row approved under an older contract, or for another
    foundation, does not run.
    """
    template = get_catalog().get_template(payload["request"]["template_id"])
    if not template:
        raise commands.RevisionMismatch("template no longer exists in the catalog")
    schema, request = _template_contract(template), payload["request"]
    deploy_inputs.check_request(schema, request)
    if not set(payload.get("write_only_fields") or ()) <= schema.raw:
        raise secure_secrets.SecretInputError("this approval predates the input contract; request a new approval")
    facts = _create_facts(template, schema, request)
    if facts != (payload.get("server") or {}):
        raise commands.RequiresNewApproval(
            "the foundation or a referenced secret changed after this request; nothing was written, "
            "a new approval is required")
    return commands.revision_of({
        "payload": payload,
        "template": [template.metadata.id, getattr(template.metadata, "version", ""),
                     _template_content_digest(getattr(template, "path", ""))],
        "config": {"vpc": settings.CONTROL_PLANE_VPC_ID, "sfn": settings.STATE_MACHINE_ARN,
                   "dependency_outputs": facts.get("dependency_outputs", {})},
    })


def _foundry_source_names(deployment: Deployment) -> "tuple[str, str]":
    """(use case, pattern) a Foundry record is packaged from."""
    return (deployment.template_id.replace("foundry-", "", 1),
            (deployment.parameters or {}).get("DEPLOYMENT_PATTERN") or "agentcore")


def _deployment_revision(payload: Dict[str, Any]) -> str:
    """Revision of an EXISTING deployment, over everything redeploy/destroy consume.

    The record state (status, bundle, execution, history) PLUS the inputs the executor
    actually uses: the stored parameters and target fields it repackages and sends to
    Step Functions (secret values redacted, see below), the CURRENT template file content
    it re-delivers (standard templates; Foundry destroys build the SFN input from the
    record), and the state machine. A template edited without a version bump therefore
    needs a new approval.
    """
    deployment = get_deploy_svc().get_deployment(payload["deployment_id"])
    if not deployment:
        raise commands.RevisionMismatch("deployment no longer exists")
    is_foundry = bool(deployment.template_id and deployment.template_id.startswith("foundry-"))
    template = None if is_foundry else get_catalog().get_template(deployment.template_id)
    # LEGACY RECORDS MAY HOLD RAW SECRETS in `parameters` (written before lane B's
    # externalization). The revision is persisted on the intent, so secret values are
    # redacted before hashing: the revision binds the non-secret inputs and WHICH secret
    # fields exist, never a digest of a secret value. A secret rotated in place on the
    # record therefore does not invalidate an approval; anything else does.
    stored = _split_write_only({"parameters": deployment.parameters or {}}, template)[0]["parameters"]
    if template is not None:
        stored.update({n: _WRITE_ONLY for n in _legacy_raw_secrets(deployment, template)})
    return commands.revision_of({
        "op": payload["op"],
        "deployment_id": deployment.deployment_id,
        "template_id": deployment.template_id,
        "status": getattr(deployment.status, "value", deployment.status),
        "execution_arn": deployment.execution_arn,
        "s3_key": deployment.s3_key,
        "s3_bucket": deployment.s3_bucket,
        "history": len(deployment.status_history or []),
        # Hashed into the persisted revision, so secret VALUES are redacted above.
        "inputs": {
            "parameters": stored,
            "iac_type": deployment.iac_type,
            "framework_id": deployment.framework_id,
            "aws_region": deployment.aws_region,
            "target_account_id": deployment.target_account_id,
            "target_role_arn": deployment.target_role_arn,
        },
        "template": [
            _template_content_digest(path)
            for path in (foundry_bundle.sources(*_foundry_source_names(deployment)) if is_foundry else ())
        ] if template is None else [
            template.metadata.id, getattr(template.metadata, "version", ""),
            _template_content_digest(getattr(template, "path", "")),
        ],
        "config": {"sfn": settings.STATE_MACHINE_ARN},
    })


def _pending_response(intent: "commands.CommandIntent", status_code: int = 202, message: str = ""):
    from fastapi.responses import JSONResponse

    row = intent.row
    write_only = commands.write_only_fields(row)
    return JSONResponse(status_code=status_code, content={
        "status": "pending_approval" if intent.status == commands.PENDING else "awaiting_write_only_inputs",
        "approval_request_id": intent.intent_id,
        "action": intent.action,
        "target": intent.target,
        "required_role": intent.required_role,
        "quorum": intent.quorum,
        "expires_at": intent.expires_at,
        "policy_id": intent.policy_id,
        "policy_name": row.get("policy_name", ""),
        "governed": intent.governed,
        # Names only. Resubmit the same request with this key after approval to supply them.
        "write_only_fields": write_only,
        "idempotency_key": intent.idempotency_key if write_only else None,
        "message": message or (
            "Approval required before this operation runs. Nothing has been provisioned."
            + (" Secret inputs were NOT stored: after approval, resubmit the same request "
               "with this Idempotency-Key." if write_only else "")
        ),
    })


def _run_intent(intent: "commands.CommandIntent", transient: Optional[Dict[str, Any]] = None):
    """Execute an approved intent once, report a pending one, replay a finished one.

    Returns the 202 JSONResponse for a pending intent, else the `Deployment` the caller
    must wrap in `DeploymentResponse` (the account-masking response model)."""
    if intent.status == commands.PENDING:
        return _pending_response(intent)
    if intent.status == commands.APPROVED and intent.execution_state == commands.EXEC_NONE:
        try:
            result = commands.dispatch(intent.intent_id, transient=transient)
        except commands.CommandError as e:  # incl. InputsRequired (409, names the fields)
            raise _gate_http(e)
        except commands.DefinitiveFailure as e:
            raise HTTPException(status_code=e.status_code, detail=str(e))
        return result["_deployment"]
    if intent.execution_state == commands.EXEC_SUCCEEDED:
        dep_id = (intent.row.get("execution_result") or {}).get("deployment_id")
        deployment = get_deploy_svc().get_deployment(dep_id) if dep_id else None
        if deployment:
            return deployment
    raise HTTPException(status_code=409, detail={
        "code": "intent_not_executable",
        "message": f"approval request is {intent.status} with execution {intent.execution_state}",
        "approval_request_id": intent.intent_id,
    })


def _with_result(exc: BaseException, deployment_id: str) -> BaseException:
    """Attach the deployment id so an ambiguous outcome can be reconciled later."""
    exc.result = {"deployment_id": deployment_id}  # type: ignore[attr-defined]
    return exc


def _execute_create(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    # Secret values arrive only in-process (lease.transient), never from the stored row.
    req = DeploymentCreate(**_merge_write_only(lease.payload["request"], lease.transient))
    template = get_catalog().get_template(req.template_id)
    if not template:
        raise commands.DefinitiveFailure(f"Template not found: {req.template_id}")
    try:
        _refuse_new_build(template, req)
    except HTTPException as e:
        raise commands.DefinitiveFailure(e.detail["message"], status_code=409) from None
    # Langfuse project, bucket, row, archive and pipeline below: claimed lease only (F1).
    deploy_admission.require((deploy_admission.ACTION_DEPLOY,))
    unused = _other_project_name(template, req.parameters)
    if unused:
        raise commands.DefinitiveFailure(unused, status_code=400)
    holder = _deployment_holding_the_fixed_name(template, req.template_id, req.target_account_id)
    if holder:  # approved while another request for the same names ran
        raise commands.DefinitiveFailure(_already_deployed(holder), status_code=409)

    # Auto-inject control plane VPC for foundation stack
    if template.metadata.type == "foundation" and settings.CONTROL_PLANE_VPC_ID:
        req.parameters.setdefault("existing_vpc_id", settings.CONTROL_PLANE_VPC_ID)

    # Auto-rewrite project_name for foundation-stack with a SHORT per-account tag.
    #
    # The langfuse module bakes its inputs into a chain of resources:
    #   var.name = "${var.project_name}-langfuse"        (root TF, main.tf)
    #   replication_group_id      = "${var.name}-langfuse-cache"  (redis.tf)  → 40-char cap
    #   aws_lb_target_group.name  = "${var.name}-langfuse"        (alb.tf)    → 32-char cap
    #   aws_s3_bucket.bucket      = "${var.name}-${var.name}-${random6}" (s3.tf) → 63-char
    #                               cap, and note it carries project_name TWICE
    #
    # The default project_name="foundation" (10 chars) fits all three. But every account
    # that deploys this stack would then create identically-named resources, so the name
    # carries a per-account tag.
    #
    # Strategy: replace the user-supplied project_name with `fdn-{6-char account tag}`
    # (10 chars total). `tttttt` below stands in for the tag; the arithmetic turns on its
    # LENGTH, which is `_ACCOUNT_TAG_LEN`, not on its content:
    #   ${project_name}-langfuse-langfuse       = "fdn-tttttt-langfuse-langfuse"       = 28 ✓ (≤32)
    #   ${project_name}-langfuse-langfuse-cache = "fdn-tttttt-langfuse-langfuse-cache" = 34 ✓ (≤40)
    #   bucket_prefix(=var.name)-var.name-rnd6  = 19 + 1 + 19 + 1 + 6                  = 46 ✓ (≤63)
    # Inverted, the caps allow project_name ≤ 14 (target group, the BINDING one), ≤ 16
    # (replication group) and ≤ 18 (bucket, which consumes it at 2x). 10 fits with 4 to
    # spare. Idempotent: skips if project_name is already "fdn-{tag}".
    #
    # THE ACCOUNT ID IS NO LONGER IN THESE NAMES. This block used to use
    # `account_id[-6:]`, putting six of the account's twelve digits into
    # `parameters["project_name"]` (stored in DynamoDB, baked into live resource names) and
    # into `deployment_name` (stored in DynamoDB and returned by every DeploymentResponse,
    # which deliberately does NOT mask it — see below). It now uses `_account_name_tag`,
    # a six-character SHA-256 prefix: same length, same stability and idempotence per
    # account, no account digits. Read that function's docstring before trusting the tag
    # with anything: it is NOT a secret, because a twelve-digit input space is enumerable,
    # and it says so in detail along with the collision arithmetic.
    #
    # NO MIGRATION, AND THAT WAS CHECKED RATHER THAN HOPED. A previous pass left generation
    # alone believing a backfill and a dual-read window were required. They are not, because
    # NOTHING RECOMPUTES EITHER NAME — every consumer READS the stored value:
    #   - destroy re-packages the bundle with the STORED `deployment.parameters`, so the
    #     tfvars terraform destroy sees carry the original project_name
    #     (s3_delivery_service._generate_tfvars writes `deploy.auto.tfvars.json` verbatim);
    #   - terraform state is keyed on `deployments/{deployment_id}/terraform.tfstate`, not
    #     on either name, in all three places that string is built;
    #   - no terraform, buildspec or shell code in the foundation path derives a name from
    #     `aws_caller_identity` / `$AWS_ACCOUNT`; the single apply-time account-id use in
    #     the module is an ECR registry hostname;
    #   - neither name is a DynamoDB key or a GSI key (pk is `DEPLOY#{deployment_id}`);
    #   - `project_name` never reaches the Step Functions input at all — PipelineInput emits
    #     a fixed key set that does not contain it;
    #   - the Secrets Manager id the old note named as the blocker does not in fact carry
    #     the tag: `llm_gateway_provisioning` names a key by its deployment id, and that path
    #     is gated on `template_id` starting with "foundry-" while this rewrite only fires
    #     for `type == "foundation"` (template id "foundation-stack"), so the two never meet.
    # So changing generation affects NEW deployments only; existing records keep their
    # stored names and keep resolving. One consequence is worth knowing rather than
    # discovering: the first foundation deploy in an account that already ran one under the
    # digit scheme will not collide with it, so it creates a SECOND parallel Langfuse stack
    # instead of failing on a duplicate name. That accidental duplicate-deploy guard is not
    # what the tag is for, and this template is documented "deploy once per account/region".
    #
    # THE API RESPONSE IS DELIBERATELY NOT MASKED. `deployment_name` in the response IS the
    # stored name and it is the only string an operator can use to match a row in the UI to
    # a resource in the AWS console; applications.py builds a synthetic id from a
    # CLIENT-SUPPLIED name, so a masked name in a response would produce a different id
    # than the server's. With no account digits in the name there is nothing left to mask.
    if template.metadata.type == "foundation":
        try:
            # Region-agnostic: get_caller_identity answers from the credentials, not the
            # endpoint, so there is no region tier to preserve. Routed so the account named
            # here is the identity that will actually create these resources.
            account_id = aws_clients.client("sts", None).get_caller_identity()["Account"]
            # Raises on anything that is not twelve digits, which the handler below treats
            # exactly like an STS failure: no tag rather than a fabricated one.
            account_tag = _account_name_tag(account_id)
            short_project = f"fdn-{account_tag}"
            current_project = req.parameters.get("project_name", "foundation")
            if current_project != short_project:
                req.parameters["project_name"] = short_project
            # deployment_name is the human-facing label (used in DDB), not baked into
            # resources. Keep it readable + distinct per account.
            if not req.deployment_name.endswith(account_tag):
                req.deployment_name = f"{req.deployment_name}-{account_tag}"
            # A LOG IS NOT EXEMPT, AND THE TAG IS STILL REDACTED HERE. The tag contains no
            # account digits, so this is no longer load-bearing for digit disclosure — it
            # is kept because the tag is a deterministic digest of an enumerable
            # twelve-digit space (see `_account_name_tag`), which makes it account-derived
            # data, and log sinks are shipped, searched and shared. Redaction is an exact
            # string substitution of the value just computed, not a pattern: six hex
            # characters are far too common a shape to mask generically, and a generic mask
            # would eat parts of the human-supplied name. Nothing reads this log back, so
            # redacting it costs nothing; the stored names and the response carry the real
            # tag, which is what operators correlate with.
            logger.info(
                "Foundation-stack deploy: deployment_name=%s project_name=%s "
                "(per-account name tag redacted in this log)",
                req.deployment_name.replace(account_tag, "******"),
                req.parameters["project_name"].replace(account_tag, "******"),
            )
        except Exception as e:
            # If the STS call fails — or returns something that is not a twelve-digit
            # account id — fall through with the original name. An unmeasured input is
            # EXCLUDED, never defaulted: no tag is appended, rather than a placeholder tag
            # that would be indistinguishable from a measured one in a resource name.
            # Better to let the deploy fail with a clear duplicate-name error than to
            # bake a fabricated tag into live infrastructure.
            #
            # The exception text is masked: a denied sts:GetCallerIdentity quotes the
            # caller's own assumed-role ARN and the full twelve-digit account id, which is
            # the whole identifier this block exists to keep out of resource names.
            logger.warning(
                "Could not derive the per-account name tag for foundation stack: %s",
                mask_aws_error(str(e)),
            )

    # Foundation outputs: the APPROVED copy. Reading them again here could pick up another
    # foundation than the one approved; `_create_revision` compared them after the claim.
    if template.metadata.dependencies:
        dep_outputs = (lease.payload.get("server") or {}).get("dependency_outputs")
        if dep_outputs is None:
            raise commands.DefinitiveFailure(
                "requires_new_approval: this approval has no foundation snapshot", status_code=409)
        req.parameters.update(dep_outputs)

        # The use case's own Langfuse project, never the foundation's secret.
        if _traces_to_langfuse(dep_outputs):
            if not ((lease.payload.get("server") or {}).get("references") or {}).get(deploy_inputs.LANGFUSE_REF):
                raise commands.DefinitiveFailure(
                    "requires_new_approval: this approval names no Langfuse project", status_code=409)
            name = deploy_inputs.project_secret_name(_project_use_case(req.template_id, req.deployment_name))
            req.parameters.update({"ENABLE_TRACING": "true", "LANGFUSE_HOST": dep_outputs["langfuse_host"],
                                   "LANGFUSE_SECRET_NAME": name, "langfuse_secret_name": name})

    svc = get_deploy_svc()
    try:
        # created_by is the VERIFIED REQUESTER bound to the intent, not the approver whose
        # vote triggered the dispatch.
        deployment = svc.create_deployment(req, created_by=lease.requested_by)
    except Exception as e:
        # Lane B's secure.secrets contract:
        # * SecretInputError is raised while VALIDATING declared inputs, before any bucket
        #   or Secrets Manager write -> definitive, sanitized 400 (`failed`).
        # * SecretStoreError (or anything else) may follow a write -> propagates, so
        #   dispatch records `unknown` and the intent is reconciled, never re-run.
        if isinstance(e, secure_secrets.SecretInputError):
            raise commands.DefinitiveFailure("Invalid secret input", status_code=400) from None
        raise

    # Set cross-account fields from request
    if req.target_account_id:
        deployment.target_account_id = req.target_account_id
    if req.target_role_arn:
        deployment.target_role_arn = req.target_role_arn

    # Package template to S3
    try:
        s3_svc = get_s3_svc()
        pattern = template.get_deployment_pattern(req.iac_type)
        s3_key = s3_svc.deliver_template(
            template_path=template.path,
            template_id=req.template_id,
            deployment_id=deployment.deployment_id,
            iac_path=(pattern.path if pattern and pattern.path else "iac/terraform"),
            parameters=req.parameters,
            s3_bucket=deployment.s3_bucket,
        )
        deployment = svc.update_status(deployment.deployment_id, DeploymentStatus.PACKAGED, "Template packaged")
        deployment = svc.update_status(deployment.deployment_id, DeploymentStatus.DELIVERED, "Delivered to S3", s3_key=str(s3_key))
        record_bundle(deployment, s3_key)
    except Exception:
        detail = _fail_deployment(svc, deployment.deployment_id, "Delivery failed")
        raise _with_result(HTTPException(status_code=500, detail=detail), deployment.deployment_id)

    # Start the deployment pipeline (Step Functions) — only for templates that
    # declare lifecycle jobs.
    #
    # `start_pipeline` extracts the template's `onboarding` job and raises if there
    # isn't one. Calling it unconditionally therefore failed every deployment of a
    # jobless template at the last step, AFTER the template had already been
    # packaged and delivered to S3 — 22 of the 32 shipped templates declare no jobs.
    # A jobless template's deployment IS the S3 delivery above, which is why the
    # status has already advanced to DELIVERED. The destroy path uses the same gate to
    # REFUSE rather than to skip, because there is no S3-only destroy path; see
    # _no_destroy_path_refusal.
    if has_pipeline_jobs(template):
        try:
            pipeline_svc = get_pipeline_svc()
            execution_arn = pipeline_svc.start_pipeline(deployment, template)
            deployment.execution_arn = execution_arn
            svc.table.put_item(Item=svc._to_item(deployment))
        except Exception:
            # The "never let a bookkeeping failure hide the real cause" nested try that used to
            # be here now lives in _fail_deployment, so all four failure sites get it.
            detail = _fail_deployment(svc, deployment.deployment_id, "Pipeline start failed")
            raise _with_result(HTTPException(status_code=500, detail=detail), deployment.deployment_id)
    else:
        logger.info(
            "Deployment %s: template '%s' declares no lifecycle jobs; "
            "delivered to S3 without a Step Functions execution.",
            deployment.deployment_id,
            req.template_id,
        )

    return {
        "deployment_id": deployment.deployment_id,
        "execution_arn": deployment.execution_arn or "",
        "_deployment": deployment,
    }


def gated_deploy(
    request: Request,
    role: Any,
    idempotency_key: Optional[str],
    *,
    op: str,
    target: str,
    request_body: Dict[str, Any],
    label: str,
    justification: str,
    scope_use_case_id: Optional[str] = None,
    server_fields: Optional[Callable[[], Dict[str, Any]]] = None,
    preflight: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
):
    """The one admission path for every deploy route (F1).

    `secure.deploy_inputs` declares which secret inputs `op` has. Declared raw values are
    write-only (names stored, values in memory only); declared references stay in the
    approved request; any other secret-looking field refuses the request with nothing
    written. Then this persists the `application:deploy` intent with `payload["op"] == op`
    BEFORE any side effect, and runs it only through `commands.dispatch` -> the admitted executor
    registered for `op` in `secure.deploy_admission`. Returns the pending 202 response or
    the executed/replayed `Deployment`.

    `server_fields` reads the server-derived facts the deploy will use (the pinned commit, the
    foundation and gateway, the Security Agent Application), never client-supplied ones. They
    become `payload["server"]`: approved, revision-bound, and the only copy the executor uses.

    `preflight` returns a refusal for the current state of the platform; it is not asked about a replay."""
    try:
        deploy_inputs.check(op, request_body)
    except secure_secrets.SecretInputError as e:
        raise _input_refused(e)
    secrets = {n: request_body[n] for n in deploy_inputs.SCHEMAS[op].raw if request_body.get(n) not in (None, "")}
    body = {**request_body, **{n: _WRITE_ONLY for n in secrets}}
    payload = {"op": op, "request": body, "write_only_fields": sorted(secrets)}
    try:
        if server_fields:
            payload["server"] = deploy_inputs.snapshot(server_fields())
        revision = deploy_admission.op_revision(payload)
    except HTTPException:
        raise
    except commands.CommandError as e:
        raise _gate_http(e)
    except secure_secrets.SecretInputError as e:
        raise _input_refused(e)
    except Exception:  # noqa: BLE001 - the target could not be described: refuse, write nothing
        raise HTTPException(status_code=503, detail="Deployment target could not be read; nothing was written")
    key = _idempotency_key(idempotency_key)
    refusal = preflight() if preflight else None
    if refusal:
        try:
            replay = _is_replay(request, role, key, target)
        except commands.CommandError as e:
            raise _gate_http(e)
        if not replay:
            raise HTTPException(status_code=409, detail=refusal)
    intent = _submit(request, role, key, target=target, revision=revision, payload=payload,
                     label=label, justification=justification, scope_use_case_id=scope_use_case_id)
    return _run_intent(intent, transient=secrets)


def _submit(request, role, idempotency_key, *, target, revision, payload, label, justification,
            scope_use_case_id) -> "commands.CommandIntent":
    """Persist (or find again) the `application:deploy` intent of a checked request."""
    try:
        try:
            return commands.prepare_command(
                commands.actor_from_request(request, role), _DEPLOY_ACTION, target, revision,
                _idempotency_key(idempotency_key), payload=payload, label=label, justification=justification,
                scope_use_case_id=scope_use_case_id)
        except commands.IdempotencyConflict as e:
            return _resubmitted_intent(e, payload)
    except commands.CommandError as e:
        raise _gate_http(e)


def _input_refused(e: "secure_secrets.SecretInputError") -> HTTPException:
    """400 naming the refused fields (messages of `secure.deploy_inputs` carry no value)."""
    return HTTPException(status_code=400, detail={"code": "unsupported_secret_input", "message": str(e)})


def _resubmitted_intent(conflict: "commands.IdempotencyConflict", payload: Dict[str, Any]) -> "commands.CommandIntent":
    """The caller's own intent when only SERVER facts changed since; else the conflict.

    The key is scoped to this principal, action and target. The same request that already
    ran is a retry: report that run (a deploy often changes the facts it was bound to).
    The same request that has not run is no longer what was approved."""
    stored = commands.get_intent(conflict.context["intent_id"])
    was, now = commands.payload_of(stored.row), json.loads(json.dumps(payload, default=str))
    if any(was.get(k) != now[k] for k in ("op", "request", "write_only_fields")):
        raise conflict
    if stored.execution_state == commands.EXEC_NONE:
        raise commands.RequiresNewApproval(
            "the deployment target changed since this request was submitted; "
            "submit it again with a new Idempotency-Key for a new approval", intent_id=stored.intent_id)
    return stored


def execution_config() -> Dict[str, Any]:
    """Server execution configuration an approved deploy runs with."""
    return {"sfn": settings.STATE_MACHINE_ARN, "region": settings.AWS_REGION, "vpc": settings.CONTROL_PLANE_VPC_ID}


def bound_revision(payload: Dict[str, Any], *, paths: Any = (), extra: Optional[Dict[str, Any]] = None) -> str:
    """Revision of an alternative-route deploy (F1 review): the secret-free request PLUS
    the current CONTENT of every source directory the executor packages or deploys
    (`paths`, sha256 per file via `_template_content_digest`), the server execution
    config and route-specific facts (`extra`, e.g. a pinned commit, foundation outputs,
    a catalog entry). Recomputed at claim time: any change means a new approval and no
    side effect."""
    return commands.revision_of({
        "payload": payload, "config": execution_config(),
        "content": {str(p): _template_content_digest(p) for p in paths},
        **(extra or {}),
    })


deploy_admission.register_op("create", _execute_create, _create_revision)


@router.get("", response_model=List[DeploymentResponse])
def list_deployments(
    _=RBACDepends(require_role(Role.VIEWER)),
    status: Optional[str] = Query(None),
    template_id: Optional[str] = Query(None),
):
    svc = get_deploy_svc()
    try:
        deployments = svc.list_deployments(status=status, template_id=template_id)
        return [DeploymentResponse(**d.dict()) for d in deployments]
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code == "ResourceNotFoundException":
            return []
        raise
    except Exception as e:
        if "ResourceNotFoundException" in type(e).__name__ or "ResourceNotFoundException" in str(e):
            return []
        raise


#: Gated creates whose write-only inputs the requester re-types after approval. Each op
#: names one deploy route; App Factory has no write-only inputs and is not resumable.
RESUMABLE_OPS = ("create", "llm_gateway", "foundry", "foundry_git", "frontier")


@router.get("/intents/{intent_id}")
def get_deploy_intent_for_resume(
    intent_id: str,
    request: Request,
    response: Response,
    role=RBACDepends(require_role(Role.OPERATOR)),
):
    """What the REQUESTER needs to resume a gated create after approval. READ-ONLY.

    Identity is checked BEFORE anything about the intent is returned: a caller who is
    not the verified requester gets the same 404 as a missing id, so this cannot be used
    to read another operator's request. Secret values are never here: the stored request
    is already redacted, write-only fields are removed and listed by NAME, and the
    command payload itself is not returned. Only `application:deploy` create intents
    are resumable (redeploy/destroy run on the final approval with no inputs).
    """
    # Authenticated, per-requester metadata: never cached by a browser or intermediary,
    # on success or refusal.
    no_store = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    response.headers.update(no_store)
    not_found = HTTPException(status_code=404, detail="No resumable deployment request with this id",
                              headers=no_store)
    try:
        actor = commands.actor_from_request(request, role)
        row = commands.get_intent(intent_id).row
    except commands.NotFound:
        raise not_found
    except commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail(), headers=no_store)
    # A legacy row whose identities cannot be compared safely is refused BEFORE the owner
    # comparison (which could otherwise match a case-folded subject). Code + message only.
    try:
        commands.require_comparable_identity(row)
    except commands.RequiresNewApproval as e:
        raise HTTPException(status_code=409, detail={"code": e.code, "message": e.message}, headers=no_store)
    if commands.normalize_principal(row.get("requested_by")) != commands.normalize_principal(actor.principal):
        raise not_found
    payload = commands.payload_of(row)
    if row.get("command_action") != _DEPLOY_ACTION or payload.get("op") not in RESUMABLE_OPS:
        raise not_found
    write_only = commands.write_only_fields(row)
    req = dict(payload.get("request") or {})
    req["parameters"] = {
        k: v for k, v in (req.get("parameters") or {}).items() if v != _WRITE_ONLY
    }
    req = {k: v for k, v in req.items() if v != _WRITE_ONLY}
    public = commands.public_row(row)
    return {
        "approval_request_id": intent_id,
        "status": public.get("effective_status") or row.get("status"),
        "execution_state": row.get("execution_state", commands.EXEC_NONE),
        "effective_execution_state": public.get("effective_execution_state"),
        "idempotency_key": row.get("idempotency_key"),
        "write_only_fields": write_only,
        "request": req,
        "required_role": row.get("required_role"),
        "quorum": int(row.get("quorum") or 1),
        "approvals_count": int(row.get("approvals_count") or 0),
        "expires_at": row.get("expires_at"),
        "policy_name": row.get("policy_name", ""),
        "deployment_id": (row.get("execution_result") or {}).get("deployment_id"),
        # Server-owned route descriptor: the client resubmits to the route this op names
        # (a fixed client table), never to a URL taken from data.
        "route": payload.get("op"),
    }


@router.get("/templates/{template_id}/dependencies")
def get_template_dependencies(template_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    catalog = get_catalog()
    template = catalog.get_template(template_id)
    if not template:
        raise HTTPException(status_code=404, detail="Template not found")

    if not template.metadata.dependencies:
        return []

    svc = get_deploy_svc()
    result = []
    for dep_id in template.metadata.dependencies:
        dep_template = catalog.get_template(dep_id)
        deployments = svc.list_deployments(template_id=dep_id)
        active = [d for d in deployments if d.status in (
            "delivered", "deployed",
            DeploymentStatus.DELIVERED.value, DeploymentStatus.DEPLOYED.value,
        )]
        # NOT masked, and that is not an oversight - see get_deployment_status below for
        # the route that is. These values are INPUTS, not display: `DeploymentCreate.tsx`
        # copies every entry into `form.parameters` and POSTs them to /deployments, where
        # they become the terraform tfvars of the dependent deploy (the same merge
        # `resolve_dependencies` performs server-side). `foundation-stack` publishes
        # `vpc_id`, `private_subnet_ids`, `security_group_id`, `langfuse_host` and
        # `langfuse_secret_name` here precisely so a dependent template can be wired to
        # them. Masking any of those would hand terraform asterisks and the deploy would
        # fail inside CodeBuild. Anyone narrowing this must move the prefill server-side
        # first.
        outputs = {}
        if active:
            latest = sorted(active, key=lambda d: d.created_at, reverse=True)[0]
            outputs = latest.outputs or {}
        result.append({
            "template_id": dep_id,
            "name": dep_template.metadata.name if dep_template else dep_id,
            "has_active_deployment": len(active) > 0,
            "outputs": outputs,
        })
    return result


@router.get("/{deployment_id}/status")
def get_deployment_status(deployment_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    """Return current deployment status, history, outputs, and error info.

    Reads directly from DynamoDB for <500ms response time.

    `outputs` IS MASKED HERE TOO, and this route is the reason the mask had to be callable
    outside the model. It hand-builds its body, so `DeploymentResponse`'s validators never
    run on it - and it is not a minor path: `DeploymentDetail.tsx` polls it every 5s and
    OVERWRITES the outputs it already loaded from GET /deployments/{id} with whatever this
    returns. Masking only the model would have left the same map published masked on three
    routes and raw on the fourth, feeding the same component.

    Not applied to GET /deployments/templates/{id}/dependencies, deliberately: those
    outputs are not shown, they are turned into the NEXT deployment's terraform parameters
    (`DeploymentCreate.tsx` copies every entry into `form.parameters`, and
    `resolve_dependencies` does the same server-side). A masked `vpc_id` there would reach
    terraform as asterisks.
    """
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    return {
        "deployment_id": deployment.deployment_id,
        "status": deployment.status if isinstance(deployment.status, str) else deployment.status.value,
        "status_history": [entry.dict() for entry in deployment.status_history],
        "outputs": mask_outputs(deployment.outputs),
        "failed_stage": deployment.failed_stage,
        "error_message": deployment.error_message,
        "build_id": deployment.build_id,
    }


@router.get("/{deployment_id}/logs")
def get_deployment_logs(deployment_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    """Retrieve CodeBuild execution logs for a deployment.

    Returns 404 if no build_id is associated with the deployment.
    """
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    if not deployment.build_id:
        raise HTTPException(status_code=404, detail="No build logs available for this deployment")

    try:
        pipeline_svc = get_pipeline_svc()
        logs = pipeline_svc.get_build_logs(deployment.build_id)
        return {"deployment_id": deployment_id, "build_id": deployment.build_id, "logs": logs}
    except Exception:
        detail = _client_safe_error("Failed to retrieve logs", deployment_id)
        raise HTTPException(status_code=500, detail=detail)


def _owned_output(read: Callable[[], Any]) -> Any:
    """A value `services.output_ownership` accepts, or 409: the build named someone else's."""
    try:
        return read()
    except output_ownership.NotOwned as exc:
        raise HTTPException(status_code=409, detail=exc.detail)


@router.get("/{deployment_id}/runtime-logs")
def get_runtime_logs(deployment_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    """Tail AgentCore runtime APPLICATION_LOGS for a deployment.

    Requires the deployment to have been provisioned with
    enable_agentcore_observability=true (which sets agentcore_log_group_name in
    its outputs). Returns 404 if observability isn't enabled on the deployment.
    """
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    outputs = deployment.outputs or {}
    log_group = _owned_output(output_ownership.of(svc, deployment).log_group)
    if not log_group:
        raise HTTPException(
            status_code=404,
            detail="AgentCore observability is not enabled for this deployment.",
        )

    try:
        pipeline_svc = get_pipeline_svc()
        logs = pipeline_svc.get_runtime_logs(log_group)
        return {
            "deployment_id": deployment_id,
            "log_group": log_group,
            "fleet_dashboard_url": safe_https_url(outputs.get("fleet_dashboard_url")),
            "observability_console_url": safe_https_url(outputs.get("agentcore_observability_console_url")),
            "logs": logs,
        }
    except Exception:
        detail = _client_safe_error("Failed to retrieve runtime logs", deployment_id)
        raise HTTPException(status_code=500, detail=detail)


def _existing_facts(op: str, deployment: Deployment) -> Dict[str, Any]:
    """What a redeploy or destroy acts on, for the approver. Approved with the request."""
    template = None if teardown.is_foundry(deployment) else get_catalog().get_template(deployment.template_id)
    named = {k: getattr(deployment, k) for k in (
        "deployment_name", "template_id", "framework_id", "iac_type", "aws_region", "target_account_id", "target_role_arn")}
    if teardown.is_foundry(deployment):
        named["use_case_name"] = _foundry_source_names(deployment)[0]
    facts: Dict[str, Any] = {"existing": {**{k: v for k, v in named.items() if v}, "status": teardown.status_of(deployment)}}
    if op == "destroy":
        facts["teardown"] = teardown.method(deployment, template)
    elif template:
        facts.update(_require_released_gateway_image(template, deployment.parameters))
    return deploy_inputs.snapshot(facts)


def _existing_revision(payload: Dict[str, Any]) -> str:
    """`_deployment_revision` plus the facts the approver saw. They must still be true, and a
    request from before they were recorded does not run."""
    base = _deployment_revision(payload)
    facts = _existing_facts(payload["op"], get_deploy_svc().get_deployment(payload["deployment_id"]))
    if payload.get("server") != facts:
        raise commands.RequiresNewApproval("the deployment or its gateway image is not the one this request describes; "
                                           "nothing was written, a new approval is required")
    return commands.revision_of({"deployment": base, "facts": facts})


@router.post("/{deployment_id}/destroy", status_code=200)
def destroy_deployment(
    deployment_id: str,
    request: Request = None,
    _=RBACDepends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Initiate the offboarding/destroy pipeline for a DEPLOYED or FAILED deployment.

    Returns 409 Conflict in two cases, both of which leave the record untouched:

    * the deployment is in neither DEPLOYED nor FAILED status;
    * its template declares no lifecycle jobs, so there is no destroy path to run. The
      body then distinguishes "infrastructure was provisioned and must be removed another
      way", "nothing was ever provisioned" and "the record cannot say which" — see
      `_no_destroy_path_refusal`.

    Secure T04: after those read-only checks the destroy is an `application:delete`
    command. The seeded policy requires approval, so this normally returns 202 and the
    teardown runs when quorum is reached; nothing is repackaged or started before that.
    """
    deployment = _destroy_preflight(deployment_id)
    payload = {"op": "destroy", "deployment_id": deployment.deployment_id, "server": _existing_facts("destroy", deployment)}
    outcome = _gate_existing(request, _, idempotency_key, _DELETE_ACTION, deployment, payload)
    if not isinstance(outcome, Deployment):
        return outcome
    return DeploymentResponse(**outcome.dict())


def _gate_existing(request, role, idempotency_key, action, deployment, payload):
    try:
        intent = commands.prepare_command(
            commands.actor_from_request(request, role),
            action,
            deployment.template_id or "unknown",
            _existing_revision(payload),
            _idempotency_key(idempotency_key),
            payload=payload,
            label=deployment.deployment_name,
            justification=f"{payload['op'].title()} deployment {deployment.deployment_id}",
            # Off the STORED record, so a redeploy/destroy decision carries the
            # attribution that was actually persisted.
            scope_use_case_id=deployment.scope_use_case_id,
        )
    except commands.CommandError as e:
        raise _gate_http(e)
    return _run_intent(intent)


def _destroy_preflight(deployment_id: str):
    """Read-only checks shared by the gate and the executor. Raises HTTPException."""
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    current_status = DeploymentStatus(deployment.status)
    if current_status not in (DeploymentStatus.DEPLOYED, DeploymentStatus.FAILED):
        raise HTTPException(
            status_code=409,
            detail=f"Cannot destroy deployment in '{current_status.value}' status. Only DEPLOYED or FAILED deployments can be destroyed.",
        )
    _require_destroyable(deployment, svc)
    _refuse_existing_build(deployment, destroying=True)
    refusal = state_lock.check_record(svc, deployment, "destroy")
    if refusal:
        raise HTTPException(status_code=409, detail=refusal)
    return deployment


def _require_destroyable(deployment, svc) -> None:
    """Whether the platform can tear this record down, whatever its status. Raises HTTPException.
    Read-only: `cli.teardown_inventory` runs it over every record."""
    if not (deployment.template_id and deployment.template_id.startswith("foundry-")):
        template = get_catalog().get_template(deployment.template_id)
        if not template:
            raise HTTPException(status_code=404, detail=f"Template not found: {deployment.template_id}")
        if not has_pipeline_jobs(template):
            verdict, detail = _no_destroy_path_refusal(deployment, template)
            logger.warning(
                "Refusing destroy of deployment %s: template %s declares no pipeline jobs "
                "(provisioning evidence: %s)",
                deployment.deployment_id,
                template.metadata.id,
                verdict.value,
            )
            raise HTTPException(status_code=409, detail=detail)
        refusal = teardown.template_refusal(deployment, template, _legacy_raw_secrets(deployment, template))
    else:
        refusal = teardown.foundry_refusal(deployment, teardown.all_records(svc))
    if refusal:
        logger.warning("Refusing destroy of deployment %s: %s", deployment.deployment_id, refusal["code"])
        raise HTTPException(status_code=409, detail=refusal)


def _execute_destroy(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    deployment_id = lease.payload["deployment_id"]
    try:
        _destroy_preflight(deployment_id)
    except HTTPException as e:
        raise commands.DefinitiveFailure(str(e.detail), status_code=e.status_code)
    deployment = _destroy_now(deployment_id)
    return {"deployment_id": deployment_id, "execution_arn": deployment.execution_arn or "", "_deployment": deployment}


def _claim_state(svc, deployment: Deployment, action: str) -> "state_lock.Lease":
    """The lease of one run, taken before anything the run shares is written."""
    try:
        return state_lock.admit(svc, deployment, action=action)
    except state_lock.StateLockRefused as e:
        raise commands.DefinitiveFailure(str(e.detail), status_code=409)


def _destroy_now(deployment_id: str) -> Deployment:
    """The teardown itself. Only reachable through a claimed `application:delete` lease,
    after `_destroy_preflight` re-ran its read-only checks."""
    deploy_admission.require((deploy_admission.ACTION_DELETE,), deployment_id=deployment_id)
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    # Foundry use cases use a synthetic template_id (foundry-<use_case>) that
    # doesn't resolve via the standard template catalog. Their deploys also
    # build the SFN input by hand (see applications.py). Match that here so
    # the UI Destroy button works for all 35 Foundry use cases — without this
    # branch, destroy silently fails at catalog.get_template() below.
    is_foundry = deployment.template_id and deployment.template_id.startswith("foundry-")

    # Claimed before packaging: the archive key is the one a running execution reads.
    lease = _claim_state(svc, deployment, "destroy")
    with lease.unless_started():
        # Package first, from the sources in this image. The archive left in S3 by an earlier
        # request is never run, and a packaging failure changes nothing.
        try:
            s3_svc = get_s3_svc()
            if is_foundry:
                use_case_name, pattern_id = _foundry_source_names(deployment)
                record_bundle(deployment, upload_bundle(
                    s3_svc.s3, deployment.s3_bucket, f"deployments/{deployment.deployment_id}/{use_case_name}.zip",
                    foundry_bundle.build(use_case_name, pattern_id)))
            else:
                # Template existence and the teardown support were checked in `_destroy_preflight`
                # (before approval AND again before this teardown).
                template = get_catalog().get_template(deployment.template_id)
                pattern = template.get_deployment_pattern(deployment.iac_type)
                record_bundle(deployment, s3_svc.deliver_template(
                    template_path=template.path,
                    template_id=deployment.template_id,
                    deployment_id=deployment.deployment_id,
                    iac_path=(pattern.path if pattern and pattern.path else "iac/terraform"),
                    parameters=deployment.parameters,
                    s3_bucket=deployment.s3_bucket,
                ))
        except Exception:
            detail = _client_safe_error("Destroy packaging failed", deployment_id)
            raise _with_result(HTTPException(status_code=500, detail=detail), deployment_id)

    try:
        pipeline_svc = get_pipeline_svc()
        if is_foundry:
            sf_input = {
                "deployment_id": deployment.deployment_id,
                "template_id": deployment.template_id,
                "deployment_name": deployment.deployment_name,
                "iac_type": deployment.iac_type or "terraform",
                "framework_id": deployment.framework_id,
                "aws_region": deployment.aws_region,
                "s3_bucket": deployment.s3_bucket,
                "s3_key": deployment.s3_key,
                "s3_sha256": deployment.s3_sha256,
                "parameters": teardown.build_parameters(deployment),
                "target_account_id": None,
                "target_role_arn": None,
                "action": "destroy",
                "job": {
                    "name": "offboarding",
                    "incoming_event": f"{use_case_name}_offboarding_request",
                    "outgoing_event": f"{use_case_name}_offboarding_success",
                },
            }
            execution_arn = state_lock.start(
                pipeline_svc.sfn_client, svc, deployment, action="destroy",
                state_machine_arn=pipeline_svc.state_machine_arn,
                name=f"destroy-{deployment.deployment_id}-{int(time.time())}", sf_input=sf_input, lease=lease,
            )["executionArn"]
        else:
            execution_arn = pipeline_svc.start_destroy_pipeline(deployment, template, lease=lease)
        bundle = (deployment.s3_key, deployment.s3_sha256)
        deployment = svc.update_status(deployment.deployment_id, DeploymentStatus.DESTROYING, "Destroy pipeline started")
        deployment.execution_arn = execution_arn
        deployment.s3_key, deployment.s3_sha256 = bundle
        svc.table.put_item(Item=svc._to_item(deployment))
    except Exception:
        # The traceback in the log distinguishes the branches; the caller does not need to.
        detail = _fail_deployment(svc, deployment.deployment_id, "Destroy pipeline failed")
        raise HTTPException(status_code=500, detail=detail)

    return deployment


@router.post("/{deployment_id}/redeploy", status_code=200)
def redeploy_deployment(
    deployment_id: str,
    request: Request = None,
    _=RBACDepends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Re-trigger the deployment pipeline for a DEPLOYED or FAILED deployment.

    Secure T04: gated as `application:deploy` (op=redeploy) before repackaging."""
    deployment, _template = _redeploy_preflight(deployment_id)
    payload = {"op": "redeploy", "deployment_id": deployment.deployment_id, "server": _existing_facts("redeploy", deployment)}
    outcome = _gate_existing(request, _, idempotency_key, _DEPLOY_ACTION, deployment, payload)
    if not isinstance(outcome, Deployment):
        return outcome
    return DeploymentResponse(**outcome.dict())


def _redeploy_preflight(deployment_id: str):
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")
    _refuse_app_factory(deployment.template_id)

    current_status = DeploymentStatus(deployment.status)
    if current_status not in (DeploymentStatus.DEPLOYED, DeploymentStatus.FAILED):
        raise HTTPException(
            status_code=409,
            detail=f"Cannot redeploy from '{current_status.value}' status. Only DEPLOYED or FAILED deployments can be redeployed.",
        )

    template = get_catalog().get_template(deployment.template_id)
    if not template:
        raise HTTPException(status_code=404, detail=f"Template not found: {deployment.template_id}")
    _refuse_existing_build(deployment)
    legacy = _legacy_raw_secrets(deployment, template)
    if legacy:
        # Redeploy re-packages the stored parameters: it would write a NEW plaintext
        # archive of a raw secret. Refused until the record is migrated to references
        # (secure.secrets.plan_legacy_secret_migration). Names only, never values.
        raise HTTPException(status_code=409, detail={
            "code": "legacy_raw_secret_migration_required",
            "message": "This deployment stores raw secret inputs from before secret references; migrate it before redeploying.",
            "fields": [deploy_inputs.label(n) for n in legacy],
        })
    unused = _other_project_name(template, deployment.parameters or {})
    if unused:
        # The build refuses it too. The stored value is corrected by an operator, not dropped here.
        raise HTTPException(status_code=409, detail={
            "code": "fixed_project_name_migration_required",
            "message": f"{unused} See docs/secure-teardown-runbook.md before redeploying.",
        })
    refusal = state_lock.check_record(svc, deployment, "deploy")
    if refusal:
        raise HTTPException(status_code=409, detail=refusal)
    return deployment, template


def _execute_redeploy(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    deployment_id = lease.payload["deployment_id"]
    try:
        deployment, template = _redeploy_preflight(deployment_id)
        _require_released_gateway_image(template, deployment.parameters)
    except HTTPException as e:
        raise commands.DefinitiveFailure(str(e.detail), status_code=e.status_code)
    return redeploy_now(deployment, template)  # requires the claimed lease for this deployment


def redeploy_now(deployment, template) -> Dict[str, Any]:
    """Repackage `deployment` (with its CURRENT `parameters`) and start the pipeline.

    Shared by the approved redeploy and the approved guardrail rollout
    (secure.guardrails, `guardrail:deploy` op=rollout), so both go through one packaging and
    pipeline path. Callers run their own approval and preflight first.

    Admission (F1): repackaging and the pipeline start need a claimed lease that covers
    THIS deployment: an application redeploy, or a guardrail rollout admitted through
    `deploy_admission.rollout` for exactly this deployment id."""
    deployment_id = deployment.deployment_id
    deploy_admission.require(deploy_admission.REDEPLOY_ACTIONS, deployment_id=deployment_id)
    if _legacy_raw_secrets(deployment, template):
        # The guardrail rollout does not pass through `_redeploy_preflight`.
        raise commands.DefinitiveFailure("legacy_raw_secret_migration_required", status_code=409)
    try:
        _refuse_existing_build(deployment)
    except HTTPException as e:
        raise commands.DefinitiveFailure(e.detail["message"], status_code=409) from None
    svc = get_deploy_svc()

    lease = _claim_state(svc, deployment, "deploy")
    with lease.unless_started():
        # Re-package template to S3
        try:
            s3_svc = get_s3_svc()
            pattern = template.get_deployment_pattern(deployment.iac_type)
            s3_key = s3_svc.deliver_template(
                template_path=template.path,
                template_id=deployment.template_id,
                deployment_id=deployment.deployment_id,
                iac_path=(pattern.path if pattern and pattern.path else "iac/terraform"),
                parameters=deployment.parameters,
                s3_bucket=deployment.s3_bucket,
            )
            record_bundle(deployment, s3_key)
        except Exception:
            detail = _client_safe_error("Redeploy packaging failed", deployment_id)
            raise _with_result(HTTPException(status_code=500, detail=detail), deployment_id)

        # Reset status to PENDING then advance through pipeline
        deployment.status = DeploymentStatus.PENDING
        deployment.error_message = None
        deployment.failed_stage = None
        deployment.outputs = {}
        deployment.status_history.append(
            StatusHistoryEntry(
                status=DeploymentStatus.PENDING.value,
                timestamp=datetime.utcnow().isoformat(),
                message="Redeployment initiated",
            )
        )
        svc.table.put_item(Item=svc._to_item(deployment))

    try:
        pipeline_svc = get_pipeline_svc()
        execution_arn = pipeline_svc.start_pipeline(deployment, template, lease=lease)
        deployment.execution_arn = execution_arn
        svc.table.put_item(Item=svc._to_item(deployment))
    except Exception:
        detail = _client_safe_error("Redeploy pipeline start failed", deployment_id)
        raise _with_result(HTTPException(status_code=500, detail=detail), deployment_id)

    return {"deployment_id": deployment_id, "execution_arn": deployment.execution_arn or "", "_deployment": deployment}


deploy_admission.register_op("redeploy", _execute_redeploy, _existing_revision)
deploy_admission.register_delete(_execute_destroy, _existing_revision)


class TestDeploymentRequest(BaseModel):
    payload: Dict[str, Any]


def _cleanup_stale_results() -> None:
    """Remove test results older than TTL to prevent memory leaks."""
    now = time.time()
    with _test_results_lock:
        stale_keys = [
            k for k, v in _test_results.items()
            if now - v.get("started_at_epoch", now) > _TEST_RESULT_TTL_SECONDS
        ]
        for k in stale_keys:
            del _test_results[k]


def _run_agentcore_test(test_id: str, runtime_arn: str, region: str, payload: dict, deployment_id: str) -> None:
    """Background worker that invokes AgentCore and stores the result."""
    start_time = time.time()
    try:
        # Configure extended timeout for long-running orchestrator operations (e.g., legacy_migration with "full" scope)
        agentcore_config = Config(
            read_timeout=600,  # 10 minutes - allows multi-agent parallel orchestrators to complete
            connect_timeout=10
        )
        agentcore_client = aws_clients.client("bedrock-agentcore", region, config=agentcore_config)
        payload_bytes = json.dumps(payload).encode("utf-8")

        response = agentcore_client.invoke_agent_runtime(
            agentRuntimeArn=runtime_arn,
            payload=payload_bytes,
        )

        result_text = ""
        for key in ("response", "body", "output"):
            if key in response:
                val = response[key]
                if hasattr(val, "read"):
                    result_text = val.read().decode("utf-8")
                    break
                elif isinstance(val, bytes):
                    result_text = val.decode("utf-8")
                    break
                elif isinstance(val, str):
                    result_text = val
                    break
                else:
                    result_text = json.dumps(val, default=str)
                    break

        if not result_text:
            resp_copy = {k: v for k, v in response.items() if k != "ResponseMetadata"}
            result_text = json.dumps(resp_copy, default=str)

        duration_ms = int((time.time() - start_time) * 1000)

        with _test_results_lock:
            _test_results[test_id].update({
                "status": "completed",
                "success": True,
                "response": result_text or "No response content",
                "duration_ms": duration_ms,
            })

    except Exception as e:
        duration_ms = int((time.time() - start_time) * 1000)
        error_msg = str(e)
        logger.error(f"AgentCore invocation failed for {deployment_id}: {error_msg}")

        with _test_results_lock:
            _test_results[test_id].update({
                "status": "completed",
                "success": False,
                "error": error_msg,
                "duration_ms": duration_ms,
            })


@router.post("/{deployment_id}/test", status_code=202)
def test_deployment(deployment_id: str, req: TestDeploymentRequest, _=RBACDepends(require_role(Role.OPERATOR))):
    """Start an async AgentCore runtime invocation and return a test_id for polling."""
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    current_status = deployment.status if isinstance(deployment.status, str) else deployment.status.value
    if current_status != "deployed":
        raise HTTPException(status_code=409, detail=f"Deployment is in '{current_status}' status. Only deployed runtimes can be tested.")

    outputs = deployment.outputs or {}
    runtime_arn = outputs.get("agentcore_runtime_arn") or outputs.get("runtime_arn")
    if not runtime_arn:
        raise HTTPException(status_code=400, detail="No runtime ARN found in deployment outputs. The deployment may not use AgentCore.")

    _owned_output(lambda: output_ownership.of(svc, deployment).runtime_arn(runtime_arn))
    region = deployment.aws_region or settings.AWS_REGION

    _cleanup_stale_results()

    test_id = str(uuid.uuid4())
    with _test_results_lock:
        _test_results[test_id] = {
            "test_id": test_id,
            "status": "running",
            "started_at_epoch": time.time(),
        }

    _executor.submit(_run_agentcore_test, test_id, runtime_arn, region, req.payload, deployment_id)

    return {"test_id": test_id, "status": "running"}


@router.get("/{deployment_id}/test/{test_id}", status_code=200)
async def get_test_result(deployment_id: str, test_id: str, _=RBACDepends(require_role(Role.OPERATOR))):
    """Poll for the result of an async test invocation.

    OPERATOR, not VIEWER, and raised deliberately: every writer of `_test_results` is
    OPERATOR (`test_deployment`, `run_test_script`), so a VIEWER-gated read let the lowest
    role we have collect the output of an action it cannot take. What it collects is not
    innocuous - the AgentCore invoke path stores `str(e)` under "error" and the script path
    appends `str(e)` to raw subprocess stdout, so an AccessDenied there is AWS's "User:
    <caller arn> is not authorized to perform: ..." naming the account and the task role.

    Matching the reader to the writers is the fix rather than scrubbing those two strings,
    because an operator debugging why their own agent invocation failed is exactly who that
    text is for - "not authorized to perform bedrock-agentcore:InvokeAgentRuntime" IS the
    diagnosis. Redacting it would have cost the feature its point to close a hole that
    only existed because the role was wrong.
    """
    _cleanup_stale_results()

    with _test_results_lock:
        result = _test_results.get(test_id)

    if result is None:
        raise HTTPException(status_code=404, detail="Test result not found. It may have expired.")

    return result


@router.post("/{deployment_id}/upload-test-data", status_code=200)
async def upload_test_data(deployment_id: str, file: UploadFile = FastAPIFile(...), _=RBACDepends(require_role(Role.OPERATOR))):
    """Upload a test data file to the deployment's S3 data bucket.

    `async def` ON PURPOSE — the only async handler left in this module. `UploadFile.read`
    is genuinely awaitable, so this one cannot become a plain `def` like its neighbours.
    Everything else here is synchronous AWS work and is pushed to a thread explicitly:
    `get_deployment` is a DynamoDB read and `put_object` uploads the whole file body, so
    inline they would hold the single event loop for the length of the upload. Measured
    cost of that mistake elsewhere in this app: one 52.7s request made GET /ping time out.
    """
    svc = get_deploy_svc()
    deployment = await asyncio.to_thread(svc.get_deployment, deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    bucket, owner = await asyncio.to_thread(_owned_output, output_ownership.of(svc, deployment).data_bucket)
    if not bucket:
        raise HTTPException(status_code=400, detail="No S3 bucket found for this deployment.")

    s3_key = f"test-data/{deployment_id}/{file.filename}"

    try:
        contents = await file.read()

        def _put() -> None:
            s3_client = aws_clients.client("s3", deployment.aws_region or settings.AWS_REGION)
            s3_client.put_object(Bucket=bucket, Key=s3_key, Body=contents, ExpectedBucketOwner=owner)

        await asyncio.to_thread(_put)
        logger.info(f"Uploaded test data to s3://{bucket}/{s3_key}")
        return {"s3_key": s3_key}
    except Exception:
        detail = _client_safe_error("Test data upload failed", deployment_id)
        raise HTTPException(status_code=500, detail=detail)


class RunScriptRequest(BaseModel):
    script_type: str = "agentcore"


def _run_test_script_bg(test_id: str, script_path: str, env: dict, cwd: str, deployment_id: str) -> None:
    """Background worker that runs a test script, streaming output incrementally."""
    start_time = time.time()
    accumulated_output = []
    try:
        proc = subprocess.Popen(
            ["bash", script_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=env,
            cwd=cwd,
            bufsize=1,
        )
        for line in iter(proc.stdout.readline, ''):
            accumulated_output.append(line)
            with _test_results_lock:
                _test_results[test_id]["output"] = ''.join(accumulated_output)
        proc.stdout.close()
        proc.wait(timeout=300)
        duration_ms = int((time.time() - start_time) * 1000)
        with _test_results_lock:
            _test_results[test_id].update({
                "status": "completed",
                "success": proc.returncode == 0,
                "output": ''.join(accumulated_output),
                "exit_code": proc.returncode,
                "duration_ms": duration_ms,
            })
    except subprocess.TimeoutExpired:
        proc.kill()
        duration_ms = int((time.time() - start_time) * 1000)
        with _test_results_lock:
            _test_results[test_id].update({
                "status": "completed",
                "success": False,
                "output": ''.join(accumulated_output) + "\nScript execution timed out after 300 seconds.",
                "exit_code": -1,
                "duration_ms": duration_ms,
            })
    except Exception as e:
        duration_ms = int((time.time() - start_time) * 1000)
        logger.error(f"Script execution failed for {deployment_id}: {e}")
        with _test_results_lock:
            _test_results[test_id].update({
                "status": "completed",
                "success": False,
                "output": ''.join(accumulated_output) + f"\n{str(e)}",
                "exit_code": -1,
                "duration_ms": duration_ms,
            })


@router.post("/{deployment_id}/run-script", status_code=202)
def run_test_script(deployment_id: str, req: RunScriptRequest, _=RBACDepends(require_role(Role.OPERATOR))):
    """Start async test script execution and return a test_id for polling."""
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    use_case_name = deployment.template_id.replace("foundry-", "")
    framework = deployment.framework_id or "langchain_langgraph"
    region = deployment.aws_region or settings.AWS_REGION
    outputs = deployment.outputs or {}
    runtime_arn = outputs.get("agentcore_runtime_arn") or outputs.get("runtime_arn", "")
    _owned_output(lambda: output_ownership.of(svc, deployment).runtime_arn(runtime_arn))

    from pathlib import Path
    fsi_root = Path(settings.FOUNDRY_USE_CASES_PATH).parent

    script_name = f"test_{req.script_type}.sh"
    script_path = fsi_root / "scripts" / "use_cases" / use_case_name / "test" / script_name

    if not script_path.exists():
        raise HTTPException(status_code=404, detail=f"Test script not found: {script_path}")

    env = os.environ.copy()
    env["USE_CASE_ID"] = use_case_name
    env["FRAMEWORK"] = framework
    env["AWS_REGION"] = region
    env["RUNTIME_ARN"] = runtime_arn
    env["PROJECT_ROOT"] = str(fsi_root.parent)

    _cleanup_stale_results()
    test_id = str(uuid.uuid4())
    with _test_results_lock:
        _test_results[test_id] = {
            "test_id": test_id,
            "status": "running",
            "started_at_epoch": time.time(),
        }

    _executor.submit(_run_test_script_bg, test_id, str(script_path), env, str(fsi_root), deployment_id)

    return {"test_id": test_id, "status": "running"}


@router.get("/{deployment_id}/sample-data", status_code=200)
def get_sample_data(deployment_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    """Return sample test data for the deployment's use case."""
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    use_case_name = deployment.template_id.replace("foundry-", "")

    from pathlib import Path
    fsi_root = Path(settings.FOUNDRY_USE_CASES_PATH).parent
    samples_dir = fsi_root / "data" / "samples" / use_case_name

    if not samples_dir.exists():
        raise HTTPException(status_code=404, detail=f"No sample data found for use case: {use_case_name}")

    json_files = sorted(globmod.glob(str(samples_dir / "**" / "*.json"), recursive=True))
    if not json_files:
        raise HTTPException(status_code=404, detail=f"No sample JSON files found for use case: {use_case_name}")

    try:
        with open(json_files[0], "r", encoding="utf-8") as f:
            data = json.load(f)
        return data
    except Exception:
        # Not a boto3 call - this one reads a file off the image, so `str(e)` would hand
        # back an absolute container path instead of an ARN. Same treatment: a path is
        # free reconnaissance and tells the operator nothing the traceback does not.
        detail = _client_safe_error("Failed to read sample data")
        raise HTTPException(status_code=500, detail=detail)


@router.post("/{deployment_id}/provision-gateway", status_code=200)
def provision_gateway(deployment_id: str, _=RBACDepends(require_role(Role.OPERATOR))):
    """Provision a dedicated gateway for a deployed use case and attach to its runtime."""
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")
    # Allow both "deployed" and "deploying" — CodeBuild post_build calls this while
    # status is still DEPLOYING (Step Function sets DEPLOYED after build completes)
    if deployment.status not in ("deployed", "deploying"):
        return {"status": "skipped", "reason": f"Not deployed (status={deployment.status})"}

    svc._provision_gateway(deployment)

    # Re-read to get updated outputs
    deployment = svc.get_deployment(deployment_id)
    outputs = deployment.outputs or {}
    return {
        "status": "ok",
        "gateway_id": outputs.get("gateway_id"),
        "gateway_url": outputs.get("gateway_url"),
        "gateway_name": outputs.get("gateway_name"),
    }


@router.get("/{deployment_id}", response_model=DeploymentResponse)
def get_deployment(deployment_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")
    return DeploymentResponse(**deployment.dict())


@router.get("/{deployment_id}/source-zip")
def get_deployment_source_zip(
    deployment_id: str,
    _=RBACDepends(require_role(Role.VIEWER)),
):
    """Return a presigned URL to download the generated source zip.

    Only available for app-factory deployments that completed successfully.
    """
    svc = get_deploy_svc()
    deployment = svc.get_deployment(deployment_id)
    if not deployment:
        raise HTTPException(status_code=404, detail="Deployment not found")

    if not (deployment.template_id or "").startswith("app-factory-"):
        raise HTTPException(
            status_code=404,
            detail="Source download is only available for App Factory deployments",
        )

    bucket, key = _owned_output(output_ownership.of(svc, deployment).source_zip)
    if not key:
        raise HTTPException(
            status_code=404,
            detail="Generated source zip not found for this deployment",
        )

    try:
        # Measured BEFORE the client is built, so one `credentials()` read covers both.
        # `ExpiresIn=900` used to be a flat literal, which is a promise this endpoint
        # cannot keep under a scoped role: S3 stops honouring a presigned URL the moment
        # the credentials that signed it expire, so the real lifetime is
        # min(900, credential time remaining) - as little as ~600s just before a refresh.
        # The failure surfaces later, as a signature error at click time, where it reads
        # as a broken link rather than as an expiry. Raising the number would not extend
        # the credential; it would only widen the gap. See aws_clients.presign_lifetime.
        lifetime = aws_clients.presign_lifetime(900)
        s3 = aws_clients.client("s3", settings.AWS_REGION)
        url = s3.generate_presigned_url(
            "get_object",
            Params={"Bucket": bucket, "Key": key},
            ExpiresIn=lifetime.effective_s,
        )
    except Exception as e:
        logger.error(f"Failed to presign source zip for {deployment_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate download URL")

    return {
        "download_url": url,
        "s3_bucket": bucket,
        "s3_key": key,
        # The true lifetime, in the RESPONSE rather than in a comment: the caller holding
        # the URL is the one who finds out it stopped working. `expires_at` is null when
        # the signing credentials' expiry is not measurable (the ambient path) - a derived
        # `now + 900` there would be a fabricated expiry, and `note` says so instead.
        "expires_in_seconds": lifetime.effective_s,
        "expires_at": lifetime.expires_at.isoformat() if lifetime.expires_at else None,
        "note": lifetime.note,
    }
