"""Frontier Agents (AaaS) deployment API routes.

Drives the `/aaas/aws-agents/*` product area. Today the catalog has a single
entry (AWS DevOps Agent). The deploy flow is same-account and mirrors FSI
Foundry: package the IaC directory to S3, then kick off the shared Step
Functions pipeline with action=deploy and iac_type=<terraform|cdk|cloudformation>.
"""

from __future__ import annotations

import io
import json
import logging
import os
import re
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Header, HTTPException, Request, Depends as RBACDepends
from pydantic import BaseModel, Field

from core import aws_clients
from core import safe_fetch
from core.config import settings
from core.rbac import Role, authenticated_principal, require_role
from models.govern_control_audit import ControlAuditReceipt
from services.govern_control_audit_service import GovernControlAuditService
from core.safe_fetch import SafeFetchError, is_allowlistable_refusal
from core.safe_url import safe_https_url
from core.security_utils import mask_arn, mask_aws_error
from models.deployment import Deployment, DeploymentCreate, DeploymentResponse, DeploymentStatus
from secure import build_boundary, commands, deploy_admission, deploy_inputs
from services.deployment_service import DeploymentService
from services.pipeline_service import PipelineService
from services.s3_delivery_service import record_bundle, upload_bundle

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/frontier-agents", tags=["frontier-agents"])

_registry_cache: Optional[Dict[str, Any]] = None


def _get_deploy_svc() -> DeploymentService:
    def _build() -> DeploymentService:
        return DeploymentService(
            table_name=settings.DEPLOYMENTS_TABLE_NAME,
            region=settings.AWS_REGION,
        )

    return aws_clients.process_cached("frontier_agents:get_deploy_svc", _build)


def _get_pipeline_svc() -> PipelineService:
    def _build() -> PipelineService:
        # Frontier Agents run on their own dedicated Step Functions pipeline
        # (Terraform-only, no Docker/Langfuse/Foundry coupling). Fall back to
        # the shared state machine if the dedicated one isn't provisioned yet.
        arn = settings.FRONTIER_AGENTS_STATE_MACHINE_ARN or settings.STATE_MACHINE_ARN
        return PipelineService(
            state_machine_arn=arn,
            region=settings.AWS_REGION,
        )

    return aws_clients.process_cached("frontier_agents:get_pipeline_svc", _build)


def _load_registry() -> Dict[str, Any]:
    global _registry_cache
    if _registry_cache is None:
        path = settings.FRONTIER_AGENTS_REGISTRY_PATH
        if not os.path.exists(path):
            # The path goes to the log, not into the response. A 500 that prints
            # where the image keeps its files is free reconnaissance for a caller
            # and tells the operator nothing the log does not already say.
            logger.error("Frontier Agents registry not found at %s", path)
            raise HTTPException(
                status_code=500,
                detail=(
                    "Frontier Agents registry is missing from this deployment. "
                    "Check FRONTIER_AGENTS_REGISTRY_PATH and the backend logs."
                ),
            )
        with open(path, "r", encoding="utf-8") as f:
            _registry_cache = json.load(f)
    return _registry_cache


def _find_agent(agent_id: str) -> Dict[str, Any]:
    registry = _load_registry()
    for agent in registry.get("agents", []):
        if agent.get("id") == agent_id:
            return agent
    raise HTTPException(status_code=404, detail=f"Frontier agent not found: {agent_id}")


def _fail_deployment(deploy_svc: DeploymentService, deployment_id: str, summary: str) -> str:
    """Mark a deployment failed with a category and a correlation id, never the exception.

    Must be called from inside an `except` block: the traceback is what carries the
    detail an operator needs, and it goes to the log under `error_ref`.

    `error_message` is not a private field. `GET /deployments/{id}/status` returns it
    verbatim (deployments.py, the `"error_message"` key of that route's body, reachable
    by a VIEWER), so storing `str(e)` there is the same disclosure as returning it, one
    GET later. And `str(e)` is the disclosing part: botocore 1.43.10's
    ClientError.MSG_TEMPLATE is "An error occurred ({error_code}) when calling the
    {operation_name} operation{retry_info}: {error_message}" with `error_message`
    copied verbatim out of the service response - read at
    site-packages/botocore/exceptions.py, class ClientError - which for an
    AccessDenied on PutObject or StartExecution is AWS's own "User: <caller arn> is not
    authorized to perform: ... on resource: <target arn>", i.e. the account id, the
    task role and the bucket or state machine.

    The returned string is what both the record and the 500 body get, so the two agree
    and one place decides what a client may read.
    """
    error_ref = uuid.uuid4().hex[:12]
    logger.exception("%s [error_ref=%s]", summary, error_ref)
    message = (
        f"{summary} (error_ref={error_ref}). The full traceback is in the backend logs "
        "under that error_ref."
    )
    deploy_svc.update_status(
        deployment_id,
        DeploymentStatus.FAILED,
        error_message=message,
    )
    return message


# --- Response shapes ---------------------------------------------------------


class FrontierAgentParameter(BaseModel):
    name: str
    label: str
    type: str = "string"
    required: bool = False
    default: str = ""
    description: str = ""


class FrontierAgentCatalogEntry(BaseModel):
    id: str
    name: str
    description: str
    status: str
    supported_iac_types: List[str]
    coming_soon_iac_types: List[str] = Field(default_factory=list)
    parameters: List[FrontierAgentParameter] = Field(default_factory=list)
    advanced_parameters: List[FrontierAgentParameter] = Field(default_factory=list)


# --- Request shapes ----------------------------------------------------------


class FrontierAgentDeployRequest(BaseModel):
    deployment_name: str = Field(..., min_length=1, max_length=100)
    agent_id: str = Field(..., min_length=1)
    iac_type: str = Field(default="terraform")
    aws_region: str = Field(default="us-east-1")
    parameters: Dict[str, Any] = Field(default_factory=dict)


class FrontierAgentFederateRequest(BaseModel):
    """Mints a console-federation URL for a frontier agent's operator app.

    The backend assumes FRONTIER_AGENTS_FEDERATION_ROLE_ARN, exchanges the
    temp credentials for a one-time signin token via
    https://signin.aws.amazon.com/federation, and returns a URL that
    auto-signs the user into AWS console at the operator app deeplink.
    Skips the manual AWS-console sign-in step otherwise required to load
    the agent's WebApp domain.
    """
    agent_id: str = Field(..., min_length=1)
    operator_app_url: str = Field(..., min_length=10, description="The operator app URL emitted by the deploy (used as the federation Destination).")


class FrontierAgentFederateResponse(BaseModel):
    signin_url: str          # Open this first; drops the federation cookie.
    operator_app_url: str    # Open this second; works in the same browser session.
    expires_in_seconds: int
    audit: Optional[ControlAuditReceipt] = Field(
        None,
        description=(
            "The durable receipt for this credential issuance. Null ONLY if the audit "
            "write failed, in which case the credential WAS still issued and this means "
            "UNATTESTED, not un-issued — do not retry on a null here, it would mint a "
            "second credential. This endpoint changes no AWS state, which is why an "
            "earlier audit classified it as writing nothing; it nevertheless grants a "
            "human console access as the federation role, so it is recorded as a control "
            "action. The receipt deliberately contains neither the SigninToken nor the "
            "signin URL: those are the credential."
        ),
    )


# --- Routes ------------------------------------------------------------------


# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# AWS / DynamoDB / database I/O, which on the single uvicorn event loop starves every
# other request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.get("/catalog", response_model=List[FrontierAgentCatalogEntry])
def list_frontier_agents(_=RBACDepends(require_role(Role.VIEWER))):
    """Return the list of managed Frontier Agents available for deployment."""
    registry = _load_registry()
    return [FrontierAgentCatalogEntry(**a) for a in registry.get("agents", [])]


@router.get("/catalog/{agent_id}", response_model=FrontierAgentCatalogEntry)
def get_frontier_agent(agent_id: str, _=RBACDepends(require_role(Role.VIEWER))):
    """Return a single Frontier Agent's catalog entry."""
    return FrontierAgentCatalogEntry(**_find_agent(agent_id))


@router.post("/deploy", status_code=201, response_model=DeploymentResponse)
def deploy_frontier_agent(
    req: FrontierAgentDeployRequest,
    request: Request,
    role=RBACDepends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Gate, then deploy (F1). 202 while approval is pending; nothing is written before."""
    from api.routes import deployments as gate

    agent = _find_agent(req.agent_id)
    refused = build_boundary.frontier_refusal(req.iac_type)
    if refused:
        raise HTTPException(status_code=409, detail=refused)
    if req.iac_type not in agent.get("supported_iac_types", []):
        raise HTTPException(status_code=400, detail=f"IaC type '{req.iac_type}' not supported for {req.agent_id}.")
    body = req.model_dump(mode="json")

    def server() -> Dict[str, Any]:
        _checked_request({"request": body})  # before any call uses the region or a parameter
        return {_APPLICATION_FACT: _security_agent_application(req.aws_region)}

    outcome = gate.gated_deploy(
        request, role, idempotency_key, op="frontier", target=f"frontier-agents-{req.agent_id}",
        request_body=body, label=req.deployment_name,
        justification=f"Deploy Frontier Agent '{req.agent_id}' as '{req.deployment_name}'",
        server_fields=server if req.agent_id == _SECURITY_AGENT else None,
    )
    if isinstance(outcome, Deployment):
        return DeploymentResponse(**outcome.dict())
    return outcome


_SECURITY_AGENT = "aws-security"
_APPLICATION_TYPE = "AWS::SecurityAgent::Application"
_APPLICATION_FACT = "security_agent_application"
_HOSTNAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", re.IGNORECASE)


def _security_agent_application(region: str) -> Dict[str, str]:
    """The account's Security Agent Application, `{"id", "domain"}`, both "" when absent.

    It is a singleton per account, so a deploy either creates it or reuses it, and Cloud
    Control is the only authority on which. Anything but a clear answer raises: guessing
    would create a second one or bind the agent to a domain nobody approved."""
    try:
        cc = aws_clients.client("cloudcontrol", region)
        found, page = [], {}
        while True:
            page = cc.list_resources(TypeName=_APPLICATION_TYPE,
                                     **({"NextToken": page["NextToken"]} if page else {}))
            found += [d["Identifier"] for d in page.get("ResourceDescriptions") or []]
            if not page.get("NextToken"):
                break
        if not found:
            return {"id": "", "domain": ""}
        (identifier,) = found
        detail = cc.get_resource(TypeName=_APPLICATION_TYPE, Identifier=identifier)
        domain = json.loads(detail["ResourceDescription"]["Properties"])["Domain"]
        if not identifier or not _HOSTNAME.fullmatch(domain):
            raise ValueError("unusable application")
        return {"id": identifier, "domain": domain}
    except Exception as e:  # noqa: BLE001 - denied, timed out, ambiguous, malformed: all unknown
        logger.warning("Security Agent Application state is unreadable: %s", type(e).__name__)
        raise commands.RequiresNewApproval(
            "the Security Agent Application state could not be read; nothing was written, "
            "submit a new approval request once it is readable") from None


def _execute_frontier(lease) -> Dict[str, Any]:
    req = FrontierAgentDeployRequest(**deploy_inputs.approved_request("frontier", lease.payload))
    deployment = _deploy_frontier_now(req, lease.requested_by,
                                      (lease.payload.get("server") or {}).get(_APPLICATION_FACT))
    return {"deployment_id": deployment.deployment_id, "execution_arn": deployment.execution_arn or "",
            "_deployment": deployment}


def _checked_request(payload: Dict[str, Any]) -> "tuple[Dict[str, Any], Dict[str, Any], str]":
    """(registry entry, request, IaC directory), once the request is inside the contract: only
    registry parameters, single-line text, none the IaC declares sensitive, a real region.
    The values become command arguments and a tfvars file in the build, never shell text."""
    agent = _find_agent(payload["request"]["agent_id"])
    iac_dir = str(Path(settings.FRONTIER_AGENTS_PATH).parent / str(agent.get("iac_path") or "")
                  / str(payload["request"].get("iac_type") or ""))
    req = deploy_inputs.approved_request("frontier", payload, sensitive=deploy_inputs.declared_sensitive([iac_dir]))
    deploy_inputs.check_text_parameters(
        req.get("parameters") or {},
        [p["name"] for k in ("parameters", "advanced_parameters") for p in agent.get(k) or []])
    deploy_inputs.check_region(req["aws_region"])
    return agent, req, iac_dir


def _frontier_revision(payload: Dict[str, Any]) -> str:
    from api.routes.deployments import bound_revision

    agent, req, iac_dir = _checked_request(payload)
    if req["agent_id"] == _SECURITY_AGENT:
        approved = (payload.get("server") or {}).get(_APPLICATION_FACT)
        if _security_agent_application(req["aws_region"]) != approved:
            raise commands.RequiresNewApproval(
                "the Security Agent Application changed after this request; nothing was written, "
                "a new approval is required")
    return bound_revision(payload, paths=[iac_dir], extra={"agent": agent})


def _deploy_frontier_now(req: "FrontierAgentDeployRequest", created_by: str,
                         application: Optional[Dict[str, str]] = None) -> Deployment:
    """Deploy a Frontier Agent into the control-plane AWS account.

    Packages the agent's IaC directory (aaas/frontier_agents/{id}/iac/{iac_type}/)
    to S3, creates a deployment record, and kicks off the shared Step Functions
    pipeline with action=deploy. `application` is the approved Security Agent Application
    fact (`_security_agent_application`), required for the agent that owns it.
    """
    agent = _find_agent(req.agent_id)
    refused = build_boundary.frontier_refusal(req.iac_type)
    if refused:
        raise commands.DefinitiveFailure(refused["message"], status_code=409)

    supported = agent.get("supported_iac_types", [])
    if req.iac_type not in supported:
        raise HTTPException(
            status_code=400,
            detail=f"IaC type '{req.iac_type}' not supported for {req.agent_id}. Supported: {supported}",
        )

    # Resolve the agent's IaC directory on disk.
    rel_iac_dir = agent.get("iac_path")
    if not rel_iac_dir:
        raise HTTPException(
            status_code=500,
            detail=f"Registry entry for {req.agent_id} is missing iac_path",
        )
    # iac_path is relative to aaas/ (e.g. "frontier_agents/devops/iac").
    aaas_root = Path(settings.FRONTIER_AGENTS_PATH).parent
    iac_dir = aaas_root / rel_iac_dir / req.iac_type
    if not iac_dir.is_dir():
        # Same reason as the registry path above: the resolved directory is a
        # deployment detail. agent_id and iac_type are safe to name back - both
        # were just validated against the registry - and they are the part that
        # tells the caller which combination is unavailable.
        logger.error("IaC directory not found on disk: %s", iac_dir)
        raise HTTPException(
            status_code=500,
            detail=(
                f"No {req.iac_type} IaC is packaged in this deployment for "
                f"{req.agent_id}. See the backend logs for the path that was tried."
            ),
        )

    deploy_admission.require((deploy_admission.ACTION_DEPLOY,))
    parameters = dict(req.parameters)
    if req.agent_id == _SECURITY_AGENT:
        # Only the approved plan. There is no fallback to request parameters.
        if application is None:
            raise commands.DefinitiveFailure(
                "requires_new_approval: this approval has no Security Agent Application plan", status_code=409)
        parameters["create_application"] = "false" if application["id"] else "true"
        parameters["existing_application_domain"] = application["domain"]

    # Create the deployment record up front so we can attach an execution ARN to it.
    template_id = f"frontier-agents-{req.agent_id}"
    deploy_svc = _get_deploy_svc()
    deploy_req = DeploymentCreate(
        deployment_name=req.deployment_name,
        template_id=template_id,
        iac_type=req.iac_type,
        framework_id="none",
        aws_region=req.aws_region,
        parameters=parameters,
    )
    deployment = deploy_svc.create_deployment(deploy_req, created_by=created_by)

    # Zip the IaC folder and upload to the deployment bucket.
    try:
        s3_client = aws_clients.client("s3", settings.AWS_REGION)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, dirs, files in os.walk(iac_dir):
                dirs[:] = [
                    d
                    for d in dirs
                    if not d.startswith(".") and d not in ("terraform.tfstate.d", "node_modules", "__pycache__", ".artifacts")
                ]
                for fname in files:
                    if fname.startswith(".") or fname.endswith((".tfstate", ".tfstate.backup")):
                        continue
                    full = os.path.join(root, fname)
                    arc = os.path.relpath(full, iac_dir)
                    zf.write(full, arc)

        s3_key = f"deployments/{deployment.deployment_id}/{req.agent_id}-{req.iac_type}.zip"
        record_bundle(deployment, upload_bundle(s3_client, deployment.s3_bucket, s3_key, buf.getvalue()))
        logger.info("Packaged %s to s3://%s/%s", iac_dir, deployment.s3_bucket, s3_key)
    except Exception:
        # The botocore text names the bucket and, on AccessDenied, the account id and
        # the calling role. It goes to the log with its traceback and reaches neither
        # the response body nor the deployment record - see _fail_deployment for why
        # the record is not a safe place to park it either.
        raise HTTPException(
            status_code=500,
            detail=_fail_deployment(
                deploy_svc, deployment.deployment_id, "Packaging the agent's IaC failed"
            ),
        )

    # Start the dedicated Frontier Agents pipeline. Input shape is intentionally
    # slim — the state machine in modules/frontier_agents_pipeline/ only reads
    # these keys, so adding anything else here is dead weight.
    try:
        pipeline_svc = _get_pipeline_svc()
        sf_input = {
            "deployment_id": deployment.deployment_id,
            "deployment_name": req.deployment_name,
            "agent_id": req.agent_id,
            "iac_type": req.iac_type,
            "aws_region": req.aws_region,
            "s3_bucket": deployment.s3_bucket,
            "s3_key": deployment.s3_key,
            "s3_sha256": deployment.s3_sha256,
            "parameters": parameters,
            "action": "deploy",
        }
        execution_name = f"deploy-{deployment.deployment_id}"
        response = pipeline_svc.sfn_client.start_execution(
            stateMachineArn=pipeline_svc.state_machine_arn,
            name=execution_name,
            input=json.dumps(sf_input),
        )
        deployment.execution_arn = response["executionArn"]
        deploy_svc.table.put_item(Item=deploy_svc._to_item(deployment))
    except Exception:
        # A StepFunctions error quotes the state machine ARN, which carries the
        # account id. Same treatment as the packaging arm above.
        raise HTTPException(
            status_code=500,
            detail=_fail_deployment(
                deploy_svc, deployment.deployment_id, "Starting the deployment pipeline failed"
            ),
        )

    return deployment


# ─── Operator app federation ────────────────────────────────────────────────

def _refusal_detail(prefix: str, reason: str) -> str:
    """A refusal an operator can act on that names no target and no address.

    safe_fetch's `reason` is a closed set of literals and safe to return; its
    `detail` names the host and the address it resolved to and is for logs only.
    But "blocked_private_address" on its own reads as a bug rather than as a
    setting, so the one reason class an operator can actually fix says which lever
    fixes it.
    """
    # safe_fetch owns which refusals its own setting can permit - see
    # is_allowlistable_refusal. This was a local frozenset naming the three; so was the
    # copy in core/security.py. Both were right, and neither would have noticed
    # safe_fetch adding a fourth.
    if is_allowlistable_refusal(reason):
        return (
            f"{prefix}: {reason}. If that host is meant to resolve to an internal "
            "address, add its CIDR to SAFE_FETCH_ALLOWED_PRIVATE_CIDRS."
        )
    return f"{prefix}: {reason}"


@router.post("/federate", response_model=FrontierAgentFederateResponse)
def federate_operator_app(
    req: FrontierAgentFederateRequest,
    request: Request,
    _=RBACDepends(require_role(Role.ADMIN)),
):
    """Returns a pre-signed AWS console URL that auto-signs the user into the
    operator app for the given frontier agent.

    Flow:
      1. Assume FRONTIER_AGENTS_FEDERATION_ROLE_ARN (12-hour session).
      2. Exchange the temp credentials for a one-time SigninToken via
         https://signin.aws.amazon.com/federation?Action=getSigninToken
      3. Construct the federation URL with Action=login + the SigninToken
         + Destination = the operator app URL.

    The browser opens the URL, the AWS console drops its auth cookie on
    *.app.aws via a redirect, then routes to the operator app destination.
    """
    import urllib.parse

    # The browser opens this value after sign-in, and it comes from a build's outputs.
    if not safe_https_url(req.operator_app_url):
        raise HTTPException(status_code=400, detail="operator_app_url must be a plain https URL")

    federation_role_arn = os.getenv("FRONTIER_AGENTS_FEDERATION_ROLE_ARN", "")
    if not federation_role_arn:
        raise HTTPException(
            status_code=503,
            detail=(
                "Operator app federation is not configured. "
                "FRONTIER_AGENTS_FEDERATION_ROLE_ARN env var is empty — apply "
                "the latest Terraform to provision the federation role."
            ),
        )

    # Step 1: assume the federation role.
    try:
        # Region-agnostic: AssumeRole answers from the credentials, not the endpoint. Routed
        # deliberately - under a configured scoped role this federation becomes a chain from
        # that role rather than from ambient credentials, which is the intended
        # least-privilege path. If the federation role does not trust it, AssumeRole fails
        # loudly with AccessDenied rather than quietly federating as a wider identity.
        sts_client = aws_clients.client("sts", None)
        # AWS hard caps role-chaining (role-A -> role-B) at 3600s regardless
        # of the target role's MaxSessionDuration. ECS task role -> federation
        # role is a chain, so we can never exceed 1 hour here.
        ar = sts_client.assume_role(
            RoleArn=federation_role_arn,
            RoleSessionName="ava-operator-app-federation",
            DurationSeconds=3600,
        )
    except Exception as e:
        # The same echo the getSigninToken arm below already dropped. botocore's
        # AccessDenied text is "User: arn:aws:sts::<account>:assumed-role/<task-role>/...
        # is not authorized to perform: sts:AssumeRole on resource: <federation role>",
        # so returning it hands an ADMIN caller (and anything that logs a 500 body,
        # including the browser network tab) the account id and both role names.
        #
        # A LOG IS NOT EXEMPT FROM THAT. This line used to be
        # `logger.error("AssumeRole on %s failed: %r", federation_role_arn, e)`, which
        # wrote the full federation-role ARN and - via %r on the botocore exception - the
        # account id and BOTH role names into the log, i.e. exactly the text the comment
        # above explains must not be published. `mask_aws_error` applies ARN masking
        # before account-id masking, which is the only order that works.
        #
        # WHO tried is named explicitly, because masking the botocore message removes the
        # only other place it appeared, and attribution is the whole value of this line.
        # Once AVA_GOVERN_ROLE_ARN is set this is a role CHAIN - the scoped role assumes
        # the federation role - so "the task role is not allowed" and "the federation
        # role does not trust the scoped role" are different operator actions that
        # otherwise present identically.
        assumed_by = aws_clients.status().get("role") or "the process's ambient credentials"
        logger.error(
            "AssumeRole on %s, attempted by %s, failed: %s",
            mask_arn(federation_role_arn), assumed_by, mask_aws_error(repr(e)),
        )
        raise HTTPException(
            status_code=500,
            detail=(
                "Could not assume the federation role. Two things have to hold: the "
                "backend's identity must be allowed to call sts:AssumeRole on "
                "FRONTIER_AGENTS_FEDERATION_ROLE_ARN, and that role's TRUST POLICY must "
                "name the backend's identity as a principal. When AVA_GOVERN_ROLE_ARN is "
                "set, the identity is that scoped role rather than the task role, so a "
                "trust policy that names only the task role fails here and nowhere "
                "earlier. See the backend logs, which name the principal that was "
                "refused, and infrastructure/iam/ava-govern-role.yaml."
            ),
        )

    creds = ar["Credentials"]
    session_payload = {
        "sessionId":    creds["AccessKeyId"],
        "sessionKey":   creds["SecretAccessKey"],
        "sessionToken": creds["SessionToken"],
    }

    # Step 2: trade temp creds for a SigninToken.
    try:
        # AWS docs: do NOT pass SessionDuration when credentials came from
        # role chaining (which is our case: ECS task role -> federation role).
        # Including it causes the federation endpoint to return HTTP 400.
        # The console session inherits the credentials' 1h lifetime instead.
        token_url = (
            "https://signin.aws.amazon.com/federation?"
            + "Action=getSigninToken&"
            + "Session=" + urllib.parse.quote_plus(json.dumps(session_payload))
        )
        # max_redirects=0 because the Session query parameter IS the temporary
        # credential: any 302 here is a request to replay it somewhere else, and
        # dropping Authorization would not help when the secret is in the URL.
        # safe_fetch also refuses a signin.aws.amazon.com that has been made to
        # resolve to a link-local or private address.
        token_payload = safe_fetch.fetch_json(token_url, timeout=10, max_redirects=0)
        signin_token = token_payload["SigninToken"]
    except SafeFetchError as e:
        # exc.detail names the resolved address and token_url carries live session
        # credentials, so only the stable reason may cross into the response. %r on
        # the detail: it can carry an upstream-supplied string, and a CR/LF in one
        # forges a second log line.
        logger.error("getSigninToken refused: %s (%r)", e.reason, e.detail)
        raise HTTPException(
            status_code=500,
            detail=_refusal_detail("Could not obtain SigninToken", e.reason),
        )
    except Exception as e:
        logger.error("getSigninToken failed: %r", e)
        raise HTTPException(status_code=500, detail="Could not obtain SigninToken")

    # Step 3: build the federation URL with the operator app as the destination.
    # AWS's federation endpoint only accepts AWS Management Console URLs as
    # Destination; non-console domains return HTTP 400. To still authenticate
    # the user without the manual sign-in step, we federate to the most
    # relevant AWS console URL for the agent so the federation cookie drops
    # AND the user lands somewhere useful even if the cross-domain handshake
    # to the bare app URL fails.
    #
    # Per-agent destinations:
    #   - aws-devops: console home (federation cookie alone is enough; the
    #     *.aidevops.global.app.aws domain accepts it)
    #   - aws-security: the agent-space deeplink in the Security Agent
    #     console. The bare *.securityagent.global.app.aws domain rejects
    #     a plain federation cookie; users must enter via the console which
    #     then issues a service-scoped token.
    region = os.getenv("AWS_REGION", "us-east-1")
    if req.agent_id == "aws-security":
        # The operator URL has the form
        #   https://<application_domain>/<agent_space_id>
        # extract the agent_space_id (everything after the last slash) and
        # build the Security Agent console deeplink.
        agent_space_id = req.operator_app_url.rstrip("/").rsplit("/", 1)[-1]
        console_destination = (
            f"https://{region}.console.aws.amazon.com/securityagent/home"
            f"?region={region}#/agent-spaces/{agent_space_id}"
        )
    else:
        console_destination = f"https://{region}.console.aws.amazon.com/console/home"
    signin_url = (
        "https://signin.aws.amazon.com/federation?"
        + "Action=login&"
        + "Issuer=" + urllib.parse.quote_plus("ava-control-plane")
        + "&Destination=" + urllib.parse.quote_plus(console_destination)
        + "&SigninToken=" + urllib.parse.quote_plus(signin_token)
    )

    # For Security Agent, the federation tab IS the agent-space view via
    # the console deeplink — opening the bare *.securityagent.global.app.aws
    # URL in a second tab fails because that domain rejects the plain
    # federation cookie (it requires a service-scoped token issued by the
    # console). Return empty operator_app_url so the frontend doesn't open
    # a second tab. For DevOps the bare app URL works fine alongside the
    # federation cookie, so return it.
    second_tab_url = "" if req.agent_id == "aws-security" else req.operator_app_url

    # THE DURABLE RECORD THAT THIS CREDENTIAL WAS ISSUED.
    #
    # Until 2026-11-13 a SUCCESSFUL federation logged nothing at all — the failure arms
    # above log, but the success path did not, and the one `logger.warning` in this module
    # is on the deploy path. So "who obtained AWS console access to the operator app, and
    # when" was unanswerable. An audit of this surface had classified this endpoint as a
    # POST that "writes nothing" and grouped it with `/fleet/attempt`; that is true of AWS
    # STATE and false of CONSEQUENCE. Nothing durable changes, and a human walks away with
    # console access as the federation role for an hour.
    #
    # Recorded AFTER the token exists, so the receipt cannot attest a grant that failed to
    # materialise — the same ordering the control-audit module argues for.
    #
    # NOTHING SECRET CROSSES INTO THE RECORD. `signin_token` and `signin_url` ARE the
    # credential and are deliberately not passed: the recorder takes the role ARN, the
    # duration and the requester. Enough to answer the audit question, not enough to
    # replay the grant.
    audit = None
    try:
        audit = GovernControlAuditService().record_federation_credential(
            endpoint="POST /frontier-agents/federate",
            agent_id=req.agent_id,
            federation_role_arn=federation_role_arn,
            duration_seconds=3600,
            principal=authenticated_principal(request),
            reason=None,  # this request model carries no reason field
        )
    except Exception:
        # The credential HAS been issued; the browser is about to use it. Re-raising would
        # return a 500 for a grant that succeeded, and the caller would retry and mint a
        # second one. `audit: null` means UNATTESTED, not not-issued — the same contract as
        # the inventory gate's receipt.
        logger.exception(
            "Control-action audit FAILED for a federation credential that WAS issued "
            "(agent=%s). The grant stands; this response carries audit: null, which means "
            "unattested, not un-issued.", req.agent_id,
        )

    return FrontierAgentFederateResponse(
        signin_url=signin_url,
        operator_app_url=second_tab_url,
        expires_in_seconds=3600,
        audit=audit,
    )


deploy_admission.register_op("frontier", _execute_frontier, _frontier_revision)
