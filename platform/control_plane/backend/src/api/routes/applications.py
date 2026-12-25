"""FSI Foundry application deployment API routes"""

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator
from typing import Optional, Dict, Any, List
import logging
import re
import uuid
from pathlib import Path
import boto3

from models.deployment import (
    Deployment, DeploymentCreate, DeploymentResponse, DeploymentStatus, normalize_scope_use_case_id,
)
from services.deployment_service import DeploymentService, _get_current_account
from services.pipeline_service import PipelineService
from services.pipeline_inputs import FoundryPipelineInput
from services.foundry_catalog import FoundryCatalog
from services import foundry_bundle, gateway_key_cleanup, state_lock
from services.pipeline_start import StartRefused, never_started
from services.s3_delivery_service import S3DeliveryService, record_bundle, upload_bundle
from services import langfuse_provisioning
from services.llm_gateway_provisioning import KeyOwnershipError, LLMGatewayProvisioningService
from core import aws_clients
from core.config import settings
from fastapi import Depends as RBACDepends
from core.rbac import Role, require_role
from secure import commands, deploy_admission, deploy_inputs

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/applications", tags=["applications"])

_foundry_catalog = None


def _repo_root() -> str:
    """Resolve the repo root.

    Derived from this file's location, NOT from settings.TEMPLATES_DIR. It used to be
    `TEMPLATES_DIR/../../..`, which was only ever correct for one particular value of a
    configurable setting and was already wrong for the one in force: TEMPLATES_DIR
    resolved to `backend/templates`, three levels above which is `platform/`, not the repo
    root. Now that the setting correctly resolves to `platform/control_plane/templates`
    the same arithmetic would land one level ABOVE the repo. A path that moves when an
    unrelated setting is retargeted is not a derivation, so this reads the layout it
    actually depends on.

    This helper currently has no callers; it is kept correct rather than left as a trap.
    """
    # routes -> api -> src -> backend -> control_plane -> platform -> repo root
    return str(Path(__file__).resolve().parents[5])


def get_foundry_catalog():
    global _foundry_catalog
    if _foundry_catalog is None:
        _foundry_catalog = FoundryCatalog(settings.FOUNDRY_OFFERINGS_PATH)
    return _foundry_catalog


def get_deploy_svc():
    def _build():
        return DeploymentService(table_name=settings.DEPLOYMENTS_TABLE_NAME, region=settings.AWS_REGION)

    return aws_clients.process_cached("applications:get_deploy_svc", _build)


def get_pipeline_svc():
    def _build():
        return PipelineService(state_machine_arn=settings.STATE_MACHINE_ARN, region=settings.AWS_REGION)

    return aws_clients.process_cached("applications:get_pipeline_svc", _build)


def get_s3_svc():
    def _build():
        return S3DeliveryService(region=settings.AWS_REGION)

    return aws_clients.process_cached("applications:get_s3_svc", _build)


# `use_case_name` on both request models below is a FOUNDRY SLUG (e.g. "kyc_banking") — a
# design-time catalog token. `scope_use_case_id` is a different thing: the id of a
# registered use case (uc-<10 hex>) that this deployment's cost and risk should roll up to.
# The two are not derivable from one another here, and this module deliberately does not
# try: mapping a slug to a use case is the resolver's job, it can legitimately find zero or
# two claimants, and picking one would silently attribute spend to the wrong initiative.
# Absent from the request means absent from the record.
_SCOPE_FIELD_DESCRIPTION = (
    "Optional registered use case id (uc-<10 hex>) to attribute this deployment to. "
    "Omitted means the deployment carries no scope anchor; it is never inferred from "
    "use_case_name."
)


class FoundryDeployRequest(BaseModel):
    deployment_name: str = Field(..., min_length=1, max_length=100)
    use_case_name: str
    framework: str = "langchain_langgraph"
    deployment_pattern: str = "agentcore"
    aws_region: str = "us-east-1"
    guardrail_id: Optional[str] = None
    guardrail_version: Optional[str] = None
    parameters: Dict[str, Any] = Field(default_factory=dict)
    scope_use_case_id: Optional[str] = Field(default=None, description=_SCOPE_FIELD_DESCRIPTION)

    # Validated on the request body, not only on DeploymentCreate: DeploymentCreate is
    # built inside the handler, so a malformed anchor would surface there as an unhandled
    # ValidationError (500) instead of a 422 naming the offending field.
    @field_validator("scope_use_case_id", mode="before")
    @classmethod
    def _validate_scope_use_case_id(cls, v: Any) -> Optional[str]:
        return normalize_scope_use_case_id(v)


class FoundryDeployFromGitRequest(BaseModel):
    deployment_name: str = Field(..., min_length=1, max_length=100)
    codecommit_repo: str = Field(..., min_length=1)
    codecommit_branch: str = "main"
    use_case_name: str
    framework: str = "langchain_langgraph"
    deployment_pattern: str = "agentcore"
    aws_region: str = "us-east-1"
    guardrail_id: Optional[str] = None
    guardrail_version: Optional[str] = None
    parameters: Dict[str, Any] = Field(default_factory=dict)
    scope_use_case_id: Optional[str] = Field(default=None, description=_SCOPE_FIELD_DESCRIPTION)

    @field_validator("scope_use_case_id", mode="before")
    @classmethod
    def _validate_scope_use_case_id(cls, v: Any) -> Optional[str]:
        return normalize_scope_use_case_id(v)


class FoundryUseCaseResponse(BaseModel):
    id: str
    use_case_name: str
    name: str
    description: str
    supported_frameworks: List[str]
    supported_patterns: List[str]
    agents: List[dict]


# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# AWS / DynamoDB / database I/O, which on the single uvicorn event loop starves every
# other request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.get("/foundry/use-cases", response_model=List[FoundryUseCaseResponse])
def list_foundry_use_cases(_=RBACDepends(require_role(Role.VIEWER))):
    catalog = get_foundry_catalog()
    return [
        FoundryUseCaseResponse(
            id=uc.id, use_case_name=uc.use_case_name, name=uc.name,
            description=uc.description, supported_frameworks=uc.supported_frameworks,
            supported_patterns=uc.supported_patterns, agents=uc.agents,
        )
        for uc in catalog.list_use_cases()
    ]


def _check_use_case(req) -> None:
    """Read-only request validation shared by the gate and the executor."""
    catalog = get_foundry_catalog()
    use_case = catalog.get_use_case(req.use_case_name)
    if not use_case:
        raise HTTPException(status_code=404, detail=f"Use case not found: {req.use_case_name}")
    if req.framework not in use_case.supported_frameworks:
        raise HTTPException(status_code=400, detail=f"Framework '{req.framework}' not supported. Valid: {use_case.supported_frameworks}")
    if req.deployment_pattern not in use_case.supported_patterns:
        raise HTTPException(status_code=400, detail=f"Pattern '{req.deployment_pattern}' not supported. Valid: {use_case.supported_patterns}")


def _gate_foundry(op: str, req, request: Request, role, idempotency_key: Optional[str]):
    """F1: Foundry deploys run ONLY as an approved `application:deploy` command. Nothing
    (Langfuse project, gateway virtual key, bucket, row, archive, pipeline) happens here."""
    from api.routes import deployments as gate

    _check_use_case(req)
    body = req.model_dump(mode="json")

    def lease_refusal() -> Optional[Dict[str, Any]]:
        return state_lock.check(
            get_deploy_svc(), template_id=f"foundry-{req.use_case_name}", deployment_id="",
            deployment_name=req.deployment_name, region=req.aws_region, action="deploy",
            parameters={"USE_CASE_ID": req.use_case_name, "FRAMEWORK": req.framework})

    def refusal() -> Optional[Dict[str, Any]]:
        return gate._network_refusal(f"foundry-{req.use_case_name}", None, svc=get_deploy_svc()) or lease_refusal()

    def server() -> Dict[str, Any]:
        # Pin the approval to the commit the branch points at NOW, never the mutable branch,
        # and to the foundation and gateway the platform has now.
        commit = {"codecommit_commit": _resolve_commit(req.codecommit_repo, req.codecommit_branch)} if op == "foundry_git" else {}
        return {**commit, "platform": _platform_facts(op, {"request": body})}

    outcome = gate.gated_deploy(
        request, role, idempotency_key, op=op, target=f"foundry-{req.use_case_name}",
        request_body=body, label=req.deployment_name,
        justification=f"Deploy Foundry use case '{req.use_case_name}' as '{req.deployment_name}'",
        scope_use_case_id=req.scope_use_case_id, server_fields=server, preflight=refusal,
    )
    if isinstance(outcome, Deployment):
        return DeploymentResponse(**outcome.dict())
    return outcome


def _refuse_unlisted_networks(use_case_name: str) -> None:
    """Again when an approved request runs, before anything is created for it."""
    from api.routes import deployments as gate

    refused = gate._network_refusal(f"foundry-{use_case_name}", None, svc=get_deploy_svc())
    if refused:
        raise commands.DefinitiveFailure(refused["message"], status_code=409)


@router.post("/foundry/deploy", status_code=201, response_model=DeploymentResponse)
def deploy_foundry_use_case(
    req: FoundryDeployRequest,
    request: Request,
    role=RBACDepends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Gate, then deploy (202 while approval is pending). See `_deploy_foundry_now`."""
    return _gate_foundry("foundry", req, request, role, idempotency_key)


def _approved_platform(lease) -> Dict[str, Any]:
    """The foundation, gateway and references this approval was given for."""
    platform = (lease.payload.get("server") or {}).get("platform")
    if not isinstance(platform, dict):
        raise HTTPException(status_code=409, detail="requires_new_approval: this approval has no platform snapshot")
    return platform


def _key_service(req, gateway: Dict[str, str]) -> LLMGatewayProvisioningService:
    return LLMGatewayProvisioningService(
        region=req.aws_region, deployments_table_name=settings.DEPLOYMENTS_TABLE_NAME, approved_gateway=gateway)


def _gateway_parameters(req, gateway: Optional[Dict[str, str]], deployment_id: str) -> Dict[str, str]:
    """Mint the virtual key of deployment `deployment_id` on the APPROVED gateway.

    No gateway in the approved plan: direct Bedrock, as approved. With one, a missing key
    stops the deploy. Going on without it would run the agent on direct Bedrock, outside the
    gateway's guardrails, budget and audit, which nobody approved."""
    if not gateway:
        return {}
    try:
        info = _key_service(req, gateway).provision_virtual_key(
            use_case_name=req.use_case_name, framework=req.framework, deployment_id=deployment_id)
    except KeyOwnershipError as e:
        raise HTTPException(status_code=409, detail=f"The deploy was stopped: {e}. No key was changed.") from None
    if not info or not info["virtual_key_secret_arn"]:
        gateway_key_cleanup.abandon(deployment_id, "key_not_issued")
        raise HTTPException(status_code=502, detail=(
            "The approved LLM gateway did not issue a key. The deploy was stopped; it does not "
            "fall back to direct Bedrock."))
    logger.info("Provisioned LLM Gateway virtual key for %s: %s", req.use_case_name, info["virtual_key_secret_name"])
    return {"LLM_GATEWAY_BASE_URL": info["gateway_endpoint"],
            "LLM_GATEWAY_API_KEY_SECRET_ARN": info["virtual_key_secret_arn"]}


def _create_with_key(req, deploy_req: DeploymentCreate, created_by: str, deployment_id: str) -> Deployment:
    """Create the record the key was minted for. No pipeline can start without it."""
    try:
        return get_deploy_svc().create_deployment(deploy_req, created_by=created_by, deployment_id=deployment_id)
    except BaseException:
        gateway_key_cleanup.abandon(deployment_id, "record_not_created")
        raise


def _fail_before_pipeline(svc: DeploymentService, deployment_id: str, error: str, reason: str) -> None:
    """The pipeline CERTAINLY never started: record the failure and give back the gateway key,
    which nothing else would ever revoke."""
    try:
        svc.update_status(deployment_id, DeploymentStatus.FAILED, error_message=error)
    finally:
        gateway_key_cleanup.abandon(deployment_id, reason)


def _start_failure(svc: DeploymentService, deployment_id: str, asked: bool, exc: Exception) -> HTTPException:
    """The answer for a failed pipeline start. The key is given back only when it is certain that
    nothing started. Otherwise the agent may be running with it, and the scheduled cleanup asks
    Step Functions later."""
    logger.error("Pipeline start failed: %s", exc)
    if not asked or never_started(exc):
        _fail_before_pipeline(svc, deployment_id, str(exc), "pipeline_not_started")
    else:
        svc.update_status(deployment_id, DeploymentStatus.FAILED, error_message=str(exc))
    if isinstance(exc, StartRefused):
        return HTTPException(status_code=409, detail=exc.detail)
    return HTTPException(status_code=500, detail=f"Pipeline start failed: {exc}")


def _deploy_foundry_now(req: FoundryDeployRequest, created_by: str, platform: Dict[str, Any]) -> Deployment:
    """The deploy itself: only reachable from the admitted `application:deploy` executor.

    `platform` is the approved snapshot (`_platform_facts`). The foundation and the gateway are
    never read again here: a change after the last comparison cannot redirect this deploy."""
    catalog = get_foundry_catalog()
    use_case = catalog.get_use_case(req.use_case_name)
    if not use_case:
        raise HTTPException(status_code=404, detail=f"Use case not found: {req.use_case_name}")

    if req.framework not in use_case.supported_frameworks:
        raise HTTPException(status_code=400, detail=f"Framework '{req.framework}' not supported. Valid: {use_case.supported_frameworks}")

    if req.deployment_pattern not in use_case.supported_patterns:
        raise HTTPException(status_code=400, detail=f"Pattern '{req.deployment_pattern}' not supported. Valid: {use_case.supported_patterns}")

    # Approved foundation-stack outputs (langfuse_host, langfuse_secret_name, vpc_id, etc.)
    foundation_outputs = platform["foundation"]
    if not foundation_outputs:
        logger.warning("No active foundation-stack deployment found — Langfuse tracing will not be linked")

    # Merge foundation outputs with request parameters (request params take precedence).
    # The snapshot holds no secret-valued output (`deploy_inputs.safe_outputs`).
    merged_params = {
        **foundation_outputs,
        **req.parameters,
        "USE_CASE_ID": req.use_case_name,
        "FRAMEWORK": req.framework,
        "DEPLOYMENT_PATTERN": req.deployment_pattern,
    }
    if req.guardrail_id:
        merged_params["GUARDRAIL_ID"] = req.guardrail_id
        merged_params["GUARDRAIL_VERSION"] = req.guardrail_version or "DRAFT"

    # AgentCore CloudWatch observability flags. Independent of Langfuse — when
    # enabled, the runtime module wires APPLICATION_LOGS to CloudWatch Logs
    # and TRACES to X-Ray, and (optionally) creates the per-region fleet
    # dashboard. Defaults to false to preserve existing behavior; the UI
    # only sets these when the operator opts in.
    def _bool_str(v):
        return "true" if str(v).lower() in ("true", "1", "yes") else "false"

    for src_key, dst_key in (
        ("enable_agentcore_observability", "ENABLE_AGENTCORE_OBSERVABILITY"),
        ("enable_xray_transaction_search", "ENABLE_XRAY_TRANSACTION_SEARCH"),
        ("create_fleet_dashboard",         "CREATE_FLEET_DASHBOARD"),
    ):
        if src_key in (req.parameters or {}):
            merged_params[dst_key] = _bool_str(req.parameters[src_key])

    # When AgentCore observability is on, also flip ENABLE_TRACING so the
    # container's OTel SDK starts up and emits in-agent spans (LangGraph nodes,
    # Bedrock calls, tool calls) via ADOT auto-instrumentation to CloudWatch.
    # Don't override if Langfuse already set it true — both modes coexist;
    # telemetry.py picks Langfuse export when LANGFUSE_HOST is set, otherwise
    # ADOT/CloudWatch.
    if merged_params.get("ENABLE_AGENTCORE_OBSERVABILITY") == "true":
        merged_params.setdefault("ENABLE_TRACING", "true")

    # Every write below (gateway key, bucket, row, archive, pipeline) needs the claimed lease.
    deploy_admission.require((deploy_admission.ACTION_DEPLOY,))

    # The foundation's own Langfuse secret is never a deployment's: a use case's keys or nothing.
    merged_params.pop("langfuse_secret_name", None)
    if _traces_to_langfuse("foundry", req.parameters, foundation_outputs):
        project = _approved_project(req.use_case_name, platform)
        merged_params.update(project, ENABLE_TRACING="true", langfuse_secret_name=project["LANGFUSE_SECRET_NAME"])

    # The agent's foundations layer reads the key's secret ARN at runtime and routes all model
    # calls through the gateway.
    deployment_id = str(uuid.uuid4())
    merged_params.update(_gateway_parameters(req, platform["gateway"], deployment_id))

    # Create deployment using the existing deployment service
    deploy_req = DeploymentCreate(
        deployment_name=req.deployment_name,
        template_id=f"foundry-{req.use_case_name}",
        iac_type="terraform",
        framework_id=req.framework,
        aws_region=req.aws_region,
        parameters=merged_params,
        # Typed scope anchor, ADDED alongside the existing slug plumbing. merged_params
        # still carries USE_CASE_ID=<slug> above, untouched, because that is what feeds
        # the LiteLLM virtual-key metadata attribution chain downstream.
        scope_use_case_id=req.scope_use_case_id,
    )

    svc = get_deploy_svc()
    deployment = _create_with_key(req, deploy_req, created_by, deployment_id)

    # Package the use case IaC + app source to S3
    try:
        s3_client = aws_clients.client("s3", settings.AWS_REGION)
        s3_key = f"deployments/{deployment.deployment_id}/{req.use_case_name}.zip"
        record_bundle(deployment, upload_bundle(
            s3_client, deployment.s3_bucket, s3_key, foundry_bundle.build(req.use_case_name, req.deployment_pattern)))
        logger.info(f"Packaged {req.deployment_pattern} to s3://{deployment.s3_bucket}/{s3_key}")
    except Exception as e:
        logger.error(f"Foundry packaging failed: {e}")
        _fail_before_pipeline(svc, deployment.deployment_id, str(e), "packaging_failed")
        raise HTTPException(status_code=500, detail=f"Packaging failed: {e}")

    # Start the pipeline
    asked = False
    try:
        pipeline_svc = get_pipeline_svc()
        # Build SF input directly (foundry use cases don't have template.json jobs)
        import json
        sf_input = {
            "deployment_id": deployment.deployment_id,
            "template_id": f"foundry-{req.use_case_name}",
            "deployment_name": req.deployment_name,
            "iac_type": "terraform",
            "framework_id": req.framework,
            "aws_region": req.aws_region,
            "s3_bucket": deployment.s3_bucket,
            "s3_key": deployment.s3_key,
            "s3_sha256": deployment.s3_sha256,
            "parameters": FoundryPipelineInput.from_dict(deploy_req.parameters).to_sfn_parameters(),
            "target_account_id": None,
            "target_role_arn": None,
            "action": "deploy",
            "job": {
                "name": "onboarding",
                "incoming_event": f"{req.use_case_name}_onboarding_request",
                "outgoing_event": f"{req.use_case_name}_onboarding_success",
            },
        }
        execution_name = f"deploy-{deployment.deployment_id}"
        asked = True
        response = state_lock.start(
            pipeline_svc.sfn_client, svc, deployment, action="deploy",
            state_machine_arn=pipeline_svc.state_machine_arn, name=execution_name, sf_input=sf_input,
        )
        gateway_key_cleanup.pipeline_started(deployment.deployment_id)
        deployment.execution_arn = response["executionArn"]
        svc.table.put_item(Item=svc._to_item(deployment))
    except Exception as e:
        raise _start_failure(svc, deployment.deployment_id, asked, e)

    return deployment


@router.post("/foundry/deploy-from-git", status_code=201, response_model=DeploymentResponse)
def deploy_foundry_from_git(
    req: FoundryDeployFromGitRequest,
    request: Request,
    role=RBACDepends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Gate, then deploy from CodeCommit (202 while approval is pending)."""
    return _gate_foundry("foundry_git", req, request, role, idempotency_key)


def _resolve_commit(repo: str, branch: str) -> str:
    """The commit `branch` points at now (read-only). Raises HTTPException when unreadable."""
    try:
        cc = aws_clients.client("codecommit", settings.AWS_REGION)
        commit = str(cc.get_branch(repositoryName=repo, branchName=branch)["branch"]["commitId"])
    except Exception as e:  # noqa: BLE001 - an unresolvable branch cannot be pinned: refuse
        raise HTTPException(status_code=503, detail=f"CodeCommit branch could not be resolved ({type(e).__name__})") from None
    if not is_full_commit(commit):
        raise HTTPException(status_code=503, detail="CodeCommit branch has no full commit id")
    return commit


def is_full_commit(value: object) -> bool:
    """A full lowercase 40-hex SHA-1: the only form an approval may bind and CodeBuild builds."""
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def _deploy_foundry_from_git_now(req: FoundryDeployFromGitRequest, created_by: str, platform: Dict[str, Any],
                                 approved_commit: Optional[str] = None) -> Deployment:
    """Deploy an FSI Foundry use case from a pre-seeded CodeCommit repository.

    Skips S3 packaging entirely. CodeBuild clones from CodeCommit directly.
    """
    catalog = get_foundry_catalog()
    use_case = catalog.get_use_case(req.use_case_name)
    if not use_case:
        raise HTTPException(status_code=404, detail=f"Use case not found: {req.use_case_name}")

    if req.framework not in use_case.supported_frameworks:
        raise HTTPException(status_code=400, detail=f"Framework '{req.framework}' not supported. Valid: {use_case.supported_frameworks}")

    if req.deployment_pattern not in use_case.supported_patterns:
        raise HTTPException(status_code=400, detail=f"Pattern '{req.deployment_pattern}' not supported. Valid: {use_case.supported_patterns}")

    # Verify the CodeCommit repo actually exists before creating a deployment record
    try:
        cc_client = aws_clients.client("codecommit", settings.AWS_REGION)
        cc_client.get_repository(repositoryName=req.codecommit_repo)
    except cc_client.exceptions.RepositoryDoesNotExistException:
        raise HTTPException(status_code=404, detail=f"CodeCommit repo not found: {req.codecommit_repo}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"CodeCommit verification failed: {e}")
    # The branch must still point at the APPROVED commit; otherwise nothing runs (no write
    # has happened yet, so this is a definitive refusal).
    if not is_full_commit(approved_commit) or _resolve_commit(req.codecommit_repo, req.codecommit_branch) != approved_commit:
        raise HTTPException(status_code=409, detail="The branch moved since approval; request a new approval")

    git_params = {
        **req.parameters,
        "USE_CASE_ID": req.use_case_name,
        "FRAMEWORK": req.framework,
        "DEPLOYMENT_PATTERN": req.deployment_pattern,
    }
    if req.guardrail_id:
        git_params["GUARDRAIL_ID"] = req.guardrail_id
        git_params["GUARDRAIL_VERSION"] = req.guardrail_version or "DRAFT"

    def _bool_str(v):
        return "true" if str(v).lower() in ("true", "1", "yes") else "false"
    for src_key, dst_key in (
        ("enable_agentcore_observability", "ENABLE_AGENTCORE_OBSERVABILITY"),
        ("enable_xray_transaction_search", "ENABLE_XRAY_TRANSACTION_SEARCH"),
        ("create_fleet_dashboard",         "CREATE_FLEET_DASHBOARD"),
    ):
        if src_key in (req.parameters or {}):
            git_params[dst_key] = _bool_str(req.parameters[src_key])
    if git_params.get("ENABLE_AGENTCORE_OBSERVABILITY") == "true":
        git_params.setdefault("ENABLE_TRACING", "true")

    # Provision a per-deployment LLM Gateway virtual key (Git path mirrors
    # the Quick Deploy path — both route through the gateway when one is
    # deployed in the same account; otherwise no-op).
    deploy_admission.require((deploy_admission.ACTION_DEPLOY,))  # gateway key onward: claimed lease only
    if _traces_to_langfuse("foundry_git", req.parameters, platform["foundation"]):
        git_params.update(_approved_project(req.use_case_name, platform))
    deployment_id = str(uuid.uuid4())
    git_params.update(_gateway_parameters(req, platform["gateway"], deployment_id))

    deploy_req = DeploymentCreate(
        deployment_name=req.deployment_name,
        template_id=f"foundry-{req.use_case_name}",
        iac_type="terraform",
        framework_id=req.framework,
        aws_region=req.aws_region,
        parameters=git_params,
        # See the Quick Deploy path: additive only, git_params["USE_CASE_ID"] unchanged.
        scope_use_case_id=req.scope_use_case_id,
    )

    svc = get_deploy_svc()
    deployment = _create_with_key(req, deploy_req, created_by, deployment_id)

    asked = False
    try:
        pipeline_svc = get_pipeline_svc()
        import json
        sf_input = {
            "deployment_id": deployment.deployment_id,
            "template_id": f"foundry-{req.use_case_name}",
            "deployment_name": req.deployment_name,
            "iac_type": "terraform",
            "framework_id": req.framework,
            "aws_region": req.aws_region,
            "codecommit_repo": req.codecommit_repo,
            "codecommit_branch": req.codecommit_branch,
            # The approved commit. CodeBuild fetches and checks out exactly this SHA and
            # verifies HEAD before any build step; the branch is informational only.
            "codecommit_commit": approved_commit,
            "parameters": FoundryPipelineInput.from_dict(deploy_req.parameters).to_sfn_parameters(),
            "target_account_id": None,
            "target_role_arn": None,
            "action": "deploy",
            "job": {
                "name": "onboarding",
                "incoming_event": f"{req.use_case_name}_onboarding_request",
                "outgoing_event": f"{req.use_case_name}_onboarding_success",
            },
        }
        execution_name = f"deploy-{deployment.deployment_id}"
        asked = True
        response = state_lock.start(
            pipeline_svc.sfn_client, svc, deployment, action="deploy",
            state_machine_arn=pipeline_svc.state_machine_arn, name=execution_name, sf_input=sf_input,
        )
        gateway_key_cleanup.pipeline_started(deployment.deployment_id)
        deployment.execution_arn = response["executionArn"]
        svc.table.put_item(Item=svc._to_item(deployment))
    except Exception as e:
        raise _start_failure(svc, deployment.deployment_id, asked, e)

    return deployment


def _foundry_executor(model, run):
    def execute(lease) -> Dict[str, Any]:
        # No write-only inputs: the approved request is the whole request.
        req = model(**deploy_inputs.approved_request("foundry", lease.payload))
        _refuse_unlisted_networks(req.use_case_name)
        deployment = run(req, lease.requested_by, _approved_platform(lease))
        return {"deployment_id": deployment.deployment_id, "execution_arn": deployment.execution_arn or "",
                "_deployment": deployment}
    return execute


def _foundation_outputs() -> Dict[str, Any]:
    try:
        return deploy_inputs.safe_outputs(get_deploy_svc().resolve_dependencies(["foundation-stack"]))
    except ValueError:
        return {}


def _traces_to_langfuse(op: str, parameters: Optional[Dict[str, Any]], foundation: Dict[str, Any]) -> bool:
    """A quick deploy gets the foundation's Langfuse; a git deploy chooses it in its parameters."""
    if not foundation.get("langfuse_host"):
        return False
    asked = any((parameters or {}).get(n) for n in ("LANGFUSE_HOST", deploy_inputs.LANGFUSE_REF))
    return asked or (op == "foundry" and bool(foundation.get("langfuse_secret_name")))


def _approved_project(use_case_name: str, platform: Dict[str, Any]) -> Dict[str, str]:
    """The Langfuse parameters of a traced deploy, from the approved snapshot only."""
    if not (platform.get("references") or {}).get(deploy_inputs.LANGFUSE_REF):
        raise commands.DefinitiveFailure(
            "requires_new_approval: this approval names no Langfuse project; nothing was written", status_code=409)
    return {"LANGFUSE_HOST": platform["foundation"]["langfuse_host"],
            deploy_inputs.LANGFUSE_REF: deploy_inputs.project_secret_name(use_case_name)}


def _platform_facts(op: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """What a Foundry request resolves to on this platform, read-only: foundation outputs,
    where its model calls go, and the ARN behind every secret reference it carries. Raises
    when a reference is out of scope or a fact cannot be read.

    `model_access` states the routing in words an approval binds: "direct-bedrock" is only
    ever recorded when no gateway exists (`read_active_gateway` raises on an unready one)."""
    request = deploy_inputs.approved_request(
        op, payload, sensitive=deploy_inputs.declared_sensitive([settings.FOUNDRY_IAC_PATH]))
    deploy_inputs.refuse_routing(request.get("parameters") or {})
    foundation = _foundation_outputs()
    gateway = LLMGatewayProvisioningService(
        region=request["aws_region"], deployments_table_name=settings.DEPLOYMENTS_TABLE_NAME,
    ).read_active_gateway()
    references = deploy_inputs.foundry_references(request, foundation=foundation, account=_get_current_account)
    if _traces_to_langfuse(op, request.get("parameters"), foundation):
        references[deploy_inputs.LANGFUSE_REF] = langfuse_provisioning.require_project(
            request["use_case_name"], region=request["aws_region"], account=_get_current_account())
    return deploy_inputs.snapshot({
        "foundation": foundation, "gateway": gateway,
        "model_access": "llm-gateway" if gateway else "direct-bedrock", "references": references})


def _unchanged_platform(op: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """The live platform facts, which must still be the ones in the approved payload."""
    facts = _platform_facts(op, payload)
    if facts != (payload.get("server") or {}).get("platform"):
        raise commands.RequiresNewApproval(
            "the foundation, the gateway or a referenced secret changed after this request; nothing "
            "was written, a new approval is required")
    return facts


def _foundry_revision(payload: Dict[str, Any]) -> str:
    """S3 deploy: request + packaged source contents + platform facts + server config."""
    from api.routes.deployments import bound_revision

    return bound_revision(payload, paths=foundry_bundle.sources(payload["request"]["use_case_name"],
                                                       payload["request"].get("deployment_pattern") or "agentcore"),
                          extra=_unchanged_platform("foundry", payload))


def _foundry_git_revision(payload: Dict[str, Any]) -> str:
    """Git deploy: request + the branch's CURRENT commit (must equal the approved one) +
    server config. A moved branch is a different revision: a new approval is required."""
    from api.routes.deployments import bound_revision

    req = payload["request"]
    current = _resolve_commit(req["codecommit_repo"], req.get("codecommit_branch") or "main")
    return bound_revision(payload, extra={"commit": current, **_unchanged_platform("foundry_git", payload)})


def _execute_foundry_git(lease) -> Dict[str, Any]:
    req = FoundryDeployFromGitRequest(**deploy_inputs.approved_request("foundry_git", lease.payload))
    commit = (lease.payload.get("server") or {}).get("codecommit_commit")
    _refuse_unlisted_networks(req.use_case_name)
    deployment = _deploy_foundry_from_git_now(req, lease.requested_by, _approved_platform(lease), approved_commit=commit)
    return {"deployment_id": deployment.deployment_id, "execution_arn": deployment.execution_arn or "",
            "_deployment": deployment}


deploy_admission.register_op("foundry", _foundry_executor(FoundryDeployRequest, _deploy_foundry_now), _foundry_revision)
deploy_admission.register_op("foundry_git", _execute_foundry_git, _foundry_git_revision)
