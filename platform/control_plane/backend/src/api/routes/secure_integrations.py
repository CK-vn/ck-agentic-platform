"""Secure integration registry API: `/secure/integrations`.

GET routes are read-only: they list and show registered bindings and report failure,
emptiness or partial reads as explicit SourceResult states. They never create a binding,
never repair a record and never return a stub. `POST /discover` with `apply=false` is a
read-only dry run.

MUTATIONS ARE UNAVAILABLE. `discover` with `apply=true`, `verify` and `reconcile` answer
HTTP 503 `approval_gate_not_configured` before any dependency is built, any AWS or vendor
call is made or any registry row is written. They stay closed until the approval gate
(prepare_command / claim_execution) and strict durable audit are wired into this lane; see
docs/superpowers/specs/2026-12-23-secure-integration-mutation-gate.md. There is deliberately
no request flag or environment variable that opens them.

Secret ARNs appear only in the ADMIN view of one binding. No secret value is ever read
into a response: vendor clients receive an injected resolver and return parsed data only.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict

from core.rbac import Role, authenticated_principal, require_role
from secure.contracts import AdminIntegration, PublicIntegration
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
    from core import aws_clients, region_config
    from core.config import settings
    from secure.clients import AwsSecretResolver
    from secure.clients.langfuse import fetch_project_id
    from secure.registry import (
        AwsDeploymentSource, AwsInventory, DynamoIntegrationStore, FoundationLangfuseDirectory,
    )

    name = os.environ.get(TABLE_ENV, "").strip()
    region = _table_region()
    store = (DynamoIntegrationStore(aws_clients.resource("dynamodb", region).Table(name)) if name else NotConfiguredStore())
    resolver = AwsSecretResolver()
    deployments = AwsDeploymentSource(
        aws_clients.resource("dynamodb", region_config.table_region("DEPLOYMENTS")).Table(settings.DEPLOYMENTS_TABLE_NAME)
    )

    def describe_secret(secret_region: str, secret_name: str) -> str:
        return aws_clients.client("secretsmanager", secret_region).describe_secret(SecretId=secret_name)["ARN"]

    return IntegrationRegistry(
        store, now=_now, region=region, deployments=deployments,
        inventory=AwsInventory(lambda service, r: aws_clients.client(service, r)),
        langfuse=FoundationLangfuseDirectory(
            deployments.list_foundation_records, describe_secret,
            lambda endpoint, arn: fetch_project_id(endpoint, arn, resolve_secret=resolver),
        ),
    )


def get_discovery_registry_factory() -> Callable[[], IntegrationRegistry]:
    """Dependency that returns the builder without calling it, so a blocked command never
    constructs an AWS client (FastAPI resolves every Depends before the handler body runs)."""
    return build_discovery_registry


def _approval_gate_not_configured(action: str) -> HTTPException:
    return HTTPException(status_code=503, detail={
        "code": "approval_gate_not_configured",
        "action": action,
        "message": "Registry mutations are unavailable until the approval gate and durable audit are integrated.",
    })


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
    apply: bool = False  # default is a dry run


@router.post("/discover")
def discover(
    req: DiscoverRequest,
    request: Request,
    _role=Depends(require_role(Role.ADMIN)),
    make_registry: Callable[[], IntegrationRegistry] = Depends(get_discovery_registry_factory),
) -> Any:
    """Dry run only. `apply=true` is refused before any registry or AWS object is built."""
    if req.apply:
        raise _approval_gate_not_configured("secure.integration.discover.apply")
    try:
        report = make_registry().discover(apply=False)
    except RegistryError as exc:
        raise _fail(exc) from None
    logger.info("secure.integrations.discover actor=%r apply=False", authenticated_principal(request))
    return report


@router.post("/{integration_id}/verify")
def verify(integration_id: str, _role=Depends(require_role(Role.ADMIN))) -> Any:
    raise _approval_gate_not_configured("secure.integration.verify")


@router.post("/{integration_id}/reconcile")
def reconcile(integration_id: str, _role=Depends(require_role(Role.ADMIN))) -> Any:
    raise _approval_gate_not_configured("secure.integration.reconcile")
