"""Approval-gated execution of the three integration-registry mutations.

Actions (`<kind>:<verb>`, no policy needed: an unmatched action is fail-closed
`require_approval` / ADMIN in `approval_policy_engine.evaluate`):

* `integration:discover` target `integration-registry`, revision = discovery `plan_digest`
* `integration:verify`   target `<integration id>`,     revision = hash(id, binding_version)
* `integration:reconcile` target `<integration id>`,    revision = hash(id, binding_version)

Flow: the route computes the read-only plan / loads the binding, `prepare_command` persists
the intent (metadata only), a strict durable audit event is written, and only after
approval does `commands.dispatch` claim the single-use lease and call the executor here.

Executor contract (see `secure.commands`):

* `DefinitiveFailure` only when NO registry write happened: preflight stale (409), audit
  unavailable before the first write (503), a definite store refusal on the first write.
* Anything else is recorded by `dispatch` as `unknown` and must be reconciled, never re-run:
  `RegistryCommandUnknown` is raised for a partial batch, a mid-batch conflict, and a write
  whose outcome could not be settled after a timeout.

The executors never see a secret: the lease payload holds ids, a digest and a version.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional

from . import audit, commands
from .registry import (
    BindingInvalid, BindingNotFound, IntegrationRegistry, PartialApply, RegistryError, StaleTarget, StoreError, WriteOutcomeUnknown,
)

logger = logging.getLogger(__name__)

ACTION_DISCOVER = "integration:discover"
ACTION_VERIFY = "integration:verify"
ACTION_RECONCILE = "integration:reconcile"
TARGET_REGISTRY = "integration-registry"
REQUIRES_NEW_APPROVAL = "requires_new_approval"


class RegistryCommandUnknown(Exception):
    """The registry may have been written (fully, partly or not at all) and cannot be told.

    Raised from an executor so `commands.dispatch` records `unknown` (reconcile, never
    re-run). `result` carries ids and reason codes only."""

    def __init__(self, code: str, result: Optional[Dict[str, Any]] = None):
        super().__init__(code)
        self.code = code
        self.result = result or {}


# --------------------------------------------------------------------------- registries


def build_registry(*, with_clients: bool):
    """Registry wired to real AWS/vendor readers. Pure construction: no call is made here."""
    import os

    from core import aws_clients, region_config
    from core.config import settings
    from .clients import AwsSecretResolver
    from .clients.langfuse import LangfuseClient, fetch_project_id
    from .clients.litellm import LiteLLMClient
    from .registry import (
        AwsDeploymentSource, AwsInventory, DynamoIntegrationStore, FoundationLangfuseDirectory, NotConfiguredStore,
    )
    from datetime import datetime, timezone

    now = lambda: datetime.now(timezone.utc)  # noqa: E731
    name = os.environ.get("SECURE_INTEGRATIONS_TABLE_NAME", "").strip()
    region = region_config.table_region("SECURE_INTEGRATIONS")
    store = DynamoIntegrationStore(aws_clients.resource("dynamodb", region).Table(name)) if name else NotConfiguredStore()
    resolver = AwsSecretResolver()
    deployments = AwsDeploymentSource(
        aws_clients.resource("dynamodb", region_config.table_region("DEPLOYMENTS")).Table(settings.DEPLOYMENTS_TABLE_NAME)
    )

    def describe_secret(secret_region: str, secret_name: str) -> str:
        return aws_clients.client("secretsmanager", secret_region).describe_secret(SecretId=secret_name)["ARN"]

    def clients(binding):
        lf = LangfuseClient(binding, resolve_secret=resolver) if binding.langfuse_secret_arn else None
        return LiteLLMClient(binding, resolve_secret=resolver), lf

    return IntegrationRegistry(
        store, now=now, region=region, deployments=deployments,
        client_factory=clients if with_clients else None,
        inventory=AwsInventory(lambda service, r: aws_clients.client(service, r)),
        langfuse=FoundationLangfuseDirectory(
            deployments.list_foundation_records, describe_secret,
            lambda endpoint, arn: fetch_project_id(endpoint, arn, resolve_secret=resolver),
        ),
    )


def _build_command_registry() -> IntegrationRegistry:
    return build_registry(with_clients=True)


#: Registry used by executors and revision recomputation. Replaceable in tests.
registry_provider: Callable[[], IntegrationRegistry] = _build_command_registry


# --------------------------------------------------------------------------- revisions


def binding_revision(integration_id: str, binding_version: int) -> str:
    return commands.revision_of({"integration_id": integration_id, "binding_version": int(binding_version)})


def _discover_revision(payload: Dict[str, Any]) -> str:
    return registry_provider().plan_discovery().plan_digest


def _binding_current_revision(payload: Dict[str, Any]) -> str:
    binding = registry_provider().get_binding(payload["integration_id"])
    return binding_revision(binding.id, binding.binding_version)


# --------------------------------------------------------------------------- audit helpers


def _started(lease: "commands.ExecutionLease", details: Dict[str, Any]) -> None:
    """Strict audit BEFORE the first registry write. Unavailable -> definite failure, no write."""
    try:
        audit.record(audit.STARTED, actor=lease.requested_by, intent_id=lease.intent_id, action=lease.action,
                     target=lease.target, details={"revision": lease.revision, "lease_id": lease.lease_id, **details})
    except audit.AuditUnavailable as exc:
        raise commands.DefinitiveFailure("audit_unavailable", {"code": "audit_unavailable", "reason": exc.code, "written": ""}, 503) from None


def _finished(event: str, lease: "commands.ExecutionLease", details: Dict[str, Any]) -> str:
    """Final event, after the outcome is known. A failure here cannot undo the write, so it
    is reported (`audit=incomplete`) instead of changing the command outcome."""
    try:
        audit.record(event, actor=lease.requested_by, intent_id=lease.intent_id, action=lease.action,
                     target=lease.target, details=details)
        return "recorded"
    except audit.AuditUnavailable:
        logger.error("final audit event %s for %s was not durable", event, lease.intent_id)
        return "incomplete"


def _ids(values: List[str]) -> str:
    return ",".join(values)


def _no_write(lease, code: str, status: int, extra: Optional[Dict[str, Any]] = None, event: str = audit.FAILED) -> "commands.DefinitiveFailure":
    result = {"code": code, "written": "", **(extra or {})}
    result["audit"] = _finished(event, lease, {"outcome": "no_write", "code": code})
    return commands.DefinitiveFailure(code, result, status)


def _unknown(lease, code: str, detail: Dict[str, Any]) -> RegistryCommandUnknown:
    flat = {"code": code, **{k: (_ids(v) if isinstance(v, list) else v) for k, v in detail.items()}}
    flat["audit"] = _finished(audit.UNKNOWN, lease, {"outcome": "unknown", **flat})
    return RegistryCommandUnknown(code, flat)


# --------------------------------------------------------------------------- executors


def _execute_discover(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    digest = lease.payload["plan_digest"]
    _started(lease, {"plan_digest": digest})
    try:
        report = registry_provider().apply_discovery(expected_digest=digest)
    except StaleTarget as exc:
        if not exc.written:
            raise _no_write(lease, REQUIRES_NEW_APPROVAL, 409, event=audit.STALE) from None
        raise _unknown(lease, "partial_stale", {"written": exc.written, "not_attempted": exc.not_attempted}) from None
    except PartialApply as exc:
        if not exc.written and not exc.ambiguous:  # first write definitely refused: nothing changed
            raise _no_write(lease, exc.failed[0].code, 503, {"not_attempted": _ids(exc.not_attempted)}) from None
        raise _unknown(lease, "partial_apply" if not exc.ambiguous else "write_outcome_unknown", exc.detail()
                       | {"failed": _ids([f"{f.integration_id}:{f.code}" for f in exc.failed])}) from None
    except RegistryError as exc:  # plan phase: nothing was written
        raise _no_write(lease, exc.code, 503) from None
    result = {"code": "applied", "written": _ids(report.written), "confirmed_after_error": _ids(report.confirmed_after_error), "plan_digest": digest}
    result["audit"] = _finished(audit.SUCCEEDED, lease, {"outcome": "applied", "written": _ids(report.written)})
    return result


def _single(lease, run: Callable[[], Any], describe: Callable[[Any], Dict[str, Any]]) -> Dict[str, Any]:
    iid, version = lease.payload["integration_id"], int(lease.payload["expected_version"])
    _started(lease, {"integration_id": iid, "expected_version": version})
    try:
        out = run()
    except StaleTarget:
        raise _no_write(lease, REQUIRES_NEW_APPROVAL, 409, event=audit.STALE) from None
    except WriteOutcomeUnknown as exc:
        raise _unknown(lease, "write_outcome_unknown", {"integration_id": iid, "cause": exc.cause_code}) from None
    except BindingNotFound:
        raise _no_write(lease, "binding_not_found", 404) from None
    except BindingInvalid:
        raise _no_write(lease, "binding_invalid", 422) from None
    except (StoreError, RegistryError) as exc:  # a definite refusal: nothing was written
        raise _no_write(lease, exc.code, 503) from None
    result = {"code": "applied", "integration_id": iid, **describe(out)}
    result["audit"] = _finished(audit.SUCCEEDED, lease, {"outcome": "applied", "integration_id": iid, **describe(out)})
    return result


def _execute_verify(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    p = lease.payload
    return _single(
        lease, lambda: registry_provider().verify(p["integration_id"], expected_version=int(p["expected_version"])),
        lambda b: {"binding_version": b.binding_version},
    )


def _execute_reconcile(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    p = lease.payload
    return _single(
        lease, lambda: registry_provider().reconcile(p["integration_id"], expected_version=int(p["expected_version"])),
        lambda b: {"binding_version": b.binding_version, "rollout_state": b.rollout_state},
    )


commands.register_executor(ACTION_DISCOVER, _execute_discover, _discover_revision)
commands.register_executor(ACTION_VERIFY, _execute_verify, _binding_current_revision)
commands.register_executor(ACTION_RECONCILE, _execute_reconcile, _binding_current_revision)
