"""Strict durable audit for protected Secure commands.

`GovernAuditService.append` never raises: when the audit table cannot be written it buffers
the event in process memory and returns it as if it had been recorded. That is right for a
best-effort feed and wrong for a protected command, where "audited" must mean "persisted".
`append_strict` appends and then refuses to proceed unless the event actually reached
DynamoDB (`was_buffered` is the per-event, non-racy answer; see its docstring). An event
that was buffered stays in the buffer, so the examiner feed still shows it, but the caller
is told it was NOT durable.

Details carry reason codes and ids only: no ARN, endpoint, secret or vendor text.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable, Dict, Optional

from models.govern_audit import AuditCategory, AuditEvent, AuditEventCreate, AuditSeverity

logger = logging.getLogger(__name__)

SOURCE = "ck-integration-registry"
REQUESTED = "secure.integration.command.requested"
STARTED = "secure.integration.command.started"
SUCCEEDED = "secure.integration.command.succeeded"
FAILED = "secure.integration.command.failed"
STALE = "secure.integration.command.stale"
UNKNOWN = "secure.integration.command.unknown"


class AuditUnavailable(Exception):
    """The audit event could not be made durable. `code` is a reason code, never text."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _default_service() -> Any:
    from core import aws_clients, region_config
    from core.config import settings
    from services.govern_audit_service import GovernAuditService

    def build() -> Any:
        return GovernAuditService(table_name=settings.GOVERN_AUDIT_TABLE_NAME, region=region_config.table_region("GOVERN_AUDIT"))

    # Same cache key as api.routes.govern_audit.get_service: one shared instance.
    return aws_clients.process_cached("govern_audit:get_service", build)


#: Replaceable in tests. Production resolves the shared GovernAuditService.
service_provider: Callable[[], Any] = _default_service


def append_strict(req: AuditEventCreate, *, created_by: str) -> AuditEvent:
    try:
        service = service_provider()
        event = service.append(req, created_by=created_by)
        buffered = service.was_buffered(event.id)
    except Exception as exc:  # noqa: BLE001 - any failure means "not durable"
        logger.error("strict audit append failed: %s", type(exc).__name__)
        raise AuditUnavailable("audit_append_failed") from None
    if buffered:
        logger.error("strict audit append for %s was buffered, not persisted", req.action)
        raise AuditUnavailable("audit_buffered")
    return event


def record(event_type: str, *, actor: str, intent_id: str, action: str, target: str, details: Optional[Dict[str, Any]] = None,
           severity: AuditSeverity = AuditSeverity.MEDIUM) -> AuditEvent:
    """Durably append one command event. Raises AuditUnavailable instead of buffering."""
    context = {"source": SOURCE, "intent_id": intent_id, "command": action, "target": target, "is_test": False, **(details or {})}
    req = AuditEventCreate(
        category=AuditCategory.CONFIG,
        severity=severity,
        actor=(actor or "unknown")[:240],
        summary=f"{event_type} {action}"[:500],
        action=event_type,
        evidence=intent_id[:500],
        decision_context=json.dumps(context, sort_keys=True, default=str)[:4000],
    )
    return append_strict(req, created_by=actor or "unknown")
