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
from datetime import datetime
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

    # Own key: process_cached keys must be unique across the backend (test_credential_lifetime_boundaries), so this
    # does not share a slot with api.routes.govern_audit.get_service. Same table and region; the strict path reads
    # was_buffered() on this instance, so it needs no state from the route's instance.
    return aws_clients.process_cached("secure_audit:strict_service", build)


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


def append_strict_once(req: AuditEventCreate, *, event_id: str, ts: datetime, created_by: str) -> None:
    """`append_strict` under an identity the caller can repeat: overlapping or retried
    publishers leave one record."""
    try:
        service_provider().append_once(req, event_id=event_id, ts=ts, created_by=created_by)
    except Exception as exc:  # noqa: BLE001 - any failure means "not durable"
        logger.error("strict audit append failed: %s", type(exc).__name__)
        raise AuditUnavailable("audit_append_failed") from None


#: Context fields the wrapper owns. `details` can add fields but never replace these, so a
#: caller's details dict cannot relabel an event's source, intent, command, target or
#: test/production class.
IMMUTABLE_CONTEXT = ("source", "intent_id", "command", "target", "is_test")


def command_event(event_type: str, *, source: str, category: AuditCategory, actor: str, intent_id: str, action: str,
                  target: str, is_test: bool = False, details: Optional[Dict[str, Any]] = None,
                  severity: AuditSeverity = AuditSeverity.MEDIUM) -> AuditEventCreate:
    """One command audit event. `is_test` must be a real bool: production is the default and
    test traffic says so explicitly."""
    if not isinstance(is_test, bool):
        raise TypeError("is_test must be a bool")
    extra = {k: v for k, v in (details or {}).items() if k not in IMMUTABLE_CONTEXT}
    context = {**extra, "source": source, "intent_id": intent_id, "command": action, "target": target, "is_test": is_test}
    return AuditEventCreate(
        category=category,
        severity=severity,
        actor=(actor or "unknown")[:240],
        summary=f"{event_type} {action}"[:500],
        action=event_type,
        evidence=intent_id[:500],
        decision_context=json.dumps(context, sort_keys=True, default=str)[:4000],
    )


def record(event_type: str, *, actor: str, intent_id: str, action: str, target: str, is_test: bool = False,
           details: Optional[Dict[str, Any]] = None, severity: AuditSeverity = AuditSeverity.MEDIUM) -> AuditEvent:
    """Durably append one integration-registry command event. Raises AuditUnavailable instead of buffering."""
    req = command_event(event_type, source=SOURCE, category=AuditCategory.CONFIG, actor=actor, intent_id=intent_id,
                        action=action, target=target, is_test=is_test, details=details, severity=severity)
    return append_strict(req, created_by=actor or "unknown")
