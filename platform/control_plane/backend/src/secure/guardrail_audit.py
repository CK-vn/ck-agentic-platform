"""Strict durable audit events for guardrail authoring commands (Secure T08).

A thin, Guardrail-specific caller of the generic `secure.audit.append_strict`. It does NOT
reuse `secure.audit.record`, which stamps the integration-registry source and event names on
every event. Here the source is `ck-guardrail-tools`, the category is GUARDRAIL, and every
event says whether it is TEST traffic (`is_test`), so an examiner can separate a paid test
call from a configuration change.

`AuditUnavailable` means the event was not made durable. Callers decide what that means:
before a mutation it stops the mutation; after one it is reported as `audit: incomplete`
(or recorded `unknown` for reconciliation) because it cannot undo the write.

Details carry ids, counts and reason codes only. Never prompt, context, document text, ARN
or vendor text.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from models.govern_audit import AuditCategory, AuditEvent, AuditEventCreate, AuditSeverity

from . import audit
from .audit import AuditUnavailable  # noqa: F401 - re-exported for callers

SOURCE = "ck-guardrail-tools"
REQUESTED = "secure.guardrail.command.requested"
STARTED = "secure.guardrail.command.started"
SUCCEEDED = "secure.guardrail.command.succeeded"
FAILED = "secure.guardrail.command.failed"
UNKNOWN = "secure.guardrail.command.unknown"


def record(event_type: str, *, actor: str, intent_id: str, action: str, target: str, is_test: bool = False,
           details: Optional[Dict[str, Any]] = None, severity: AuditSeverity = AuditSeverity.MEDIUM) -> AuditEvent:
    """Durably append one guardrail command event. Raises AuditUnavailable instead of buffering."""
    context = {"source": SOURCE, "intent_id": intent_id, "command": action, "target": target,
               "is_test": bool(is_test), **(details or {})}
    req = AuditEventCreate(
        category=AuditCategory.GUARDRAIL,
        severity=severity,
        actor=(actor or "unknown")[:240],
        summary=f"{event_type} {action}"[:500],
        action=event_type,
        evidence=intent_id[:500],
        decision_context=json.dumps(context, sort_keys=True, default=str)[:4000],
    )
    return audit.append_strict(req, created_by=actor or "unknown")
