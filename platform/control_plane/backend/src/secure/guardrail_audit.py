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

from typing import Any, Dict, Optional

from models.govern_audit import AuditCategory, AuditEvent, AuditSeverity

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
    req = audit.command_event(event_type, source=SOURCE, category=AuditCategory.GUARDRAIL, actor=actor, intent_id=intent_id,
                              action=action, target=target, is_test=bool(is_test), details=details, severity=severity)
    return audit.append_strict(req, created_by=actor or "unknown")


def audited_discovery(svc: Any, actor: str) -> Dict[str, Any]:
    """The explicit Bedrock -> template-table discovery, strictly audited (Secure review F6).

    Discovery writes control-plane rows, so it is never run by a read. A `requested` event is
    made durable before the first Bedrock call (AuditUnavailable: nothing listed, nothing
    written); the outcome event after it cannot undo the import and is reported as
    `audit: incomplete` when it fails."""
    import uuid

    run_id = f"grdisc-{uuid.uuid4().hex[:16]}"
    record(REQUESTED, actor=actor, intent_id=run_id, action="guardrail:discover", target="bedrock-guardrails")
    result = svc.discover_aws_guardrails() or {}
    event = SUCCEEDED if result.get("success") else FAILED
    try:
        record(event, actor=actor, intent_id=run_id, action="guardrail:discover", target="bedrock-guardrails",
               details={"synced": result.get("synced", 0), "discovered": result.get("discovered", 0),
                        "errors": result.get("errors", 0) if isinstance(result.get("errors"), int) else 0})
        result["audit"] = "recorded"
    except AuditUnavailable:
        result["audit"] = "incomplete"
    return result
