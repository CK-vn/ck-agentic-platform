"""Approval-policy self-governance (F4): policy create/update/disable/delete are commands.

The approval policies decide who must approve everything else, so changing them is the
most privileged operation the engine has. Each change is a server-defined command:

    approval_policy:create   target = policy_id (server-derived, deterministic per key)
    approval_policy:update   (includes disable: status -> "disabled")
    approval_policy:delete

* The `after` row is built server-side from validated fields. General policy creation
  requires approval. The coding-pilot endpoint derives an exact-scope auto-approval
  for coding session keys. Neither endpoint accepts a client-supplied `mode`.
* revision = hash(op, policy_id, BEFORE content, AFTER content). The executor re-reads the
  stored row; any edit since the request was made is a revision mismatch, and the write
  itself is conditional on the row still being the `before` it was approved against.
* Server minimum terms: `approval_policy` is not an authorable kind, so only a wildcard
  (`*`) policy can match these commands, and that could lower the bar. The gate refuses any
  policy command whose server verdict is not `require_approval` by ADMIN with quorum >=
  MIN_QUORUM: the intent is withdrawn and nothing is written. With no wildcard policy the
  engine's unmatched default (ADMIN, 1 approver) applies. The requester can never approve
  (commands.cast_vote), so a change always needs another ADMIN.
* Strict durable audit: REQUESTED before the 202 (an unauditable request is withdrawn),
  STARTED before the first write (unauditable -> no write), SUCCEEDED/UNKNOWN after.
* A pending change has no effect: the live policy rows are untouched until the approved
  executor runs, and existing approved intents of other commands are invalidated by the
  policy fingerprint once it does.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from botocore.exceptions import BotoCoreError, ClientError

from models.govern_audit import AuditCategory, AuditEvent

from . import audit, commands

logger = logging.getLogger(__name__)

KIND = "approval_policy"
ACTION_CREATE = f"{KIND}:create"
ACTION_UPDATE = f"{KIND}:update"
ACTION_DELETE = f"{KIND}:delete"
OPS = {"create": ACTION_CREATE, "update": ACTION_UPDATE, "delete": ACTION_DELETE}
MIN_ROLE = "ADMIN"
MIN_QUORUM = 1

#: Coding-pilot session keys run under their own kind, so a pre-approval for them can never
#: pre-approve a console virtual key. Only server code opens commands of this kind.
CODING_KEY_KIND = "coding_gateway_key"


def coding_scope(integration_id: str, verb: str) -> str:
    """The only `resource_pattern` a session-key pre-approval may carry."""
    return integration_id if verb == "create" else f"{integration_id}/*"

SOURCE = "ck-approval-policy"
REQUESTED = "secure.approval_policy.command.requested"
STARTED = "secure.approval_policy.command.started"
SUCCEEDED = "secure.approval_policy.command.succeeded"
FAILED = "secure.approval_policy.command.failed"
UNKNOWN = "secure.approval_policy.command.unknown"

#: The content fields of a policy row. Bookkeeping (`created_at`, `updated_at`) is not
#: content: it is written by the executor and used only as the write precondition.
CONTENT_FIELDS = ("policy_id", "name", "description", "resource_kind", "resource_pattern", "action_pattern",
                  "required_role", "quorum", "sla_hours", "status", "mode")

#: Set by api.routes.approval_policies: the approval-policies DynamoDB table handle.
table_provider: Callable[[], Any] = lambda: (_ for _ in ()).throw(commands.StoreUnavailable("policy table not wired"))


class GateRefused(commands.CommandError):
    status_code, code = 409, "policy_gate_minimum_not_met"


class PolicyStoreUnavailable(commands.CommandError):
    status_code, code = 503, "approval_policy_store_unavailable"


class PolicyWriteUnknown(Exception):
    """The policy table may have been written; reconcile, never re-run."""

    def __init__(self, code: str, result: Optional[Dict[str, Any]] = None):
        super().__init__(code)
        self.code, self.result = code, result or {}


def policy_id_for(principal: str, idempotency_key: str) -> str:
    basis = f"{commands.normalize_principal(principal)}\x1f{idempotency_key}"
    return "pol-" + hashlib.sha256(basis.encode()).hexdigest()[:24]


def content(row: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    out = {k: row[k] for k in CONTENT_FIELDS if k in row}
    if "quorum" in out:
        out["quorum"] = int(out["quorum"])
    if "sla_hours" in out:
        out["sla_hours"] = int(out["sla_hours"])
    return out


def read_current(policy_id: str) -> Optional[Dict[str, Any]]:
    try:
        return table_provider().get_item(Key={"policy_id": policy_id}, ConsistentRead=True).get("Item")
    except commands.CommandError:
        raise
    except (ClientError, BotoCoreError, Exception) as exc:  # noqa: BLE001 - unreadable is a refusal
        raise PolicyStoreUnavailable(f"approval policy store could not be read ({type(exc).__name__})") from None


def revision(op: str, policy_id: str, before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]]) -> str:
    return commands.revision_of({"op": op, "policy_id": policy_id, "before": content(before), "after": content(after)})


def _current_revision(payload: Dict[str, Any]) -> str:
    current = read_current(payload["policy_id"])
    if payload["op"] == "create":
        # A create is approved against "absent"; any existing row is a mismatch.
        return revision("create", payload["policy_id"], None, payload.get("after")) if current is None else "exists"
    return revision(payload["op"], payload["policy_id"], current, payload.get("after"))


def _meets_minimum(mode: str, required_role: Any, quorum: Any) -> bool:
    from services import approval_policy_engine as engine

    return (mode == engine.MODE_REQUIRE_APPROVAL and str(required_role or "").upper() == MIN_ROLE
            and int(quorum or 0) >= MIN_QUORUM)


def require_minimum(op: str, policy_id: str) -> None:
    """The server verdict for this policy command must be at least the fixed minimum.

    Checked before the intent exists, and again by the executor before it writes, so a
    wildcard policy authored (or approved) in between cannot lower the bar for a change
    that is already in flight. Unreadable policy store -> PolicyUnavailable (503)."""
    from services import approval_policy_engine as engine

    try:
        verdict = engine.evaluate(kind=KIND, resource_id=policy_id, action=op)
    except Exception as exc:  # noqa: BLE001
        raise commands.PolicyUnavailable(f"approval policy could not be evaluated ({type(exc).__name__})") from None
    if not verdict.policy_read_ok:
        raise commands.PolicyUnavailable(verdict.reason or "approval policy store unreadable")
    if not _meets_minimum(verdict.mode, verdict.required_role, verdict.quorum):
        raise GateRefused(
            "the approval policy governing policy changes is weaker than the server minimum "
            f"({MIN_ROLE} approval, quorum >= {MIN_QUORUM}); remove the wildcard policy that matches "
            f"'{KIND}' commands",
            policy_id=policy_id,
        )


def _check_minimum(intent: "commands.CommandIntent") -> None:
    role_ok = str(intent.required_role or "").upper() == MIN_ROLE
    if intent.status != commands.PENDING or not role_ok or int(intent.quorum or 0) < MIN_QUORUM:
        raise GateRefused(
            "the approval policy governing policy changes is weaker than the server minimum "
            f"({MIN_ROLE} approval, quorum >= {MIN_QUORUM}); remove the wildcard policy that matches "
            f"'{KIND}' commands",
            intent_id=intent.intent_id,
        )


def submit(actor: Any, op: str, policy_id: str, before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]],
           idempotency_key: str, label: str) -> "commands.CommandIntent":
    """prepare -> server-minimum check -> strict audit. Writes no policy. Raises CommandError."""
    if op == "update" and before is not None and after is not None:
        from services.approval_policy_engine import MODE_AUTO_APPROVE

        scope_fields = ("resource_kind", "resource_pattern", "action_pattern")
        auto_approval = str(before.get("mode", "")).strip().lower() == MODE_AUTO_APPROVE
        pilot_policy = CODING_KEY_KIND in (before.get("resource_kind"), after.get("resource_kind"))
        if auto_approval and pilot_policy and any(before.get(k) != after.get(k) for k in scope_fields):
            raise commands.InvalidRequest(
                "the scope of a coding-pilot auto-approval cannot be changed; "
                "disable or delete it and request a new one"
            )
    action = OPS[op]
    require_minimum(op, policy_id)
    payload = {
        "op": op, "policy_id": policy_id, "after": content(after),
        "expected_updated_at": (before or {}).get("updated_at") or "",
    }
    intent = commands.prepare_command(
        actor, action, policy_id, revision(op, policy_id, before, after), idempotency_key,
        payload=payload, label=label, justification=f"{op} approval policy {label}",
    )
    if not intent.created:
        return intent
    try:
        _check_minimum(intent)
    except GateRefused:
        _withdraw(actor, intent.intent_id, "policy gate minimum not met")
        raise
    try:
        record(REQUESTED, actor=commands.normalize_principal(getattr(actor, "principal", "")),
               intent_id=intent.intent_id, action=action, target=policy_id,
               details={"revision": intent.revision, "status": intent.status, "op": op})
    except audit.AuditUnavailable as exc:
        _withdraw(actor, intent.intent_id, "audit unavailable")
        raise commands.StoreUnavailable(f"the request could not be audited ({exc.code}); nothing was written") from None
    return intent


def record(event_type: str, *, actor: str, intent_id: str, action: str, target: str,
           details: Optional[Dict[str, Any]] = None) -> AuditEvent:
    """Durably append one approval-policy command event. Raises AuditUnavailable instead of buffering.

    There is no `is_test` input: a policy change is always production. The category is CONFIG,
    not APPROVAL, because SR 26-2 and graduation count APPROVAL events as recorded human
    decisions, which a requested or failed policy change is not."""
    req = audit.command_event(event_type, source=SOURCE, category=AuditCategory.CONFIG, actor=actor,
                              intent_id=intent_id, action=action, target=target, details=details)
    return audit.append_strict(req, created_by=actor or "unknown")


def _withdraw(actor: Any, intent_id: str, why: str) -> None:
    try:
        commands.cancel_command(actor, intent_id, comment=why)
    except commands.CommandError:
        logger.error("could not withdraw policy intent %s (%s)", intent_id, why)


def _audit(event: str, lease: "commands.ExecutionLease", details: Dict[str, Any]) -> None:
    record(event, actor=lease.requested_by, intent_id=lease.intent_id, action=lease.action,
           target=lease.target, details={"revision": lease.revision, "lease_id": lease.lease_id, **details})


def _execute(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    p = lease.payload
    op, policy_id, after = p["op"], p["policy_id"], p.get("after")
    expected = p.get("expected_updated_at") or ""
    try:
        require_minimum(op, policy_id)
    except commands.CommandError as exc:
        raise commands.DefinitiveFailure(exc.message, status_code=exc.status_code) from None
    try:
        _audit(STARTED, lease, {"op": op})
    except audit.AuditUnavailable as exc:
        raise commands.DefinitiveFailure(f"audit unavailable ({exc.code}); nothing was written", status_code=503) from None
    now = datetime.now(timezone.utc).isoformat()
    table = table_provider()
    try:
        if op == "create":
            item = {**after, "created_at": now, "updated_at": now, "changed_by": lease.requested_by,
                    "change_request_id": lease.intent_id}
            table.put_item(Item=item, ConditionExpression="attribute_not_exists(policy_id)")
        elif op == "update":
            current = read_current(policy_id) or {}
            item = {**after, "created_at": current.get("created_at", now), "updated_at": now,
                    "changed_by": lease.requested_by, "change_request_id": lease.intent_id}
            table.put_item(Item=item, **_unchanged_since(expected))
        else:
            table.delete_item(Key={"policy_id": policy_id}, **_unchanged_since(expected))
    except ClientError as exc:
        if (exc.response or {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            _safe_audit(FAILED, lease, {"op": op, "outcome": "no_write", "code": "stale"})
            raise commands.DefinitiveFailure("the policy changed after this request was approved; nothing was written",
                                             status_code=409) from None
        _safe_audit(UNKNOWN, lease, {"op": op, "outcome": "unknown"})
        raise PolicyWriteUnknown("write_outcome_unknown", {"policy_id": policy_id}) from None
    except commands.CommandError:
        raise
    except Exception:  # noqa: BLE001 - a timeout may have written
        _safe_audit(UNKNOWN, lease, {"op": op, "outcome": "unknown"})
        raise PolicyWriteUnknown("write_outcome_unknown", {"policy_id": policy_id}) from None
    _safe_audit(SUCCEEDED, lease, {"op": op, "outcome": "applied"})
    return {"policy_id": policy_id, "op": op}


def _unchanged_since(expected: str) -> Dict[str, Any]:
    """Write precondition: the row is still the `before` this change was approved against."""
    if expected:
        return {"ConditionExpression": "attribute_exists(policy_id) AND updated_at = :u",
                "ExpressionAttributeValues": {":u": expected}}
    return {"ConditionExpression": "attribute_exists(policy_id) AND attribute_not_exists(updated_at)"}


def _safe_audit(event: str, lease: "commands.ExecutionLease", details: Dict[str, Any]) -> None:
    try:
        _audit(event, lease, details)
    except audit.AuditUnavailable:
        logger.error("final policy audit event %s for %s was not durable", event, lease.intent_id)


for _action in OPS.values():
    commands.register_executor(_action, _execute, _current_revision)
