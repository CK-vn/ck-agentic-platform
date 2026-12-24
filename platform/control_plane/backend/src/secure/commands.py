"""Durable approval gate for protected platform operations (Secure T04).

Flow: verified actor -> server-side policy verdict -> durable intent -> votes ->
single-use execution claim -> executor -> recorded outcome / reconciliation.

Nothing in here performs a protected side effect. Callers declare an action
("<kind>:<verb>", e.g. "application:deploy") and an executor; the executor only runs
after `claim_execution` has won a conditional write, so a given intent executes at most
once no matter how many times dispatch is retried.

STORAGE. Intents are rows in the existing approval-requests table (pk `request_id`), so
they appear in the Approval Queue with no schema change. Every state change is a
compare-and-swap on a `version` attribute (`attribute_not_exists(version)` for legacy
rows written before this module, which count as version 0). Preconditions (status,
voters, expiry, revision) are checked in Python against the row read at that version, so
a concurrent approve/deny/expire/claim loses the CAS and re-reads instead of
double-transitioning. The whole item is rewritten on each CAS, which preserves every
attribute other writers (enqueue_approval, attribution) put on the row.

IMPLEMENTED SIGNATURES (frozen names, keyword extensions):

    prepare_command(actor, action, target, revision, idempotency_key, *, payload=None,
                    label=None, justification="", scope_use_case_id=None,
                    review_body=None, now=None) -> CommandIntent
    cast_vote(actor, intent_id, decision, *, comment="", now=None) -> ApprovalState
    claim_execution(intent_id, revision, *, now=None) -> ExecutionLease

plus cancel_command, expire_if_due, complete_execution, reconcile_execution,
register_executor, dispatch, get_intent, actor_from_request.

`actor` is any object exposing `principal` (verified identity string) and `role`
(core.rbac.Role or its name). `Actor` below is the plain form; lane D's AuthorizedActor
can be passed directly once it carries those two attributes.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError

from core import aws_clients
from core.config import settings
from core.region_config import table_region
from core.rbac import Role

logger = logging.getLogger(__name__)

# ─── Errors (each carries the HTTP status a route should surface) ─────────────────────


class CommandError(Exception):
    status_code = 409
    code = "conflict"

    def __init__(self, message: str, **context: Any) -> None:
        super().__init__(message)
        self.message = message
        self.context = context

    def to_detail(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message, **self.context}


class Unauthenticated(CommandError):
    status_code, code = 401, "unauthenticated"


class Forbidden(CommandError):
    status_code, code = 403, "forbidden"


class SelfApproval(Forbidden):
    code = "self_approval"


class InsufficientRole(Forbidden):
    code = "insufficient_role"


class PolicyDenied(Forbidden):
    code = "policy_denied"


class NotFound(CommandError):
    status_code, code = 404, "not_found"


class InvalidRequest(CommandError):
    status_code, code = 400, "invalid_request"


class NotPending(CommandError):
    code = "not_pending"


class DuplicateVote(CommandError):
    code = "duplicate_vote"


class Expired(CommandError):
    code = "expired"


class ApprovalPending(CommandError):
    code = "approval_pending"


class RevisionMismatch(CommandError):
    code = "revision_mismatch"


class PolicyChanged(CommandError):
    code = "policy_changed"


class IdempotencyConflict(CommandError):
    code = "idempotency_conflict"


class AlreadyClaimed(CommandError):
    code = "already_claimed"


class ReconcileRequired(CommandError):
    code = "reconcile_required"


class RequiresNewApproval(CommandError):
    """A pre-canonical-identity row whose principals cannot be compared safely."""
    code = "requires_new_approval"


class NotDispatchable(CommandError):
    code = "not_dispatchable"


class InputsRequired(CommandError):
    """Approved, but write-only inputs (secrets) must be resubmitted by the requester."""
    code = "write_only_inputs_required"


class ConcurrentUpdate(CommandError):
    code = "concurrent_update"


class PolicyUnavailable(CommandError):
    status_code, code = 503, "policy_unavailable"


class StoreUnavailable(CommandError):
    status_code, code = 503, "approval_store_unavailable"


class DefinitiveFailure(Exception):
    """Raised by an executor when it KNOWS no external side effect happened.

    Any other exception from an executor is treated as an ambiguous outcome: the intent
    moves to `unknown` and cannot be re-executed until reconciled.
    """

    def __init__(self, message: str, result: Optional[Dict[str, Any]] = None, status_code: int = 500) -> None:
        super().__init__(message)
        self.result = result or {}
        self.status_code = status_code


# ─── Value types ──────────────────────────────────────────────────────────────────────

PENDING, APPROVED, DENIED, EXPIRED, CANCELLED = "pending", "approved", "denied", "expired", "cancelled"
EXEC_NONE, EXEC_CLAIMED, EXEC_SUCCEEDED, EXEC_FAILED, EXEC_UNKNOWN = (
    "none", "claimed", "succeeded", "failed", "unknown",
)
_DEV_SUFFIX = " (dev-auth, unverified)"
_MAX_CAS_RETRIES = 8
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:\-]{8,128}$")


@dataclass(frozen=True)
class Actor:
    principal: str
    role: Role


@dataclass(frozen=True)
class CommandIntent:
    intent_id: str
    action: str
    target: str
    revision: str
    idempotency_key: str
    requested_by: str
    status: str
    required_role: str
    quorum: int
    expires_at: str
    policy_id: str
    governed: bool
    execution_state: str
    created: bool  # False when an existing intent was replayed for this idempotency key
    row: Dict[str, Any] = field(repr=False, compare=False, default_factory=dict)


@dataclass(frozen=True)
class ApprovalState:
    intent_id: str
    status: str
    approvals: Tuple[str, ...]
    quorum: int
    required_role: str
    transitioned: bool  # True when THIS call moved the row to a final status
    execution_state: str
    row: Dict[str, Any] = field(repr=False, compare=False, default_factory=dict)


@dataclass(frozen=True)
class ExecutionLease:
    intent_id: str
    lease_id: str
    action: str
    target: str
    revision: str
    requested_by: str
    payload: Dict[str, Any]
    claimed_at: str
    #: Write-only inputs (secret values) supplied in-process by the requester for this
    #: execution only. NEVER persisted, logged or part of the revision.
    transient: Dict[str, Any] = field(default_factory=dict, repr=False, compare=False)


# ─── Store (CAS over the approval-requests table) ─────────────────────────────────────


def _table():
    """Handle on the approval-requests table (the same table the queue routes read)."""
    if not settings.APPROVAL_REQUESTS_TABLE_NAME:
        raise StoreUnavailable("APPROVAL_REQUESTS_TABLE_NAME is not configured; protected operations are disabled")
    return aws_clients.process_cached(
        "secure_commands:approval-requests-table",
        lambda: aws_clients.resource("dynamodb", table_region("APPROVAL_REQUESTS")).Table(
            settings.APPROVAL_REQUESTS_TABLE_NAME
        ),
    )


def _is_conditional_failure(e: ClientError) -> bool:
    return (e.response or {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def _store_error(e: Exception) -> StoreUnavailable:
    code = (getattr(e, "response", None) or {}).get("Error", {}).get("Code", type(e).__name__)
    return StoreUnavailable(f"approval store could not be read or written ({code})")


def _get(intent_id: str) -> Dict[str, Any]:
    try:
        item = _table().get_item(Key={"request_id": intent_id}, ConsistentRead=True).get("Item")
    except (ClientError, BotoCoreError) as e:
        raise _store_error(e) from e
    if not item:
        raise NotFound(f"approval request {intent_id} not found", intent_id=intent_id)
    return dict(item)


def _version(row: Dict[str, Any]) -> int:
    return int(row.get("version") or 0)


def _put_new(row: Dict[str, Any]) -> bool:
    """Insert iff absent. False when the id already exists."""
    try:
        _table().put_item(Item=row, ConditionExpression="attribute_not_exists(request_id)")
        return True
    except ClientError as e:
        if _is_conditional_failure(e):
            return False
        raise _store_error(e) from e
    except BotoCoreError as e:
        raise _store_error(e) from e


def _cas(row: Dict[str, Any], expected_version: int) -> bool:
    """Replace the row iff its version is still `expected_version`."""
    new = dict(row)
    new["version"] = expected_version + 1
    if expected_version == 0:
        kw = {"ConditionExpression": "attribute_not_exists(#ver) OR #ver = :ver",
              "ExpressionAttributeNames": {"#ver": "version"},
              "ExpressionAttributeValues": {":ver": 0}}
    else:
        kw = {"ConditionExpression": "#ver = :ver",
              "ExpressionAttributeNames": {"#ver": "version"},
              "ExpressionAttributeValues": {":ver": expected_version}}
    try:
        _table().put_item(Item=new, **kw)
        row["version"] = expected_version + 1
        return True
    except ClientError as e:
        if _is_conditional_failure(e):
            return False
        raise _store_error(e) from e
    except BotoCoreError as e:
        raise _store_error(e) from e


# ─── Helpers ──────────────────────────────────────────────────────────────────────────


def _now(now: Optional[datetime]) -> datetime:
    return now or datetime.now(timezone.utc)


def _parse_ts(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def _is_due(row: Dict[str, Any], now: datetime) -> bool:
    raw = row.get("expires_at")
    if not raw:
        # Only hand-made legacy rows lack it; every intent this module writes has one.
        return False
    exp = _parse_ts(raw)
    # Present but unparseable cannot be shown to be live: treat it as expired.
    return exp is None or now >= exp


#: Rows written with canonical_principal identities carry this marker. Rows WITHOUT it
#: predate it: their opaque (non-email) principals were stored LOWERCASED, so comparing
#: them with a case-preserved verified subject could let a requester pass as another
#: identity. Those rows fail closed (see `require_comparable_identity`); email principals
#: canonicalize identically either way and stay usable. Rows are never rewritten.
IDENTITY_SEMANTICS_VERSION = 2


def _is_email_principal(value: Any) -> bool:
    p = str(value or "").strip()
    if p.endswith(_DEV_SUFFIX):
        p = p[: -len(_DEV_SUFFIX)].strip()
    return "@" in p and not any(c.isspace() for c in p)


def require_comparable_identity(row: Dict[str, Any]) -> None:
    """Raise RequiresNewApproval (409) when a legacy row's identities are ambiguous.

    Legacy = no `identity_semantics_version`. Ambiguous = the requester or any recorded
    voter is not an email (an opaque subject, "unknown", ...). Applies to voting,
    requester cancel, replay, execution claims and resume; the remedy is a new request
    (or an ADMIN cancel). No case-folding guess is made.
    """
    if int(row.get("identity_semantics_version") or 0) >= IDENTITY_SEMANTICS_VERSION:
        return
    from core.model_decision_store import DECISION_PROVENANCE_RECORDED

    principals = [row.get("requested_by")] + list(row.get("approvers") or []) + [
        d.get("by") for d in (row.get("decisions") or []) if d.get("provenance") == DECISION_PROVENANCE_RECORDED
    ]
    if not all(_is_email_principal(p) for p in principals):
        raise RequiresNewApproval(
            "this request predates canonical identities and names a non-email principal; "
            "submit a new request",
            intent_id=row.get("request_id"),
        )


def normalize_principal(value: Any) -> str:
    """Comparison/storage key for an identity: lane B's `canonical_principal`.

    Emails are trimmed and lowercased; opaque subjects (Cognito `sub`, ...) keep their
    case, so two subjects differing only in case stay two principals for requester,
    vote, self-approval and idempotency checks. The dev-auth marker is stripped HERE
    (gate semantics: a dev-captured "alice@x (dev-auth, unverified)" is alice@x for
    distinct-voter and self-approval checks); the helper itself preserves it.
    """
    from secure.access import canonical_principal

    p = str(value or "").strip()
    if p.endswith(_DEV_SUFFIX):
        p = p[: -len(_DEV_SUFFIX)]
    return canonical_principal(p) or ""


def _principal(actor: Any) -> str:
    p = normalize_principal(getattr(actor, "principal", None))
    # "dev-auth (unverified)" is what core.rbac.authenticated_principal returns in dev
    # mode when no identity header was sent: no identity at all.
    if not p or p in ("unknown", "dev-auth", "dev-auth (unverified)"):
        raise Unauthenticated("a verified principal is required for protected operations")
    return p


def _role(actor: Any) -> Role:
    r = getattr(actor, "role", None)
    if isinstance(r, Role):
        return r
    try:
        return Role[str(r).upper()]
    except KeyError:
        return Role.VIEWER


def _required_role(row: Dict[str, Any]) -> Role:
    try:
        return Role[str(row.get("required_role") or "ADMIN").upper()]
    except KeyError:
        return Role.ADMIN  # unknown requirement is strictest, never weakest


def _quorum(row: Dict[str, Any]) -> int:
    try:
        return max(int(row.get("quorum") or 1), 1)
    except (TypeError, ValueError):
        return 1


def _approvers(row: Dict[str, Any]) -> Tuple[str, ...]:
    return tuple(normalize_principal(p) for p in (row.get("approvers") or []))


def _split_action(action: str) -> Tuple[str, str]:
    # rpartition: kinds may contain ':' (e.g. "registry_record:mcp"), verbs never do.
    kind, sep, verb = (action or "").rpartition(":")
    if not sep or not kind or not verb:
        raise InvalidRequest(f"action must be '<kind>:<verb>', got {action!r}")
    return kind, verb


def _fingerprint(verdict: Any) -> str:
    snap = dict(getattr(verdict, "snapshot", {}) or {})
    basis = {
        "mode": getattr(verdict, "mode", ""),
        "policy_id": getattr(verdict, "policy_id", ""),
        "updated_at": str(snap.get("updated_at") or ""),
        "required_role": getattr(verdict, "required_role", ""),
        "quorum": int(getattr(verdict, "quorum", 1) or 1),
    }
    return hashlib.sha256(json.dumps(basis, sort_keys=True).encode()).hexdigest()[:32]


def _evaluate(kind: str, target: str, verb: str) -> Any:
    """Server-side verdict. Never fails open: any error or unreadable store is a 503."""
    from services import approval_policy_engine as engine

    try:
        verdict = engine.evaluate(kind=kind, resource_id=target, action=verb)
    except Exception as e:  # noqa: BLE001 - any evaluator failure must block, not allow
        logger.warning("approval policy evaluation raised %s for %s/%s", type(e).__name__, kind, verb)
        raise PolicyUnavailable(f"approval policy could not be evaluated ({type(e).__name__})") from e
    if not getattr(verdict, "policy_read_ok", False):
        raise PolicyUnavailable(getattr(verdict, "reason", "") or "approval policy store unreadable")
    if verdict.mode == engine.MODE_DENY:
        raise PolicyDenied(
            verdict.reason or f"approval policy {verdict.policy_name or verdict.policy_id} denies {kind}:{verb}",
            policy_id=verdict.policy_id,
        )
    return verdict


def intent_id_for(principal: str, action: str, target: str, idempotency_key: str) -> str:
    basis = "\x1f".join((normalize_principal(principal), action, target, idempotency_key))
    return "cmd-" + hashlib.sha256(basis.encode()).hexdigest()[:32]


def revision_of(obj: Any) -> str:
    """Stable content revision for a JSON-serialisable description of a target."""
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def _to_intent(row: Dict[str, Any], created: bool) -> CommandIntent:
    return CommandIntent(
        intent_id=row["request_id"],
        action=row.get("command_action", ""),
        target=row.get("resource_id", ""),
        revision=row.get("command_revision", ""),
        idempotency_key=row.get("idempotency_key", ""),
        requested_by=row.get("requested_by", ""),
        status=row.get("status", ""),
        required_role=row.get("required_role", ""),
        quorum=_quorum(row),
        expires_at=row.get("expires_at", ""),
        policy_id=row.get("policy_id", ""),
        governed=bool(row.get("governed")),
        execution_state=row.get("execution_state", EXEC_NONE),
        created=created,
        row=row,
    )


def _to_state(row: Dict[str, Any], transitioned: bool) -> ApprovalState:
    return ApprovalState(
        intent_id=row["request_id"],
        status=row.get("status", ""),
        approvals=_approvers(row),
        quorum=_quorum(row),
        required_role=str(row.get("required_role") or "ADMIN"),
        transitioned=transitioned,
        execution_state=row.get("execution_state", EXEC_NONE),
        row=row,
    )


def payload_of(row: Dict[str, Any]) -> Dict[str, Any]:
    raw = row.get("command_payload")
    return json.loads(raw) if raw else {}


def public_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """Queue row safe for VIEWER responses: the stored command payload is withheld."""
    out = {k: v for k, v in row.items() if k != "command_payload"}
    try:
        names = write_only_fields(row) if row.get("command_payload") else []
    except Exception:  # noqa: BLE001 - one unreadable stored payload must not fail the whole queue
        names = []
    if names:
        # Names only: the queue can say the run waits for the requester's resubmission.
        out["write_only_fields"] = names
        if out.get("status") == APPROVED and out.get("execution_state", EXEC_NONE) == EXEC_NONE:
            out["effective_execution_state"] = "awaiting_write_only_inputs"
    if out.get("status") == PENDING and _is_due(row, datetime.now(timezone.utc)):
        out["effective_status"] = EXPIRED
    return out


def verified_principal_from_request(request: Any) -> Optional[str]:
    """The caller's identity ONLY when a verified token establishes it, else None.

    For writers that must decide whether to mark a stored identity trusted (e.g.
    `agent_registry_client.enqueue_approval(verified_principal=...)`). Delegates to lane
    B's `secure.access.principal_from_request`: a valid JWT with a `sub` yields its
    canonical principal (email if present, else the case-preserved subject). The
    dev-auth bypass, the x-user-email header, "unknown" and any failure yield None, so
    a header or an email-shaped string can never be marked trusted.
    """
    from secure.access import principal_from_request

    try:
        actor = principal_from_request(request)
    except Exception:  # noqa: BLE001 - no verified identity is an answer, not an error
        return None
    return actor.principal if actor.verified else None


def actor_from_request(request: Any, role: Any) -> Actor:
    """Plain Actor from the VERIFIED token (core.rbac.authenticated_principal).

    Never reads x-user-email for identity in production; in dev-auth the header-derived
    value is accepted with its unverified marker stripped for comparisons.
    """
    from core import rbac

    principal = rbac.authenticated_principal(request)
    if not principal:
        raise Unauthenticated("no verified identity on this request")
    return Actor(principal=principal, role=_role(Actor(principal, role)))


# ─── Public API ───────────────────────────────────────────────────────────────────────


def prepare_command(
    actor: Any,
    action: str,
    target: str,
    revision: str,
    idempotency_key: str,
    *,
    payload: Optional[Dict[str, Any]] = None,
    label: Optional[str] = None,
    justification: str = "",
    scope_use_case_id: Optional[str] = None,
    review_body: Optional[str] = None,
    now: Optional[datetime] = None,
) -> CommandIntent:
    """Evaluate policy server-side and persist the intent BEFORE any side effect.

    deny -> PolicyDenied (nothing written); unreadable/raising policy -> PolicyUnavailable
    (nothing written); auto_approve -> intent stored `approved` with policy provenance;
    anything else -> intent stored `pending`. Replaying the same idempotency key with the
    same action/target/revision returns the stored intent (`created=False`); with a
    different revision it raises IdempotencyConflict.
    """
    from core.model_decision_store import DECISION_PROVENANCE_AUTO
    from core.use_case_scope import scope_item_attrs
    from services import approval_policy_engine as engine

    principal = _principal(actor)
    kind, verb = _split_action(action)
    if not target or not str(target).strip():
        raise InvalidRequest("target is required")
    if not revision:
        raise InvalidRequest("revision is required")
    if not _IDEMPOTENCY_RE.match(idempotency_key or ""):
        raise InvalidRequest("idempotency_key must be 8-128 chars of [A-Za-z0-9._:-]")

    intent_id = intent_id_for(principal, action, target, idempotency_key)
    # Replay check first: a retried request must not need the policy store to be readable
    # to learn that its intent already exists.
    try:
        existing = _table().get_item(Key={"request_id": intent_id}, ConsistentRead=True).get("Item")
    except (ClientError, BotoCoreError) as e:
        raise _store_error(e) from e
    if existing:
        return _replay(dict(existing), action, target, revision)

    verdict = _evaluate(kind, target, verb)
    ts = _now(now)
    auto = verdict.mode == engine.MODE_AUTO_APPROVE
    sla_hours = int(verdict.sla_hours or 24)
    decisions = []
    if auto:
        decisions.append({
            "by": f"policy:{verdict.policy_id or 'none'}",
            "outcome": APPROVED,
            "comment": f"Auto-approved by policy {verdict.policy_name or verdict.policy_id}",
            "at": ts.isoformat(),
            "provenance": DECISION_PROVENANCE_AUTO,
        })
    row: Dict[str, Any] = {
        "request_id": intent_id,
        "resource_kind": kind,
        "resource_id": target,
        "resource_label": (label or target).strip(),
        "action": verb,
        "justification": (justification or "").strip(),
        "policy_id": verdict.policy_id or "",
        "policy_name": verdict.policy_name or "",
        "governed": bool(verdict.governed),
        "policy_evaluated": True,
        "policy_read_ok": True,
        "policy_reason": verdict.reason or "",
        "verdict_snapshot": dict(verdict.snapshot or {}),
        "policy_mode": verdict.mode,
        "policy_fingerprint": _fingerprint(verdict),
        "required_role": verdict.required_role or "ADMIN",
        "quorum": max(int(verdict.quorum or 1), 1),
        "sla_hours": sla_hours,
        "requested_by": principal,
        "status": APPROVED if auto else PENDING,
        "decisions": decisions,
        "approvers": [],
        "created_at": ts.isoformat(),
        "updated_at": ts.isoformat(),
        "expires_at": (ts + timedelta(hours=sla_hours)).isoformat(),
        "command_action": action,
        "command_revision": revision,
        "idempotency_key": idempotency_key,
        "command_payload": json.dumps(payload or {}, sort_keys=True, default=str),
        "execution_state": EXEC_NONE,
        "version": 1,
        "identity_semantics_version": IDENTITY_SEMANTICS_VERSION,
        **scope_item_attrs(scope_use_case_id),
    }
    if review_body and review_body.strip():
        row["review_body"] = review_body.strip()
    if _put_new(row):
        return _to_intent(row, created=True)
    return _replay(_get(intent_id), action, target, revision)


def _replay(row: Dict[str, Any], action: str, target: str, revision: str) -> CommandIntent:
    require_comparable_identity(row)
    if row.get("command_action") != action or row.get("resource_id") != target or row.get("command_revision") != revision:
        raise IdempotencyConflict(
            "idempotency key was already used for a different command or revision",
            intent_id=row.get("request_id"),
        )
    return _to_intent(row, created=False)


def get_intent(intent_id: str) -> CommandIntent:
    return _to_intent(_get(intent_id), created=False)


def _expire(row: Dict[str, Any], now: datetime) -> bool:
    v = _version(row)
    row["status"] = EXPIRED
    row["updated_at"] = now.isoformat()
    row["decisions"] = list(row.get("decisions") or []) + [{
        "by": "system:expiry", "outcome": EXPIRED, "comment": "SLA elapsed before quorum",
        "at": now.isoformat(), "provenance": "system",
    }]
    return _cas(row, v)


def expire_if_due(intent_id: str, *, now: Optional[datetime] = None) -> ApprovalState:
    ts = _now(now)
    for _ in range(_MAX_CAS_RETRIES):
        row = _get(intent_id)
        if row.get("status") != PENDING or not _is_due(row, ts):
            return _to_state(row, transitioned=False)
        if _expire(row, ts):
            return _to_state(row, transitioned=True)
    raise ConcurrentUpdate("approval request kept changing; retry", intent_id=intent_id)


def cast_vote(
    actor: Any,
    intent_id: str,
    decision: str,
    *,
    comment: str = "",
    now: Optional[datetime] = None,
) -> ApprovalState:
    """Record one approver's vote. `decision` is "approve" or "deny".

    Rules: verified principal; not the requester; role >= the row's required_role;
    one vote per principal; pending and not past expiry. A deny is final. Approval
    becomes final when distinct approvers reach quorum. Concurrent votes/denies/expiry
    serialise on the row version, so exactly one final transition wins.
    """
    from core.model_decision_store import DECISION_PROVENANCE_RECORDED

    decision = {"approve": APPROVED, "approved": APPROVED, "deny": DENIED, "denied": DENIED}.get(
        str(decision or "").lower()
    )
    if decision is None:
        raise InvalidRequest("decision must be 'approve' or 'deny'")
    principal = _principal(actor)
    ts = _now(now)
    for _ in range(_MAX_CAS_RETRIES):
        row = _get(intent_id)
        v = _version(row)
        if row.get("status") != PENDING:
            raise NotPending(f"request is already {row.get('status')}", status=row.get("status"))
        require_comparable_identity(row)
        if _is_due(row, ts):
            if _expire(row, ts):
                raise Expired("approval window elapsed; the request is now expired", intent_id=intent_id)
            continue
        if principal == normalize_principal(row.get("requested_by")):
            raise SelfApproval("the requester cannot vote on their own request")
        if _role(actor) < _required_role(row):
            raise InsufficientRole(
                f"this request requires {_required_role(row).name} to vote",
                required_role=_required_role(row).name,
            )
        voters = set(_approvers(row)) | {
            normalize_principal(d.get("by")) for d in (row.get("decisions") or [])
            if d.get("provenance") == DECISION_PROVENANCE_RECORDED
        }
        if principal in voters:
            raise DuplicateVote("this principal has already voted on the request")
        row["decisions"] = list(row.get("decisions") or []) + [{
            "by": principal, "outcome": decision, "comment": (comment or "").strip(),
            "at": ts.isoformat(), "provenance": DECISION_PROVENANCE_RECORDED,
        }]
        row["updated_at"] = ts.isoformat()
        if decision == APPROVED:
            row["approvers"] = list(_approvers(row)) + [principal]
            if len(row["approvers"]) >= _quorum(row):
                row["status"] = APPROVED
        else:
            row["status"] = DENIED
        row["approvals_count"] = len(row.get("approvers") or [])
        if _cas(row, v):
            return _to_state(row, transitioned=row["status"] != PENDING)
    raise ConcurrentUpdate("approval request kept changing; retry", intent_id=intent_id)


def cancel_command(actor: Any, intent_id: str, *, comment: str = "", now: Optional[datetime] = None) -> ApprovalState:
    """Requester (or an ADMIN) withdraws a pending request."""
    from core.model_decision_store import DECISION_PROVENANCE_RECORDED

    principal = _principal(actor)
    ts = _now(now)
    for _ in range(_MAX_CAS_RETRIES):
        row = _get(intent_id)
        v = _version(row)
        if row.get("status") != PENDING:
            raise NotPending(f"request is already {row.get('status')}", status=row.get("status"))
        if _role(actor) < Role.ADMIN:
            require_comparable_identity(row)  # an ADMIN cancel needs no identity match
            if principal != normalize_principal(row.get("requested_by")):
                raise Forbidden("only the requester or an ADMIN can cancel a request")
        row["status"] = CANCELLED
        row["updated_at"] = ts.isoformat()
        row["decisions"] = list(row.get("decisions") or []) + [{
            "by": principal, "outcome": CANCELLED, "comment": (comment or "").strip(),
            "at": ts.isoformat(), "provenance": DECISION_PROVENANCE_RECORDED,
        }]
        if _cas(row, v):
            return _to_state(row, transitioned=True)
    raise ConcurrentUpdate("approval request kept changing; retry", intent_id=intent_id)


def claim_execution(intent_id: str, revision: str, *, now: Optional[datetime] = None) -> ExecutionLease:
    """Win the single right to execute an approved intent.

    Requires: approved, not past expiry, `revision` equal to the approved revision, the
    current policy verdict still readable/allowing and unchanged since approval, and no
    previous claim. Raises otherwise; never returns a second lease for one intent.
    """
    ts = _now(now)
    for _ in range(_MAX_CAS_RETRIES):
        row = _get(intent_id)
        v = _version(row)
        status = row.get("status")
        if not row.get("command_action"):
            raise NotDispatchable("this request does not describe an executable command")
        require_comparable_identity(row)
        state = row.get("execution_state", EXEC_NONE)
        if state in (EXEC_CLAIMED, EXEC_UNKNOWN):
            raise ReconcileRequired(
                "a previous execution outcome is unknown; reconcile before retrying",
                execution_state=state, intent_id=intent_id,
            )
        if state != EXEC_NONE:
            raise AlreadyClaimed(f"intent already executed ({state})", execution_state=state, intent_id=intent_id)
        if status == PENDING:
            if _is_due(row, ts):
                if _expire(row, ts):
                    raise Expired("approval window elapsed before quorum", intent_id=intent_id)
                continue
            raise ApprovalPending("approval quorum not reached", approvals=len(_approvers(row)), quorum=_quorum(row))
        if status != APPROVED:
            raise NotPending(f"request is {status}", status=status)
        if _is_due(row, ts):
            raise Expired("approval is past its validity window; request a new approval", intent_id=intent_id)
        if revision != row.get("command_revision"):
            raise RevisionMismatch(
                "the target changed after approval; a new approval is required", intent_id=intent_id,
            )
        kind, verb = _split_action(row["command_action"])
        verdict = _evaluate(kind, row.get("resource_id", ""), verb)
        if _fingerprint(verdict) != row.get("policy_fingerprint"):
            raise PolicyChanged(
                "the governing approval policy changed after this request was decided; a new approval is required",
                intent_id=intent_id,
            )
        lease_id = uuid.uuid4().hex
        row["execution_state"] = EXEC_CLAIMED
        row["lease_id"] = lease_id
        row["claimed_at"] = ts.isoformat()
        row["updated_at"] = ts.isoformat()
        if _cas(row, v):
            return ExecutionLease(
                intent_id=intent_id, lease_id=lease_id, action=row["command_action"],
                target=row.get("resource_id", ""), revision=revision,
                requested_by=row.get("requested_by", ""), payload=payload_of(row),
                claimed_at=ts.isoformat(),
            )
    raise ConcurrentUpdate("approval request kept changing; retry", intent_id=intent_id)


def verify_executed(intent_id: str, revision: str, lease_id: str, *, now: Optional[datetime] = None) -> Optional[datetime]:
    """Prove a run is still covered by the approval that admitted it. Read-only; raises, never returns False.

    For work that happens AFTER `dispatch` consumed the approval (a queued job). The caller passes the
    revision and lease it was admitted under. It holds only when ALL of these are true: the row is still
    `approved`, its single execution is the one that was admitted (`succeeded`, same lease) and not
    `unknown`/`failed`, the approved revision is the one this work carries, the identities are
    comparable, the approval has NOT EXPIRED, and the governing policy is readable, does not deny, and is
    unchanged since the decision.

    EXPIRY. The approval's validity ends at its `expires_at`, the same instant `claim_execution` refuses after,
    and the boundary is inclusive: `now >= expires_at` is expired. An unparseable `expires_at` cannot be shown to
    be live and is expired. The caller supplies `now` (a job uses its own clock); the default is real time.
    On success the expiry is returned (None only for a hand-made legacy row without one), so a long-running
    caller can compare it before each new side effect without re-reading the row.

    Raises: StoreUnavailable / PolicyUnavailable (cannot tell: retryable, run nothing), Expired,
    NotPending, AlreadyClaimed, RevisionMismatch, PolicyDenied, PolicyChanged, RequiresNewApproval."""
    ts = _now(now)
    row = _get(intent_id)
    require_comparable_identity(row)
    if row.get("status") != APPROVED:
        raise NotPending(f"request is {row.get('status')}", status=row.get("status"), intent_id=intent_id)
    if row.get("execution_state") not in (EXEC_CLAIMED, EXEC_SUCCEEDED) or row.get("lease_id") != lease_id:
        raise AlreadyClaimed("this work is not the execution that was approved", intent_id=intent_id)
    if row.get("command_revision") != revision:
        raise RevisionMismatch("the work no longer matches the approved revision", intent_id=intent_id)
    if _is_due(row, ts):
        raise Expired("the approval has expired; nothing new may start under it", intent_id=intent_id)
    kind, verb = _split_action(row.get("command_action", ""))
    verdict = _evaluate(kind, row.get("resource_id", ""), verb)
    if _fingerprint(verdict) != row.get("policy_fingerprint"):
        raise PolicyChanged("the governing approval policy changed after this request was decided", intent_id=intent_id)
    return _parse_ts(row.get("expires_at"))


def complete_execution(
    lease: ExecutionLease, outcome: str, *, detail: str = "", result: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Record the executor's outcome: succeeded | failed (no side effect) | unknown."""
    if outcome not in (EXEC_SUCCEEDED, EXEC_FAILED, EXEC_UNKNOWN):
        raise InvalidRequest(f"invalid execution outcome {outcome!r}")
    ts = _now(now)
    for _ in range(_MAX_CAS_RETRIES):
        row = _get(lease.intent_id)
        v = _version(row)
        if row.get("lease_id") != lease.lease_id or row.get("execution_state") != EXEC_CLAIMED:
            raise AlreadyClaimed("lease is no longer current", intent_id=lease.intent_id)
        row["execution_state"] = outcome
        row["execution_detail"] = (detail or "")[:1000]
        # `_`-prefixed keys are in-process only (e.g. a response object), never persisted.
        row["execution_result"] = {k: str(v_) for k, v_ in (result or {}).items() if not k.startswith("_")}
        row["executed_at"] = ts.isoformat()
        row["updated_at"] = ts.isoformat()
        if _cas(row, v):
            return row
    raise ConcurrentUpdate("approval request kept changing; retry", intent_id=lease.intent_id)


def reconcile_execution(
    actor: Any, intent_id: str, outcome: str, *, detail: str, result: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Resolve an `unknown`/stale `claimed` execution from OBSERVED external state.

    The caller must have checked the provider (deployment record, SFN execution, ...) and
    passes what it saw. ADMIN only. Never re-runs the executor.
    """
    principal = _principal(actor)
    if _role(actor) < Role.ADMIN:
        raise InsufficientRole("reconciliation requires ADMIN", required_role="ADMIN")
    if outcome not in (EXEC_SUCCEEDED, EXEC_FAILED):
        raise InvalidRequest("reconciled outcome must be succeeded or failed")
    ts = _now(now)
    for _ in range(_MAX_CAS_RETRIES):
        row = _get(intent_id)
        v = _version(row)
        if row.get("execution_state") not in (EXEC_UNKNOWN, EXEC_CLAIMED):
            raise AlreadyClaimed(
                f"nothing to reconcile (execution is {row.get('execution_state', EXEC_NONE)})",
                execution_state=row.get("execution_state", EXEC_NONE),
            )
        row["execution_state"] = outcome
        row["execution_result"] = {**(row.get("execution_result") or {}),
                                   **{k: str(x) for k, x in (result or {}).items()}}
        row["reconciled_by"] = principal
        row["reconciled_at"] = ts.isoformat()
        row["execution_detail"] = (detail or "")[:1000]
        row["updated_at"] = ts.isoformat()
        if _cas(row, v):
            return row
    raise ConcurrentUpdate("approval request kept changing; retry", intent_id=intent_id)


# ─── Dispatch ─────────────────────────────────────────────────────────────────────────

Executor = Callable[[ExecutionLease], Dict[str, Any]]
RevisionFn = Callable[[Dict[str, Any]], str]
_EXECUTORS: Dict[str, Tuple[Executor, RevisionFn]] = {}


def register_executor(action: str, execute: Executor, current_revision: RevisionFn) -> None:
    """Declare how an approved `action` runs and how to recompute its target revision."""
    _split_action(action)
    _EXECUTORS[action] = (execute, current_revision)


def has_executor(action: str) -> bool:
    return action in _EXECUTORS


def write_only_fields(row: Dict[str, Any]) -> list:
    """Names of write-only inputs this intent needs at execution (never their values)."""
    return list(payload_of(row).get("write_only_fields") or [])


def dispatch(intent_id: str, *, transient: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Claim and run an approved intent exactly once; returns the executor result.

    WRITE-ONLY INPUTS. An intent whose payload lists `write_only_fields` (secret values
    the gate deliberately did not persist) is only dispatched when `transient` supplies
    every one of them; otherwise InputsRequired is raised BEFORE the claim, so the intent
    stays executable for the requester's resubmission and nothing runs.

    The executor's own exception propagates unchanged after the outcome is recorded:
    DefinitiveFailure -> `failed`; anything else -> `unknown` (reconcile, never re-run).
    """
    row = _get(intent_id)
    transient = dict(transient or {})
    missing = [f for f in write_only_fields(row) if f not in transient]
    if missing:
        raise InputsRequired(
            "approved; the requester must resubmit the original request with the same "
            "Idempotency-Key to supply write-only inputs",
            write_only_fields=missing, intent_id=intent_id,
        )
    action = row.get("command_action", "")
    if action not in _EXECUTORS:
        raise NotDispatchable(f"no executor registered for {action or 'this request'}")
    execute, current_revision = _EXECUTORS[action]
    try:
        revision = current_revision(payload_of(row))
    except CommandError:
        raise
    except Exception as e:  # noqa: BLE001 - cannot prove the target is unchanged -> do not run
        raise RevisionMismatch(f"current target revision could not be computed ({type(e).__name__})") from e
    lease = replace(claim_execution(intent_id, revision), transient=transient)
    try:
        result = execute(lease) or {}
    except DefinitiveFailure as e:
        _record_outcome(lease, EXEC_FAILED, str(e), e.result)
        raise
    except BaseException as e:
        _record_outcome(lease, EXEC_UNKNOWN, f"{type(e).__name__}", getattr(e, "result", None))
        raise
    _record_outcome(lease, EXEC_SUCCEEDED, "", result)
    return result


def _record_outcome(lease: ExecutionLease, outcome: str, detail: str, result: Optional[Dict[str, Any]]) -> None:
    try:
        complete_execution(lease, outcome, detail=detail, result=result)
    except Exception as e:  # noqa: BLE001 - row stays `claimed`, which blocks re-execution
        logger.error("could not record execution outcome %s for %s: %s", outcome, lease.intent_id, type(e).__name__)
