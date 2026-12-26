"""Approval Queue — live requests waiting for a decision.

A request is created (by the caller who tried a gated action, or manually
via the demo POST here) and moves through:
    pending → approved | denied | expired | cancelled

Each request carries the policy that matched, the requester, the target
resource, and — when quorum > 1 — the running vote count.

Secure T04: every decision goes through `secure.commands.cast_vote`, which enforces a
verified voter, no self-approval, the row's required role, one vote per principal,
quorum of DISTINCT approvers and expiry, with a version compare-and-swap so concurrent
approve/deny/expire land exactly one final state. Policy terms (role, quorum, SLA) are
derived server-side; client-supplied terms on create are ignored. When the final vote
approves an executable command intent (e.g. a gated deploy), it is dispatched once.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError
from fastapi import APIRouter, HTTPException, Depends as RBACDepends, Header, Request
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, Field, field_validator

from core import aws_clients
from core.config import settings
from core.region_config import table_region
from core.rbac import Role, audit_actor, require_role
from core.model_decision_store import (
    DECISION_PROVENANCE_RECORDED,
    row_scope_use_case_id,
)
from core.use_case_scope import scope_item_attrs
from secure import approval_review, commands, policy_gate

# IMPORTED, NOT REDECLARED, and NOT from `core.use_case_scope` - it is not there.
# `models/govern_use_case_lifecycle.py:52-59` and `models/evaluations.py:14-27` both record
# the same finding and both made the same choice: `ScopeUseCaseId` is an Annotated alias
# declared in `models/govern_operations.py` (and again in `models/business_case.py`, with a
# third normaliser variant in `models/deployment.py`), so a module needing it takes the
# Govern one rather than minting a fourth that could drift. The shared three-outcome
# contract is the whole point here - blank -> None, valid -> stripped+lowercased, anything
# else -> ValueError -> HTTP 422 - so a mistyped anchor on an approval decision is REFUSED
# rather than nulled. Nulling it would read downstream as "this decision was never
# attributed" and hide the broken reference forever, which is precisely the silence the
# gate table records against REQ-17 and REQ-20.
#
# Safe in both directions: `models/govern_operations.py` imports only stdlib, pydantic and
# `core.use_case_scope`, so there is no cycle and no boto3 pulled in behind it.
from models.govern_operations import ScopeUseCaseId, _coerce_scope_use_case_id

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/approval-requests", tags=["approval-requests"])

def _table():
    # process_cached, not a module-level global: the handle is built through
    # core.aws_clients, so under a scoped role it holds assumed credentials STATICALLY
    # and a process-lifetime memo starts raising ExpiredToken ~50 minutes in.
    return aws_clients.process_cached(
        "approval_requests:table",
        lambda: aws_clients.resource("dynamodb", table_region("APPROVAL_REQUESTS")).Table(
            settings.APPROVAL_REQUESTS_TABLE_NAME
        ),
    )


STATUSES = ("pending", "approved", "denied", "expired", "cancelled")

#: How many attribution hops are kept on one row. A DynamoDB item is capped at 400KB and
#: each entry is ~5 small strings, so this is nowhere near the limit - the bound exists
#: because an unbounded append on an endpoint an operator can call repeatedly is a growth
#: path with no ceiling, and the day it hits the limit the failure is a 400 on an
#: unrelated-looking write. Truncation keeps the NEWEST entries and is REPORTED in the
#: response rather than applied silently; see `attribute_request`.
_MAX_ATTRIBUTE_HISTORY = 50


def _queue_rows(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Drop decision-LOG entries, keeping only APPROVAL QUEUE rows.

    WHY THIS EXISTS. Since 2026-11-03 this table is a single decision log for model
    decisions. It now holds THREE kinds of row, discriminated by `decision_type`: approval
    requests, model retirement records, and (since 2026-11-04) model CHANGE records. See
    `core/model_decision_store.py` for why one table rather than three. Without this filter
    those rows would appear in the Approval Queue as items nobody can act on, and
    `summary/counts.total` would grow with every one -- a queue depth inflated by rows that
    were never queued.

    THE CHANGE LOG MADE THIS FILTER LOAD-BEARING RATHER THAN TIDY. There is one retirement
    row per MODEL (bounded by the ~134-model estate), so before the change log the worst
    case was a handful of stray rows. There is one change row per EVENT, so the change log
    grows without bound and would eventually BE the queue.

    The predicate itself is NOT duplicated here. `is_queue_row` comes from
    `core.model_decision_store`, which is also what every writer of these rows imports, so
    the queue's definition of its own contents cannot drift from any writer's. A missing
    `decision_type` is a queue row (backward compatibility, and the safe default in this
    direction: it makes an unrecognised row VISIBLE).

    The approve/deny/cancel path needed NO change, and that was verified rather than
    assumed: `_record_decision` 409s on any row whose `status != "pending"`; retirement rows
    are written `status="decommissioned"` and change rows `status="recorded"`. So a
    decision-log entry is already unapprovable.
    """
    from core.model_decision_store import is_queue_row

    return [r for r in rows if is_queue_row(r)]


def _invalidate_model_spine(row: Dict[str, Any], what: str) -> None:
    """Drop the cached onboarding spine after a MODEL decision write. NEVER RAISES.

    THE DEFECT THIS CLOSES, measured against the running stack on 2026-11-12. A real
    approval for `amazon.nova-micro-v1:0` was recorded through this module (HTTP 201 then
    200; `GET /approval-requests/{id}` read back `status: "approved"`,
    `resource_kind: "model"`). `GET /govern/models/onboarding`, re-read seconds later, still
    reported `approved=False`, `in_use_unapproved=9` and the model inside the deny set --
    so the operator's conclusion was that the write had failed. It had not: recreating the
    backend container cleared the process cache and the same code returned `approved=True`
    and `in_use_unapproved=8`. The write path and the read path were both correct. The
    governance decision was simply invisible to the loop that enforces it for up to the
    spine's 600-second TTL.

    WHY HERE AND NOT IN THE SPINE. The spine cannot know a write happened; a cache can only
    be invalidated by the writer. `services/govern_model_onboarding_service.py` owns the key
    format and exposes the prefix drop, so this call site names neither the key nor the TTL.

    `resource_kind != "model"` RETURNS WITHOUT INVALIDATING, and that test is the point: a
    harness, memory, mcp, a2a or identity decision is not a Bedrock model decision and has
    no row in the spine's key space, so clearing on one would make every approval in the
    queue pay a ~33s cold spine read for data it did not change.

    Every failure is swallowed and logged, for the same reason `_record_model_approval_
    change` swallows its own: the decision has ALREADY landed in DynamoDB, and a cache
    bookkeeping error must not turn a successful write into a 500.
    """
    try:
        if (row.get("resource_kind") or "").strip() != "model":
            return
        from services.govern_model_onboarding_service import invalidate_onboarding_cache

        dropped = invalidate_onboarding_cache()
        logger.info(
            "Model %s for %r dropped %d cached onboarding spine key(s)",
            what, row.get("resource_id"), dropped,
        )
    except Exception as e:  # noqa: BLE001 - the decision already landed; see the docstring
        logger.warning(
            "Model %s for %r did NOT invalidate the onboarding spine cache (%s: %s), so "
            "/govern/models/onboarding may serve a pre-write answer for up to its TTL",
            what, row.get("resource_id"), type(e).__name__, e,
        )


#: The description shared by every `scope_use_case_id` field on this surface. ONE string,
#: because three near-identical descriptions of one join key is how two of them come to
#: disagree about whether the attribute can be empty.
_SCOPE_FIELD_DESCRIPTION = (
    "Registered use case (uc-) this approval is about. Omitted entirely - never null and "
    "never an empty string - when the decision has not been attributed to a use case; a "
    "sentinel in a join key is a fabricated join. Spelled the same way it is on `Incident`, "
    "`SLATarget`, `ChangeRecord`, `EvalRun`, `BusinessCase` and the lifecycle store, "
    "because it is the platform-wide scope anchor rather than a local field."
)

#: Why a SEPARATE field from `scope_use_case_id`, when the brief asked only for the join.
#:
#: Because without it two gate requirements become the SAME question. `GATE_REQUIREMENTS`
#: puts "MRM committee review completed" (REQ-17) on the Reviewed -> Approved gate, whose
#: `approver` is `"MRM Committee"`, and "Approval decision recorded" (REQ-20) on the
#: Approved -> Onboarding gate, whose `approver` is `"AI Governance Committee"`. A signal
#: that can only say "some approval decision exists for this use case" answers both rows
#: identically - and `models/govern_use_case_gates.py` already names that exact shape as a
#: defect one row earlier (REQ-09: "which is REQ-07's question, already asked one row
#: above"). So the row records WHICH BODY decided, and the two requirements stay two
#: questions.
#:
#: FREE TEXT, not an enum, and deliberately not validated against the gate table's
#: approver vocabulary: an institution's committee names are its own, the gate's
#: `approver` strings are a port of one platform's, and refusing "Model Risk Committee"
#: because the table says "MRM Committee" would make the field unusable at the only site
#: that writes it. The gate owner matches on it; this surface only has to carry it
#: faithfully. Sparse for the same reason as the anchor - an empty string here would read
#: as a decision taken by a body nobody named.
_REVIEW_BODY_DESCRIPTION = (
    "The committee or body that reviews/decides this request, e.g. 'MRM Committee' or "
    "'AI Governance Committee'. Omitted entirely when unnamed - never an empty string. "
    "Free text: committee names are institution-specific."
)


class RequestCreate(BaseModel):
    resource_kind: str = Field(..., description="application | harness | memory | mcp | a2a | identity")
    resource_id: str
    resource_label: Optional[str] = None
    action: str = Field(..., description="deploy | delete | invoke | update | register")
    justification: Optional[str] = None
    # IGNORED (Secure T04). Accepted only so existing clients keep working; the policy,
    # approver role, quorum and SLA are derived server-side from the policy engine. A
    # client that could set these could approve its own request with quorum=1.
    policy_id: Optional[str] = Field(default=None, description="Ignored: derived server-side")
    policy_name: Optional[str] = Field(default=None, description="Ignored: derived server-side")
    required_role: Optional[str] = Field(default=None, description="Ignored: derived server-side")
    quorum: Optional[int] = Field(default=None, description="Ignored: derived server-side")
    sla_hours: Optional[int] = Field(default=None, description="Ignored: derived server-side")
    # THE JOIN THAT DID NOT EXIST. `models/govern_use_case_gates.py` records the blocker on
    # REQ-17 and REQ-20 verbatim: "No approval record joins to a use case.
    # `/api/v1/approval-requests` and `services/approval_policy_engine.py` carry no
    # use-case field (grepped: zero hits for `use_case`)". This field is that join, and it
    # follows `Incident.scope_use_case_id` exactly - the same Annotated type, the same
    # three outcomes, the same sparse storage - so one malformed id behaves identically
    # whether it arrives on an incident or on an approval.
    #
    # THAT QUOTED PREDICATE NOW FAILS IN THIS VERY FILE, which is worth stating because
    # the quote invites anyone to re-run it and the answer has flipped. `grep -c use_case`
    # over this module is far from zero: the field is declared here, REQUIRED on
    # `POST /{id}/attribute` (see `RequestAttribution` below, whose validator raises
    # rather than coercing a bad value to None), and written in `_attribute` while any
    # prior value is preserved in `attribute_history`. So a reader who greps to check the
    # blocker will find the join instead - and should, because the blocker describes the
    # state before this field, not the state of the file they are reading.
    #
    # ONE CLAUSE OF THE QUOTE SURVIVES AND IS DELIBERATELY LEFT ALONE.
    # `services/approval_policy_engine.py` genuinely still has 0 hits for `use_case`. That
    # is correct by design rather than unfinished: the attribution is a fact about the
    # REQUEST, not about the rule that decided it. An engine that branched on the use case
    # would be deciding on an input it has no business reading, and the join would then
    # live in two places free to disagree. Do not "complete" the join by threading a use
    # case into the policy engine.
    scope_use_case_id: ScopeUseCaseId = Field(
        default=None, description=_SCOPE_FIELD_DESCRIPTION
    )
    review_body: Optional[str] = Field(
        default=None, max_length=120, description=_REVIEW_BODY_DESCRIPTION
    )


class RequestDecision(BaseModel):
    comment: Optional[str] = None


class RequestAttribution(BaseModel):
    """Attribute an EXISTING queue row to a use case, and optionally name the review body.

    WHY A SECOND WRITE PATH AT ALL, rather than only the create field above. Because the
    create field can only attribute rows created THROUGH this module, and those are the
    minority: `services/agent_registry_client.enqueue_approval` writes the queue row for
    seven registration routes plus the deploy path, and none of those callers has a use
    case in hand (a registry record is not a use case). The same asymmetry drove
    `IncidentUpdate.scope_use_case_id`, whose comment states the reason - "it is also the
    ONLY way an already-filed incident gains attribution: every incident in the table today
    predates the field". An approval decision an operator cannot attribute after the fact
    is a gate signal that only ever covers rows somebody remembered to attribute at
    creation.

    ASYMMETRIC, on purpose and in the same direction as `IncidentUpdate`: this can SET or
    CORRECT an attribution, never clear one. `scope_use_case_id` is required here rather
    than optional precisely so there is no "omitted means clear it" ambiguity - clearing
    needs an explicit sentinel and is out of scope.

    A DECIDED ROW IS STILL ATTRIBUTABLE. `_record_decision` refuses a second decision on a
    non-pending row, and that is right; but attribution is bookkeeping about which use case
    the decision was ABOUT, not a new decision, and the rows worth attributing are mostly
    the ones already decided. Refusing them would leave the gate reading only the pending
    queue, which is the opposite of what REQ-20 asks.
    """

    scope_use_case_id: str = Field(
        ...,
        description=(
            "The registered use case (uc-) this approval is about. REQUIRED here: this "
            "endpoint sets or corrects an attribution and cannot clear one, so an omitted "
            "value would be ambiguous rather than permissive."
        ),
    )
    review_body: Optional[str] = Field(
        default=None, max_length=120, description=_REVIEW_BODY_DESCRIPTION
    )

    @field_validator("scope_use_case_id", mode="before")
    @classmethod
    def _validate_scope(cls, v: Any) -> Any:
        """Reuse the ONE coercion, then refuse the blank that it maps to None.

        `_coerce_scope_use_case_id` maps None and "" to None, which is correct for an
        OPTIONAL field - "this record is not attributed" is a fact, not an error - and
        wrong for this one, where the whole request is the attribution. So the shared
        coercion runs first (a typo is still a 422 naming the expected shape, identically
        to every other surface) and a blank is then rejected on this field's own terms
        rather than by a second regex.
        """
        coerced = _coerce_scope_use_case_id(v)
        if coerced is None:
            raise ValueError(
                "scope_use_case_id is required and must be a registered use case id of the "
                "form uc-<10 lowercase hex>. This endpoint sets or corrects an "
                "attribution; it cannot clear one."
            )
        return coerced


class BatchDecisionRequest(BaseModel):
    """Approve or deny multiple queue rows in one operator action.

    UI hands us a list of request_ids selected via checkbox column. We
    process them serially — each row runs through the same
    `_record_decision` path a single-row approve would (registry hook +
    identity hook + queue-row update). Any per-row failure is captured
    per row without aborting the batch.
    """
    request_ids: List[str] = Field(..., min_length=1, max_length=200, description="Queue row IDs to decide on. Max 200 per batch to keep the API call bounded.")
    comment: Optional[str] = Field(default=None, description="Applied to every row in the batch. Individual rows can't have distinct comments in a batch call — that's a per-row Approve flow.")


def _sla_expiry(created_at: datetime, sla_hours: int) -> str:
    return (created_at + timedelta(hours=sla_hours)).isoformat()


def _review_body_attrs(value: Optional[str]) -> Dict[str, str]:
    """`{"review_body": <trimmed>}` when a body was named, or NOTHING.

    Sparse for the same reason `scope_item_attrs` is: a stored `review_body: ""` reads to
    every later reader as "a body decided this and nobody recorded which", which is a
    different and more alarming claim than "no body was named". `.strip()` first, so a
    field submitted as whitespace from a form is an absence rather than a body called " ".
    """
    trimmed = (value or "").strip()
    return {"review_body": trimmed} if trimmed else {}


# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# AWS / DynamoDB / database I/O, which on the single uvicorn event loop starves every
# other request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.get("/list")
def list_requests(
    status: Optional[str] = None,
    role=RBACDepends(require_role(Role.VIEWER)),
):
    """Return every request, or filter by status. A deploy row carries its `review` for a
    caller who could vote on it; everyone else gets `review_requires_role`.

    Kept as a full scan for v1 — expected volume is low (dozens per day
    at most). Add a GSI-backed status-first query when the queue grows
    beyond that.
    """
    if not settings.APPROVAL_REQUESTS_TABLE_NAME:
        return {"requests": [], "warning": "APPROVAL_REQUESTS_TABLE_NAME not configured"}
    if status and status not in STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {list(STATUSES)}")
    try:
        resp = _table().scan()
        rows = _queue_rows(resp.get("Items", []) or [])
        if status:
            rows = [r for r in rows if r.get("status") == status]
        # Newest first — DDB scans are unordered.
        rows.sort(key=lambda r: r.get("created_at", ""), reverse=True)
        return {"requests": [approval_review.row_for(r, role) for r in rows]}
    except ClientError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{request_id}")
def get_request(request_id: str, role=RBACDepends(require_role(Role.VIEWER))):
    try:
        resp = _table().get_item(Key={"request_id": request_id})
        item = resp.get("Item")
        if not item:
            raise HTTPException(status_code=404, detail=f"Approval request {request_id} not found")
        return approval_review.row_for(item, role)
    except ClientError as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("", status_code=201)
def create_request(
    req: RequestCreate,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    role=RBACDepends(require_role(Role.OPERATOR)),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
):
    """Open a real approval request (e.g. the model Approval Pipeline).

    The requester is the verified principal. Policy, required role, quorum and SLA come
    from `approval_policy_engine` for (resource_kind, resource_id, action): a deny is a
    403 and an unreadable policy store a 503, and nothing is written in either case. Any
    client-supplied policy/role/quorum/SLA field is ignored. A no-write preview of the
    same verdict is `POST /approval-policies/preview`.
    """
    if not settings.APPROVAL_REQUESTS_TABLE_NAME:
        raise HTTPException(status_code=503, detail="APPROVAL_REQUESTS_TABLE_NAME not configured")
    if req.resource_kind.strip() == policy_gate.CODING_KEY_KIND:
        raise HTTPException(status_code=400, detail=f"{policy_gate.CODING_KEY_KIND} commands are opened by the server only")
    action = f"{req.resource_kind.strip()}:{req.action.strip()}"
    try:
        intent = commands.prepare_command(
            commands.actor_from_request(request, role),
            action,
            req.resource_id.strip(),
            commands.revision_of({"manual_request": [action, req.resource_id.strip()]}),
            (idempotency_key or "").strip() or f"manual-{uuid.uuid4().hex}",
            label=req.resource_label,
            justification=req.justification or "",
            scope_use_case_id=req.scope_use_case_id,
            review_body=req.review_body,
        )
    except commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail())
    # A PENDING row changes no PUBLISHED field of the spine today; it is invalidated
    # anyway because the ROW SET the spine reads has changed (see _invalidate_model_spine).
    _invalidate_model_spine(intent.row, "approval request")
    return commands.public_row(intent.row)


def _run_decision_hooks(row: Dict[str, Any], outcome: str, approver: str, comment: str) -> List[str]:
    """Propagate a FINAL decision to the resource it governs. Returns error strings.

    Runs only after `cast_vote`/`cancel_command` has made the decision final, so a partial
    quorum never flips a registry record. Failures are RETURNED so the route can surface
    them instead of answering 200 over a divergent registry.
    """
    errors: List[str] = []
    # Registry-record hook — when a queue row was created by the MCP or
    # A2A publish flow (resource_kind='registry_record:mcp|a2a'), the
    # approve/deny decision must also flip the AWS Agent Registry
    # record's status. Otherwise the record stays PENDING_APPROVAL
    # in AWS while the queue row says approved/denied — divergent.
    resource_kind = (row.get("resource_kind") or "").strip()
    target_id = (row.get("registry_record_id") or row.get("resource_id") or "").strip()
    if resource_kind.startswith("registry_record:") and target_id:
        sub_kind = resource_kind.split(":", 1)[1] if ":" in resource_kind else ""
        if sub_kind == "identity":
            # Identity providers live in DDB, not the AWS registry.
            try:
                ddb_status = {"approved": "active", "denied": "rejected", "cancelled": "cancelled"}[outcome]
                aws_clients.resource("dynamodb", settings.AWS_REGION).Table(
                    settings.IDENTITY_PROVIDERS_TABLE_NAME
                ).update_item(
                    Key={"provider_id": target_id},
                    UpdateExpression="SET #st = :st, #u = :u",
                    ExpressionAttributeNames={"#st": "status", "#u": "updated_at"},
                    ExpressionAttributeValues={
                        ":st": ddb_status,
                        ":u": datetime.now(timezone.utc).isoformat(),
                    },
                )
            except Exception as e:  # noqa: BLE001 - reported to the caller below
                logger.warning("Identity provider status flip failed for %s (target=%s): %s", target_id, outcome, type(e).__name__)
                errors.append(f"identity provider status update failed ({type(e).__name__})")
        else:
            try:
                from services import agent_registry_client as reg
                target = {"approved": "APPROVED", "denied": "REJECTED", "cancelled": "DEPRECATED"}[outcome]
                reg.set_status(
                    target_id,
                    status=target,
                    reason=comment or f"{outcome.title()} via AVA Approval Queue by {approver}",
                )
            except Exception as e:  # noqa: BLE001 - reported to the caller below
                logger.warning("Registry record status update failed for %s (%s, target=%s): %s",
                               target_id, resource_kind, outcome, type(e).__name__)
                errors.append(f"registry record status update failed ({type(e).__name__})")

    # THE DECISION IS NOW VISIBLE TO THE LOOP THAT ENFORCES IT (see _invalidate_model_spine).
    _invalidate_model_spine(row, f"decision ({outcome})")
    # MODEL APPROVAL -> MODEL CHANGE LOG, after the status flip landed.
    if outcome == "approved":
        _record_model_approval_change(row, row["request_id"], approver, comment, row.get("updated_at", ""))
    return errors


def _record_decision(
    request_id: str,
    outcome: str,
    actor: Any,
    comment: str,
) -> Dict[str, Any]:
    """Vote / cancel through the durable gate, then propagate and dispatch.

    Raises HTTPException with the gate's own status (403 self-approval or role, 409
    duplicate/not-pending/expired, 503 store) so no refusal is reported as success.
    A propagation or execution failure after the decision landed is a 502 whose detail
    carries the recorded decision.
    """
    if outcome not in ("approved", "denied", "cancelled"):
        raise HTTPException(status_code=400, detail=f"Invalid outcome '{outcome}'")
    try:
        if outcome == "cancelled":
            state = commands.cancel_command(actor, request_id, comment=comment)
        else:
            state = commands.cast_vote(actor, request_id, "approve" if outcome == "approved" else "deny", comment=comment)
    except commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail())

    out = commands.public_row(state.row)
    if not state.transitioned:
        # Partial quorum: recorded, nothing propagated or executed.
        return out
    errors = _run_decision_hooks(state.row, state.status, commands.normalize_principal(actor.principal), comment)
    if state.status == commands.APPROVED and commands.has_executor(state.row.get("command_action", "")):
        try:
            result = commands.dispatch(request_id)
            out["execution_state"] = commands.EXEC_SUCCEEDED
            out["execution_result"] = {k: str(v) for k, v in result.items() if not k.startswith("_")}
        except commands.InputsRequired as e:
            # Not an error: secrets were deliberately not stored with the intent, so the
            # requester resubmits the original request (same Idempotency-Key) to run it.
            out["execution_state"] = "awaiting_write_only_inputs"
            out["write_only_fields"] = e.context.get("write_only_fields", [])
        except commands.CommandError as e:
            errors.append(f"execution not started: {e.message}")
        except HTTPException as e:
            errors.append(f"execution failed ({e.status_code}): {e.detail}")
        except Exception as e:  # noqa: BLE001 - reported, and recorded as unknown by dispatch
            errors.append(f"execution failed ({type(e).__name__})")
    if errors:
        # Encoded: the row's numbers are `Decimal`, and an error detail is not run through a
        # response model, so the reason would be lost in a 500.
        raise HTTPException(status_code=502, detail=jsonable_encoder({
            "code": "decision_recorded_side_effect_failed",
            "message": f"The {state.status} decision was recorded, but: " + "; ".join(errors),
            "request": commands.public_row(commands.get_intent(request_id).row) if state.row.get("command_action") else out,
        }))
    return out


def _record_model_approval_change(
    row: Dict[str, Any], request_id: str, approver: str, comment: str, decided_at: str
) -> None:
    """Auto-write the `approved` entry in the model change log. NEVER RAISES.

    Fires only for `resource_kind == "model"` rows. Everything else in this queue -- harness,
    memory, mcp, a2a, identity, registry records -- is not a Bedrock model and has no row in
    the model change log's key space (a canonical model id).

    IDEMPOTENT ON THE APPROVAL REQUEST ID. `_record_decision` already 409s on any row whose
    status is not `pending`, so one request can only be approved once; the conditional put
    behind `cause_id=request_id` is the second lock, for two callers racing one pending row.

    NO SPINE READ, AND THAT IS A DELIBERATE TRADE RATHER THAN AN OMISSION. Capturing the
    pre-approval state would mean loading `GET /govern/models/onboarding`, a 33s cold load,
    on an approval write. So the entry carries no `before` snapshot, and its
    `state_capture_note` says exactly that -- which is the difference between a disclosed
    gap and a hole. What the entry does record, and nothing else in this backend does, is
    the instant and the actor.

    IT ALSO CLOSES AN AUDIT GAP AS A SIDE EFFECT, which is worth naming because it was
    measured rather than assumed: this module writes the queue row and the AWS registry
    status and never touches `GovernAuditService`, so an approval has had NO
    examiner-facing audit event. The change record appends one (`action="model-change"`),
    because its cause did not. Model approvals only; the other resource kinds still have no
    audit event, and that remains open.

    Every failure is swallowed and logged. The approval ITSELF has landed in DynamoDB; a
    change-log row that cannot be written must not turn a successful approval into a 500.
    """
    try:
        if (row.get("resource_kind") or "").strip() != "model":
            return

        from core.config import settings as _s
        from core.model_id import canonical_model_id
        from services.govern_model_change_service import GovernModelChangeService

        cid = canonical_model_id(row.get("resource_id") or "")
        if not cid:
            logger.warning(
                "Approval %s is for resource_kind='model' but resource_id=%r does not "
                "reduce to a canonical model id, so no change-log entry was written.",
                request_id, row.get("resource_id"),
            )
            return

        # The composed reason. The approver's comment is optional in this queue, and
        # ModelChangeRequest's 12-character substance rule exists because a change with no
        # readable reason is an audit row nobody can use later -- so the request id carries
        # the floor and the comment is appended when there is one. Machine-composed on
        # purpose: it reads as composed rather than as something a human typed.
        reason = f"Approved via approval request {request_id}"
        if (comment or "").strip():
            reason = f"{reason}: {comment.strip()}"

        outcome = GovernModelChangeService(
            region=(_s.GOVERN_AWS_REGION or _s.AWS_REGION)
        ).auto_record_approval(
            model_id=cid,
            request_id=request_id,
            reason=reason,
            actor=approver,
            display_name=(row.get("resource_label") or None),
            decided_at=decided_at,
        )
        if not outcome.written:
            logger.warning(
                "Model approval %s for %s has NO change-log entry: %s",
                request_id, cid, outcome.note,
            )
    except Exception as e:  # noqa: BLE001 - the approval already landed; see the docstring
        logger.warning(
            "Model approval %s has NO change-log entry: %s: %s",
            request_id, type(e).__name__, e,
        )


@router.post("/{request_id}/approve")
def approve_request(
    request_id: str,
    body: RequestDecision,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    role=RBACDepends(require_role(Role.ADMIN)),
):
    return _record_decision(
        request_id, "approved", _actor(request, role), (body.comment or "").strip()
    )


@router.post("/{request_id}/deny")
def deny_request(
    request_id: str,
    body: RequestDecision,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    role=RBACDepends(require_role(Role.ADMIN)),
):
    return _record_decision(
        request_id, "denied", _actor(request, role), (body.comment or "").strip()
    )


def _actor(request: Request, role: Any) -> "commands.Actor":
    try:
        return commands.actor_from_request(request, role)
    except commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail())


# ─── Batch decision endpoints ─────────────────────────────────────────
# Bulk-approve or bulk-deny a set of queue rows in one call. The UI
# feeds a list of request_ids selected via the checkbox column. We loop
# through each row and reuse `_record_decision` (which carries the
# registry/identity status-flip hooks), so a batch decision behaves
# identically to N single-row decisions — plus a summary response so
# the UI knows which rows succeeded and which failed.


def _batch_decide(
    outcome: str,
    request_ids: List[str],
    approver: Any,
    comment: str,
):
    """Run `_record_decision` for each id, collecting per-row results.

    Returns:
      {
        "outcome": "approved|denied",
        "attempted": N,
        "succeeded": [...ids...],
        "failed": [{request_id, error}, ...],
      }

    Partial failure is NOT a 200: the routes answer 207 when any row failed so a client
    checking only the status cannot read a refused vote as applied.
    """
    succeeded: List[str] = []
    failed: List[Dict[str, str]] = []
    # De-dupe defensively — UI shouldn't send duplicates but nothing
    # stops it. Preserve order for deterministic response.
    seen = set()
    unique_ids = []
    for rid in request_ids:
        if rid and rid not in seen:
            seen.add(rid)
            unique_ids.append(rid)
    for rid in unique_ids:
        try:
            _record_decision(rid, outcome, approver, comment)
            succeeded.append(rid)
        except HTTPException as e:
            detail = e.detail.get("message", e.detail) if isinstance(e.detail, dict) else e.detail
            failed.append({"request_id": rid, "error": f"{e.status_code}: {detail}"})
        except Exception as e:  # noqa: BLE001 - per-row, surfaced via 207
            failed.append({"request_id": rid, "error": f"{type(e).__name__}"})
    from fastapi.responses import JSONResponse

    return JSONResponse(status_code=207 if failed else 200, content={
        "outcome": outcome,
        "attempted": len(unique_ids),
        "succeeded": succeeded,
        "failed": failed,
    })


@router.post("/batch-approve")
def batch_approve(
    body: BatchDecisionRequest,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    role=RBACDepends(require_role(Role.ADMIN)),
):
    """Approve up to 200 queue rows in one call. 200 when every row landed, 207 with
    per-row errors otherwise."""
    return _batch_decide(
        "approved",
        body.request_ids,
        _actor(request, role),
        (body.comment or "").strip(),
    )


@router.post("/batch-deny")
def batch_deny(
    body: BatchDecisionRequest,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    role=RBACDepends(require_role(Role.ADMIN)),
):
    """Deny up to 200 queue rows in one call. Same response shape as batch-approve."""
    return _batch_decide(
        "denied",
        body.request_ids,
        _actor(request, role),
        (body.comment or "").strip(),
    )


@router.post("/{request_id}/cancel")
def cancel_request(
    request_id: str,
    body: RequestDecision,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    role=RBACDepends(require_role(Role.OPERATOR)),
):
    """The requester (or an ADMIN) cancels a pending request. Verified principal only."""
    return _record_decision(
        request_id, "cancelled", _actor(request, role), (body.comment or "").strip()
    )


class ReconcileBody(BaseModel):
    outcome: str = Field(..., description="succeeded | failed — what the operator OBSERVED at the provider")
    detail: str = Field(..., min_length=8, max_length=1000, description="What was checked, e.g. the SFN execution state")


@router.post("/{request_id}/execute")
def execute_request(
    request_id: str,
    request: Request,
    role=RBACDepends(require_role(Role.OPERATOR)),
):
    """Dispatch an approved command whose execution has not started (e.g. the dispatch
    after the final vote could not claim). Exactly-once: a claimed, unknown or finished
    execution is a 409, never a second run."""
    _actor(request, role)
    try:
        result = commands.dispatch(request_id)
    except commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail())
    except commands.DefinitiveFailure as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    return {"request_id": request_id, "execution_state": commands.EXEC_SUCCEEDED,
            "execution_result": {k: str(v) for k, v in result.items() if not k.startswith("_")}}


@router.post("/{request_id}/reconcile")
def reconcile_request(
    request_id: str,
    body: ReconcileBody,
    request: Request,
    role=RBACDepends(require_role(Role.ADMIN)),
):
    """Resolve an `unknown` execution from observed provider state. Never re-executes."""
    try:
        row = commands.reconcile_execution(_actor(request, role), request_id, body.outcome, detail=body.detail)
    except commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail())
    return commands.public_row(row)


@router.post("/{request_id}/expire")
def expire_request(request_id: str, request: Request, role=RBACDepends(require_role(Role.OPERATOR))):
    """Persist expiry for a pending request past its SLA (no-op otherwise)."""
    _actor(request, role)
    try:
        state = commands.expire_if_due(request_id)
    except commands.CommandError as e:
        raise HTTPException(status_code=e.status_code, detail=e.to_detail())
    return commands.public_row(state.row)


@router.post("/{request_id}/attribute")
def attribute_request(
    request_id: str,
    body: RequestAttribution,
    request: Request,
    x_user_email: Optional[str] = Header(default=None, alias="x-user-email"),
    _=RBACDepends(require_role(Role.OPERATOR)),
):
    """Attribute an existing queue row to a registered use case. OPERATOR.

    OPERATOR, NOT VIEWER, and not ADMIN. It mutates a stored row, so VIEWER is wrong on
    the rule `tests/test_govern_rbac_write_coverage.py` enforces (a mutating write is never
    `Role.VIEWER`). It is not a DECISION, so ADMIN - the level approve/deny carry - would
    be wrong in the other direction: this records which use case a decision was ABOUT and
    cannot approve, deny or cancel anything. The same level `POST /{id}/cancel` and the
    Govern lifecycle transition carry.

    WHY A TARGETED `UpdateItem` RATHER THAN A RE-PUT. Every writer in
    `govern_operations_service` re-puts the whole item, and that service's own test file
    records what that costs: "an update path that did not re-state the attribute would
    strip the scope off any record that was edited". Here the inverse hazard binds -
    `enqueue_approval` writes ~20 attributes this module never models (`verdict_snapshot`,
    `policy_read_ok`, `registry_record_arn`, ...), so a re-put assembled from
    `RequestCreate` would silently DELETE the policy provenance that
    `tests/test_approval_queue_records_why.py` exists to defend. A `SET` of exactly the two
    attributes touches nothing else.

    `attribute_history` is APPENDED, never overwritten, and that is what makes a CORRECTION
    auditable. Re-attributing a decision from one initiative to another moves it on every
    downstream gate; with only the current value stored, the move leaves no trace and
    "which use case was this approval counted under last quarter" is unanswerable. The
    append is bounded at `_MAX_ATTRIBUTE_HISTORY` so a loop of re-attributions cannot grow
    one item past DynamoDB's 400KB limit, and the bound is reported in the response rather
    than silently applied.

    404 when the row does not exist, and that is a real 404 rather than a silent create: a
    PutItem here would mint a queue row carrying a use case and no resource, no requester
    and no policy - a decision record for a decision nobody made.
    """
    actor = audit_actor(request, x_user_email)
    try:
        cur = _table().get_item(Key={"request_id": request_id}).get("Item")
        if not cur:
            raise HTTPException(
                status_code=404, detail=f"Approval request {request_id} not found"
            )
        now = datetime.now(timezone.utc).isoformat()
        entry: Dict[str, Any] = {
            "scope_use_case_id": body.scope_use_case_id,
            "by": actor,
            "at": now,
        }
        # The PRIOR value travels in the history entry, so a correction says what it
        # corrected. Omitted when there was none, matching the sparse rule - a
        # `"previous": ""` would read as "it used to be attributed to nothing in
        # particular", which is the same fabrication the stored NULL would be.
        prior_scope = row_scope_use_case_id(cur)
        if prior_scope:
            entry["previous_scope_use_case_id"] = prior_scope
        review = _review_body_attrs(body.review_body)
        if review:
            entry["review_body"] = review["review_body"]

        history = list(cur.get("attribute_history") or [])
        history.append(entry)
        truncated = len(history) > _MAX_ATTRIBUTE_HISTORY
        if truncated:
            # Keep the NEWEST entries: the current attribution and the hops that produced
            # it are what a reader needs, and the oldest hop is the one whose loss is
            # survivable. Said out loud in the response instead of quietly applied.
            history = history[-_MAX_ATTRIBUTE_HISTORY:]

        # Bumps `version` so it serialises with the gate's compare-and-swap writes: a vote
        # that read the row before this update re-reads instead of overwriting it.
        cur_version = int(cur.get("version") or 0)
        names = {"#s": "scope_use_case_id", "#u": "updated_at", "#h": "attribute_history", "#ver": "version"}
        values: Dict[str, Any] = {
            ":s": body.scope_use_case_id,
            ":u": now,
            ":h": history,
            ":ver_next": cur_version + 1,
            ":ver": cur_version,
        }
        expr = "SET #s = :s, #u = :u, #h = :h, #ver = :ver_next"
        if review:
            names["#r"] = "review_body"
            values[":r"] = review["review_body"]
            expr += ", #r = :r"

        resp = _table().update_item(
            Key={"request_id": request_id},
            UpdateExpression=expr,
            ConditionExpression=(
                "attribute_not_exists(#ver) OR #ver = :ver" if cur_version == 0 else "#ver = :ver"
            ),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
            ReturnValues="ALL_NEW",
        )
        attrs = resp.get("Attributes") or {}
        # The spine cache is dropped for the same reason the create path drops it: the ROW
        # SET the onboarding spine reads has changed. `cur`, not `attrs`, because `cur` is
        # guaranteed non-empty (this handler 404s without it) while `attrs` depends on
        # DynamoDB honouring ReturnValues, and a hook fed an empty dict skips silently.
        _invalidate_model_spine(cur, "attribution")
        out = commands.public_row(attrs)
        if truncated:
            out["attribute_history_truncated"] = True
            out["attribute_history_note"] = (
                f"Only the most recent {_MAX_ATTRIBUTE_HISTORY} attribution entries are "
                "retained on the row; older hops have been dropped to keep the item inside "
                "DynamoDB's 400KB limit. The CURRENT attribution is unaffected."
            )
        return out
    except ClientError as e:
        if (e.response or {}).get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            raise HTTPException(status_code=409, detail="the request changed concurrently; retry the attribution")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/summary/counts")
def summary_counts(_=RBACDepends(require_role(Role.VIEWER))):
    """Cheap counts for the Operate landing tile / sidebar badge."""
    if not settings.APPROVAL_REQUESTS_TABLE_NAME:
        return {"pending": 0, "approved": 0, "denied": 0, "total": 0}
    try:
        resp = _table().scan()
        rows: List[Dict[str, Any]] = _queue_rows(resp.get("Items", []) or [])
        counts = {s: 0 for s in STATUSES}
        for r in rows:
            st = commands.public_row(r).get("effective_status") or r.get("status", "pending")
            counts[st] = counts.get(st, 0) + 1
        return {**counts, "total": len(rows)}
    except ClientError as e:
        raise HTTPException(status_code=500, detail=str(e))
