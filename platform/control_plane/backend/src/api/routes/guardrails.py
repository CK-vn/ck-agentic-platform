"""Guardrail template CRUD API routes"""

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Any, Dict, Literal, Optional, List
import hashlib
import logging
import re

from models.guardrail import (
    GuardrailTemplate,
    GuardrailTemplateCreate,
    GuardrailTemplateUpdate,
    GuardrailStatus,
    GuardrailPreset,
    GuardrailMetrics,
)
from services.guardrail_service import GuardrailService
from services.guardrail_tools_service import GuardrailToolsService, ToolError, MAX_CASES
from secure import commands, guardrail_audit as audit, guardrail_gate as gate, guardrail_tools as gt
from core.aws_paging import paginate_bounded
from core.config import settings
from core.security_utils import mask_account_id, mask_arn_in_text
from core.rbac import Role, require_role
from core import aws_clients

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/guardrails", tags=["guardrails"])

# bedrock:ListGuardrails maxResults maximum, per the botocore service model. Named rather
# than inlined so the value is stated once and a test can pin it; the original 50 was a round
# number that read like a performance knob and became a ceiling on a reported total.
_GUARDRAIL_PAGE = 1000
_GUARDRAIL_MAX_ITEMS = 2000


def get_service() -> GuardrailService:
    def _build() -> GuardrailService:
        # No region argument: GuardrailService resolves two regions per tier - the
        # template table in the control-plane region, Bedrock and its CloudWatch
        # metrics in the governed region. Passing settings.AWS_REGION here (as this
        # site used to) sent the DynamoDB lookup and the Bedrock calls to the same
        # region, so a split deployment returned an empty 200 from both.
        # auto_sync=False: this instance serves every GET; reads never discover or write.
        return GuardrailService(table_name=settings.GUARDRAILS_TABLE_NAME, auto_sync=False)

    return aws_clients.process_cached("guardrails:get_service", _build)


# --- Presets ---

# SYNC ON PURPOSE — the handlers below are `def`, not `async def`. They do blocking
# AWS / DynamoDB / database I/O, which on the single uvicorn event loop starves every
# other request in the process. FastAPI runs a plain `def` handler in its threadpool.
# Measurements and the regression gate: tests/test_api_route_handlers_are_sync.py.
@router.get("/presets", response_model=List[GuardrailPreset])
def list_presets(_=Depends(require_role(Role.VIEWER))):
    """Get pre-built guardrail configuration presets"""
    svc = get_service()
    return svc.get_presets()


# --- Discovery (must be before parameterized routes) ---

@router.post("/discover")
def discover_guardrails(request: Request, role=Depends(require_role(Role.OPERATOR))):
    """Discover and sync Bedrock Guardrails from AWS account.

    Lists all guardrails in the connected AWS account and imports any that
    aren't already tracked in the inventory. The only path that does (reads never
    sync): a verified OPERATOR, and a strict durable audit event before the first
    Bedrock call (503 with nothing imported when it cannot be written).
    """
    actor = _actor(request, role)
    try:
        return audit.audited_discovery(get_service(), actor.principal)
    except audit.AuditUnavailable as exc:
        raise HTTPException(status_code=503, detail={"code": "audit_unavailable", "reason": exc.code,
                                                     "message": "Discovery could not be audited. Nothing was imported."}) from None


@router.get("/aws-summary")
def get_aws_guardrails_summary(_=Depends(require_role(Role.VIEWER))):
    """Get a summary of guardrails in the AWS account vs tracked inventory.

    NOTE: Guardrails are synced from AWS only by the explicit, audited POST /discover
    (and the operator refresh in govern_data_sources). Reads never sync.

    This endpoint shows the current sync status without triggering a sync.
    """
    svc = get_service()
    try:
        # Get tracked guardrails (skip auto_sync to show current state).
        #
        # Exclude DELETED rows from the drift comparison, matching reconcile_orphans.
        # Without this the drift never clears: reconciliation closes an orphan row by
        # setting status=deleted, but a closed row still carries its guardrail_id, so
        # counting it as tracked kept reporting the same orphan forever and made the
        # reconcile endpoint look ineffective.
        all_rows = svc.list_templates(auto_sync=False)
        # AN ABSENT TABLE AND AN EMPTY ONE BOTH ARRIVE HERE AS `[]`.
        #
        # That is deliberate in the service - `list_templates` is typed `List[...]` and
        # callers depend on it - and the reason is kept on the service instead
        # (services/guardrail_service.py:248, served as `reachable`/`note` by
        # GET /guardrails/store-status). This handler is where that list becomes
        # PUBLISHED NUMBERS and an `in_sync` VERDICT, so it is the handler that has to
        # ask. Measured 2026-12-07: `fsi-control-plane-guardrails` exists in none of the
        # 12 probed regions, and without this read the response said `tracked_total: 0`,
        # `untracked_in_aws: <every guardrail in the account>`, `orphaned_templates: 0`,
        # `in_sync: false`, and a drift_note stating that N guardrails "exist in AWS with
        # no template row" - every one of those a measured-looking claim about a control
        # plane store that nothing could read. Same treatment as a failed Bedrock
        # listing below: null, not 0, and no verdict.
        store_error = svc.store_failure()
        store_reachable = store_error is None
        tracked = [t for t in all_rows if str(getattr(t.status, "value", t.status)) != "deleted"]
        tracked_ids = {t.guardrail_id for t in tracked if t.guardrail_id}
        closed_rows = len(all_rows) - len(tracked)

        # List AWS guardrails.
        #
        # This was `list_guardrails(maxResults=50)` with no paging, against an API maximum
        # of 1000. Every number below is derived from the result and every one is rendered
        # as a measurement: `aws_total`, and worse, `orphaned = tracked_ids - aws_ids`. A
        # truncated read does not just undercount `aws_total`, it FABRICATES orphans - the
        # 51st guardrail onward is missing from `aws_ids`, so a live guardrail's row is
        # reported as pointing at nothing, `in_sync` flips to False, and `drift_note`
        # explains at length that enforcement is over-reported. It is now paged.
        read = paginate_bounded(
            svc.bedrock_client, "list_guardrails", "guardrails",
            page_size=_GUARDRAIL_PAGE, max_items=_GUARDRAIL_MAX_ITEMS,
        )
        aws_guardrails = read.items

        aws_ids = {g.get("id") for g in aws_guardrails}

        # A bounded or failed walk cannot support a set difference in either direction, so
        # the drift verdict is withheld rather than guessed. `read.note` is None when the
        # walk was complete, which is what keeps this from being a reflexive caveat.
        listing_note = read.note

        # Drift runs in BOTH directions and this endpoint only looked one way.
        #
        # `untracked` is an AWS guardrail with no template row - something created outside
        # the platform. `orphaned` is the opposite: a template row whose guardrail no longer
        # exists in AWS, because it was deleted there or never finished creating. Only the
        # first was computed, so `in_sync` reported True while rows pointed at nothing.
        #
        # Measured on the reference account: 7 guardrails in AWS, 11 tracked rows all marked
        # active, untracked_in_aws 0, in_sync True. The 7 and the 11 sat in the same payload
        # contradicting the flag. Four rows were stale. Their ids are deliberately not
        # quoted here: they name live guardrails in the reference account, and this repo is
        # published. `GET /guardrails/aws-summary` returns them as `orphaned_ids` at runtime,
        # which is where an id belongs - a comment cannot go stale safely.
        #
        # BOTH directions need a readable STORE as well as a complete LISTING. `untracked`
        # survives a truncated listing (see below) but it does NOT survive an unreadable
        # store: with no rows to compare against, every guardrail in the account reads as
        # "created outside the platform", which is the fabrication rather than a floor.
        untracked = (aws_ids - tracked_ids) if store_reachable else set()
        # `orphaned` is only computable from a COMPLETE listing. On a truncated read the
        # unread tail is indistinguishable from absent, so every guardrail past the bound
        # would be reported as an orphaned row. `untracked` survives truncation: an id that
        # did come back from AWS with no template row is untracked whether or not more ids
        # exist beyond the bound, so it is a floor rather than a fabrication.
        orphaned = (tracked_ids - aws_ids) if (read.complete and store_reachable) else set()

        import time
        from services.guardrail_service import GuardrailService
        last_sync = GuardrailService._last_sync_time
        seconds_since_sync = int(time.time() - last_sync) if last_sync > 0 else None

        return {
            "auto_sync_enabled": False,
            "sync_interval_seconds": GuardrailService._SYNC_INTERVAL_SECONDS,
            "last_sync_seconds_ago": seconds_since_sync,
            # null, not 0, when the listing failed. A 0 there is an artifact of the failure
            # and says nothing about the account, and nothing downstream could tell it apart
            # from an account with no guardrails.
            "aws_total": len(aws_guardrails) if not read.failed else None,
            # True means aws_total is a FLOOR, not a total: read it with listing_note.
            "aws_total_is_floor": read.truncated or read.timed_out,
            "listing_note": listing_note,
            # The template store's own provenance, carried on the same payload as the
            # numbers derived from it. `reachable: false` means every store-derived field
            # below is null because the table could not be read - not because it is empty.
            "store_reachable": store_reachable,
            "store_note": store_error,
            # null, not 0, when the store could not be read: a 0 here is an artifact of
            # the failure and nothing downstream could tell it apart from an account with
            # no template rows. Exactly the treatment `aws_total` already gets above.
            "tracked_total": len(tracked) if store_reachable else None,
            # Rows closed by reconciliation - reported so the count difference between
            # tracked_total and the raw row count is explained rather than puzzling.
            "closed_rows": closed_rows if store_reachable else None,
            "tracked_with_bedrock_id": len(tracked_ids) if store_reachable else None,
            "untracked_in_aws": len(untracked) if store_reachable else None,
            # A template row pointing at a guardrail that is not in AWS. The row typically
            # still says status=active, so anything counting rows over-reports enforcement.
            # null, not 0, on an incomplete listing: 0 would assert there are none.
            "orphaned_templates": (
                len(orphaned) if (read.complete and store_reachable) else None
            ),
            "orphaned_ids": sorted(orphaned),
            # Requires BOTH directions clean. Previously `len(untracked) == 0` alone, which
            # is why 11 rows against 7 guardrails still reported in_sync. null when the
            # listing did not complete or the store could not be read, because neither
            # True nor False is knowable then - and `false` would be the worse guess here,
            # since it names drift as the finding when the finding is an unreadable store.
            "in_sync": (
                (len(untracked) == 0 and len(orphaned) == 0)
                if (read.complete and store_reachable) else None
            ),
            "untracked_ids": list(untracked),
            "drift_note": (
                "; ".join(
                    filter(None, [
                        listing_note,
                        # FIRST, because it invalidates every store-derived clause after
                        # it - a reader who sees only "0 template rows" draws the wrong
                        # conclusion, and the right one is actionable (apply the
                        # control-plane Terraform, or point the backend at the region
                        # that holds the table).
                        f"Template-row comparison is withheld: {store_error}"
                        if store_error else None,
                        f"{len(untracked)} guardrail(s) exist in AWS with no template row"
                        if untracked else None,
                        f"{len(orphaned)} template row(s) reference a guardrail that no longer "
                        f"exists in AWS - they are still marked active, so guardrail counts "
                        f"derived from template rows over-report enforcement by {len(orphaned)}"
                        if orphaned else None,
                        "Orphan detection is withheld: it needs a complete guardrail listing, "
                        "and an unread tail is indistinguishable from a deleted guardrail"
                        if not read.complete else None,
                    ])
                )
                or None
            ),
            "aws_guardrails": [
                {
                    "id": g.get("id"),
                    "name": g.get("name"),
                    "status": g.get("status"),
                    # null, not false, when the store could not be read. `false` on every
                    # row is how an unreadable table renders as "nothing is governed by
                    # the platform" per guardrail, which is the same invention as the
                    # counts above, one row at a time.
                    "tracked": (g.get("id") in tracked_ids) if store_reachable else None,
                }
                for g in aws_guardrails
            ],
        }
    except Exception as e:
        logger.error(f"Failed to get AWS guardrails summary: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/reconcile-orphans")
def reconcile_orphans(
    dry_run: bool = Query(default=True, description="Report what would change without changing it"),
    _=Depends(require_role(Role.ADMIN)),
):
    """Close template rows whose Bedrock guardrail no longer exists.

    Deliberately NOT the DELETE route: delete_template calls _delete_bedrock_guardrail
    first, which for an orphan throws and leaves the row FAILED instead of DELETED - and
    would delete a live guardrail if a row ever carried the wrong id. This endpoint makes
    no AWS mutation. It reads list_guardrails, diffs, and writes only control-plane rows.

    An orphan keeps status=active, so anything counting rows over-reports guardrail
    enforcement. See GET /guardrails/aws-summary for the drift this resolves.

    dry_run defaults TRUE. Pass dry_run=false to apply.
    """
    svc = get_service()
    try:
        return svc.reconcile_orphans(dry_run=dry_run)
    except Exception as e:
        logger.error(f"Orphan reconciliation failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/store-status")
def get_store_status(_=Depends(require_role(Role.VIEWER))):
    """Provenance for the guardrail template store: which table, which region, reachable.

    `GET /guardrails` returns a bare list, and a list cannot distinguish "this account
    has no guardrail templates" from "the table is in a region this backend is not
    looking at". Both render as zero. Read this alongside the list before showing a
    count, and degrade honestly when `reachable` is false: the `note` names the table
    and the region that was searched.
    """
    svc = get_service()
    # Touch the store so the status reflects a real call rather than the last one,
    # which may have been minutes ago or may never have happened.
    svc.list_templates(auto_sync=False)
    return svc.store_status()


# --- CRUD ---

@router.post("", status_code=201)
def create_guardrail(
    req: GuardrailTemplateCreate,
    request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Create a guardrail template and its Bedrock resource, behind the approval gate.

    `guardrail:register` (op legacy_create), the same action an import create uses, so a
    configured register policy applies here too. Nothing is created before approval: the
    first answer is 202, and after approval the requester resubmits the same body with the same
    Idempotency-Key. `created_by` is the verified requester. A Bedrock failure is recorded
    `unknown` (the service cannot tell a rejected call from a timed-out one), never re-run.
    """
    from secure import guardrails as sg

    # Bedrock requires at least one policy — fail fast with a clear message
    # instead of a 502 from the CreateGuardrail call (and avoid orphan records).
    has_word_filter = bool(
        req.word_filter and (req.word_filter.enable_profanity or req.word_filter.blocked_words)
    )
    has_grounding = bool(req.contextual_grounding and req.contextual_grounding.enabled)
    if not any([
        req.content_filters, req.denied_topics, req.pii_entities,
        req.sensitive_regexes, has_word_filter, has_grounding,
    ]):
        raise HTTPException(
            status_code=400,
            detail="A guardrail must include at least one policy — add a content filter, "
                   "denied topic, PII entity, word filter, or contextual grounding.",
        )

    # Denied topics require a definition (Bedrock rejects otherwise)
    for i, topic in enumerate(req.denied_topics or []):
        if not (topic.definition and topic.definition.strip()):
            raise HTTPException(
                status_code=400,
                detail=f"Denied topic '{topic.name or f'#{i+1}'}' needs a definition "
                       f"(a short description of what to block).",
            )

    key = _idem(idempotency_key)
    payload = {"op": sg.LEGACY_CREATE, "request": req.model_dump(mode="json")}
    return _submit(request, role, gate.ACT_REGISTER, f"new:{req.name}", sg.legacy_revision(payload), key, payload,
                   label=f"create guardrail {req.name}", justification="create a guardrail and its Bedrock resource")


def _mask_egress(template: GuardrailTemplate) -> GuardrailTemplate:
    """Mask the account id out of `guardrail_arn` on the way OUT.

    Masking belongs here and NOT at the two assignment sites in
    services/guardrail_service.py (`:292` on create, `:761` on AWS discovery): that ARN
    is persisted and handed to Bedrock, so masking it at rest would break every call
    that uses it. Store real, mask on egress.

    Measured 2026-10-22: GET /api/v1/guardrails returned the account id in the clear in
    11 places via `guardrail_arn`, while the sibling service
    (govern_guardrails_service.py:438) already masked the same field - so this was a
    consistency gap between two readers of one table, not an oversight about whether
    masking was wanted.

    model_copy, so the cached/stored object keeps the usable ARN.
    """
    if not template.guardrail_arn:
        return template
    return template.model_copy(update={
        "guardrail_arn": mask_account_id(mask_arn_in_text(template.guardrail_arn)),
    })


def _store_unreadable_detail(svc: GuardrailService) -> Optional[str]:
    """The reason the LAST store call failed, or None if the store answered.

    Call immediately after the store call it describes - `GuardrailService.store_failure`
    carries the outcome of the most recent one.

    Exists because `get_template()` returns `None` for BOTH "no such row" and "no such
    table", and the handlers below published the first over both: a 404 reading
    "Guardrail template not found" is a measured claim that the row is absent, and an
    absent TABLE makes every id in the account 404 identically. A failed read and a
    measured absence are different answers, so the unreadable case is a 503 naming the
    table and region instead.
    """
    return svc.store_failure()


def _missing_template(svc: GuardrailService, template_id: str) -> HTTPException:
    """The answer when `get_template(template_id)` just returned None: 503 when the store could not
    be read, else 404 saying what the ID is (see `GuardrailService.explain_missing_template`)."""
    unreadable = _store_unreadable_detail(svc)
    if unreadable:
        return HTTPException(status_code=503, detail=unreadable)
    return HTTPException(status_code=404, detail=svc.explain_missing_template(template_id))


@router.get("", response_model=List[GuardrailTemplate])
def list_guardrails(status: Optional[str] = Query(default=None), _=Depends(require_role(Role.VIEWER))):
    """List all guardrail templates, optionally filtered by status"""
    svc = get_service()
    status_filter = GuardrailStatus(status) if status else None
    return [_mask_egress(t) for t in svc.list_templates(status=status_filter)]


@router.get("/{template_id}", response_model=GuardrailTemplate)
def get_guardrail(template_id: str, _=Depends(require_role(Role.VIEWER))):
    """Get a single guardrail template by ID.

    503, not 404, when the template store itself could not be read - see
    `_store_unreadable_detail`.
    """
    svc = get_service()
    template = svc.get_template(template_id)
    if not template:
        raise _missing_template(svc, template_id)
    return _mask_egress(template)


@router.put("/{template_id}")
def update_guardrail(
    template_id: str, req: GuardrailTemplateUpdate, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Update a guardrail's DRAFT, behind the approval gate (`guardrail:update`, op legacy_update).

    The revision binds the stored row, the live Bedrock DRAFT and the update body, so a DRAFT
    changed after approval needs a new approval. The update itself is the lossless
    `GuardrailService.update_template` (settings this control plane does not model are kept).
    A FAILED Bedrock update is recorded `unknown` and reconciled, never re-run.
    """
    from secure import guardrails as sg

    _tracked_any(get_service(), template_id)
    key = _idem(idempotency_key)
    payload = {"op": sg.LEGACY_UPDATE, "template_id": template_id, "update": req.model_dump(mode="json", exclude_none=True)}
    try:
        revision = sg.legacy_revision(payload)
    except ToolError as e:
        raise _tool_http(e)
    return _submit(request, role, gate.ACT_UPDATE, template_id, revision, key, payload,
                   label=f"update guardrail {template_id}", justification="update the guardrail DRAFT")


@router.delete("/{template_id}")
def delete_guardrail(
    template_id: str, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Delete a guardrail template and its Bedrock resource, behind the approval gate.

    Bedrock DeleteGuardrail removes EVERY version, including the numeric one a gateway binds.
    So this is `guardrail:delete`: refused with 409 while any integration binds the guardrail,
    503 when that cannot be checked, otherwise 202 pending until approved; after approval the
    requester resubmits with the same Idempotency-Key and the delete runs once. A Bedrock
    delete that failed is recorded `unknown` (reconcile), not success.
    """
    from secure import guardrails as sg

    svc = get_service()
    template = svc.get_template(template_id)
    if not template:
        raise _missing_template(svc, template_id)
    if template.guardrail_id:
        try:
            bound = sg.bound_integrations(template.guardrail_id)
        except sg.GuardrailError as e:
            raise HTTPException(status_code=e.status, detail=e.detail())
        if bound:
            raise HTTPException(status_code=409, detail={
                "code": "guardrail_bound", "integrations": bound,
                "message": "This guardrail is bound to gateway traffic. Bind another version or guardrail first."})
    key = _idem(idempotency_key)
    payload = {"op": "delete", "template_id": template_id, "guardrail_id": template.guardrail_id}
    return _submit(request, role, sg.ACT_DELETE, template_id,
                   sg.delete_revision(template_id, template.guardrail_id, str(template.status.value)), key, payload,
                   label=f"delete guardrail {template.name}", justification="delete guardrail and all its versions")


@router.post("/{template_id}/publish")
def publish_guardrail(
    template_id: str, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Publish a new numeric version, behind the approval gate (`guardrail:update`, op
    legacy_publish). The revision binds the live DRAFT being published. Binding the new version
    to a gateway is a separate `guardrail:deploy` command.

    Approving in the queue already publishes, which changes the facts the revision is made of.
    So the same key first looks for the caller's own publish that has started: its stored result,
    or its unknown outcome, is the answer. A request that has not run must still match."""
    from secure import guardrails as sg

    template = _tracked(get_service(), template_id)
    key = _idem(idempotency_key)
    payload = {"op": sg.LEGACY_PUBLISH, "template_id": template_id}
    actor = _actor(request, role)
    started = _started_intent(actor, gate.ACT_UPDATE, template_id, key, payload)
    if started:
        return _run_intent(started)
    try:
        revision = sg.legacy_revision(payload)
    except ToolError as e:
        raise _tool_http(e)
    try:
        return _submit(request, role, gate.ACT_UPDATE, template_id, revision, key, payload,
                       label=f"publish guardrail {template.name}", justification="publish a new guardrail version")
    except HTTPException as e:
        # An approval may have run it since the look above; then that run is the answer.
        code = e.detail.get("code") if isinstance(e.detail, dict) else None
        if code not in (commands.IdempotencyConflict.code, commands.AlreadyClaimed.code, commands.RevisionMismatch.code):
            raise
        started = _started_intent(actor, gate.ACT_UPDATE, template_id, key, payload)
        if not started:
            raise
    return _run_intent(started)


def _tracked_any(svc: GuardrailService, template_id: str):
    """The template row, with or without a Bedrock resource; 503 when the store is unreadable."""
    template = svc.get_template(template_id)
    if not template:
        raise _missing_template(svc, template_id)
    return template


# --- Observability ---

@router.get("/{template_id}/metrics", response_model=GuardrailMetrics)
def get_guardrail_metrics(template_id: str, hours: int = Query(default=24, ge=1, le=168), _=Depends(require_role(Role.VIEWER))):
    """Get observability metrics for a guardrail.

    503, not 404, when the template store itself could not be read - see
    `_store_unreadable_detail`.
    """
    svc = get_service()
    template = svc.get_template(template_id)
    if not template:
        raise _missing_template(svc, template_id)
    if not template.guardrail_id:
        raise HTTPException(status_code=400, detail="Guardrail has no Bedrock resource (still in draft)")

    return svc.get_metrics(template.guardrail_id, hours=hours)


# ═══════════════════════════ Secure T08: authoring tools on real resources ═══════════════════════════
#
# AUTHORIZATION, one rule for every route below: a role floor from `require_role` AND a
# verified actor from `commands.actor_from_request` (the verified token, never a header). No
# route below is reachable at VIEWER if it writes, deletes, creates a resource or sends paid
# traffic. Every such route writes a STRICT durable audit event BEFORE it acts and answers
# 503 with nothing done when it cannot; a terminal event that cannot be written is reported as
# `audit: incomplete` (or the command is recorded `unknown` for reconciliation).
#
#   GET  versions / snapshot / compare / AR build status / AR test results        VIEWER (account ids masked)
#   GET  versions/{v}/export                                                      OPERATOR (carries real KMS/policy refs)
#   POST import/validate                                                          OPERATOR (dry run, no AWS write)
#   POST import/apply                       guardrail:register | guardrail:update  approval gate
#   POST automated-reasoning/policies|builds guardrail:register | guardrail:update approval gate
#   POST automated-reasoning/tests          guardrail:invoke                       approval gate
#   POST tools/evaluate-cases  draft        guardrail:invoke                       approval gate, inputs write-only
#   POST tools/evaluate-cases  saved        OPERATOR, strict audit, is_test=true   (no AWS resource is created)
#   POST {id}/sync-from-aws                 OPERATOR, strict audit (writes only this control plane's row)
#   POST temp-drafts/reconcile              OPERATOR, strict audit (deletes only ledgered ck-tmp-* guardrails)
#
# CRUD routes (Secure T07) use the same gate as their import equivalents: POST "" is
# `guardrail:register`, PUT /{id} (DRAFT) and /{id}/publish are `guardrail:update`, DELETE /{id}
# is `guardrail:delete` and refused while any gateway binds the guardrail. Each needs an
# Idempotency-Key: 202 pending, resubmit after approval. PUT still preserves settings
# (see `GuardrailService._update_bedrock_guardrail`).


def _tools() -> GuardrailToolsService:
    return GuardrailToolsService(get_service())


def _mask_tree(obj: Any) -> Any:
    """Mask account ids in every string of a DISPLAY payload (snapshots, diffs, dry runs).

    The export file is the one exception: it is the input of an import, so it keeps the real
    references (KMS key, Automated Reasoning policy ARNs), which is why it needs OPERATOR."""
    if isinstance(obj, str):
        return mask_account_id(obj)
    if isinstance(obj, list):
        return [_mask_tree(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _mask_tree(v) for k, v in obj.items()}
    return obj


def _tool_http(e: ToolError) -> HTTPException:
    return HTTPException(status_code=e.status, detail=e.detail())


def _gate_http(e: "commands.CommandError") -> HTTPException:
    return HTTPException(status_code=e.status_code, detail=e.to_detail())


def _actor(request: Request, role) -> "commands.Actor":
    try:
        return commands.actor_from_request(request, role)
    except commands.CommandError as e:
        raise _gate_http(e)


def _audit_503(event: str, actor: "commands.Actor", intent_id: str, action: str, target: str, *, is_test: bool,
               details: Optional[Dict[str, Any]] = None) -> None:
    """Strict audit BEFORE acting. Unavailable -> 503 and the caller has done nothing."""
    try:
        audit.record(event, actor=actor.principal, intent_id=intent_id, action=action, target=target,
                     is_test=is_test, details=details)
    except audit.AuditUnavailable as exc:
        raise HTTPException(status_code=503, detail={"code": "audit_unavailable", "reason": exc.code,
                                                     "message": "The request could not be audited. Nothing was done."}) from None


def _audit_done(event: str, actor: "commands.Actor", intent_id: str, action: str, target: str, *, is_test: bool,
                details: Optional[Dict[str, Any]] = None) -> str:
    try:
        audit.record(event, actor=actor.principal, intent_id=intent_id, action=action, target=target,
                     is_test=is_test, details=details)
        return "recorded"
    except audit.AuditUnavailable:
        logger.error("terminal audit event %s for %s was not durable", event, intent_id)
        return "incomplete"


def _tracked(svc: GuardrailService, template_id: str):
    template = svc.get_template(template_id)
    if not template:
        raise _missing_template(svc, template_id)
    if not template.guardrail_id:
        raise HTTPException(status_code=400, detail="Guardrail has no Bedrock resource (still in draft)")
    return template


@router.get("/{template_id}/versions")
def list_guardrail_versions(template_id: str, _=Depends(require_role(Role.VIEWER))):
    """Versions of the guardrail as AWS lists them (DRAFT plus every published number)."""
    return _tools().versions_result(_tracked(get_service(), template_id))


@router.get("/{template_id}/versions/{version}")
def get_guardrail_version(template_id: str, version: str, _=Depends(require_role(Role.VIEWER))):
    """The configuration of one version, read from AWS."""
    try:
        tools = _tools()
        tools.check_version(version)
        return _mask_tree(tools.snapshot_result(_tracked(get_service(), template_id), version))
    except ToolError as e:
        raise _tool_http(e)


@router.get("/{template_id}/versions/{version}/export")
def export_guardrail_version(template_id: str, version: str, _=Depends(require_role(Role.OPERATOR))):
    """Download the selected id and version as a portable file (`ck.guardrail.export/v1`).

    OPERATOR, not VIEWER: the file carries the real KMS and policy references (account ids
    included) because import needs them. Snapshots and diffs shown to a VIEWER are masked."""
    tools = _tools()
    try:
        tools.check_version(version)
        template = _tracked(get_service(), template_id)
        envelope = tools.export(template, version)
    except ToolError as e:
        raise _tool_http(e)
    except Exception as e:  # noqa: BLE001 - a failed read is an error, not an empty file
        if isinstance(e, HTTPException):
            raise
        raise HTTPException(status_code=502, detail={"code": "read_failed", "message": "the guardrail could not be read from AWS"})
    filename = f"guardrail-{template.guardrail_id}-v{version}.json"
    return JSONResponse(content=envelope, headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/{template_id}/compare")
def compare_guardrail_versions(
    template_id: str,
    left: str = Query(..., description="DRAFT or a published version number"),
    right: str = Query(..., description="DRAFT or a published version number"),
    _=Depends(require_role(Role.VIEWER)),
):
    """Semantic difference between two REAL snapshots (two GetGuardrail calls)."""
    try:
        tools = _tools()
        tools.check_version(left)
        tools.check_version(right)
        return _mask_tree(tools.compare_result(_tracked(get_service(), template_id), left, right))
    except ToolError as e:
        raise _tool_http(e)


@router.post("/{template_id}/sync-from-aws")
def sync_guardrail_from_aws(template_id: str, request: Request, role=Depends(require_role(Role.OPERATOR))):
    """Refresh the template row from the live DRAFT.

    Reads AWS and writes only this control plane's own row (no AWS change, so no approval),
    after a strict audit event: when the audit cannot be written the row is not touched."""
    actor = _actor(request, role)
    svc = get_service()
    template = _tracked(svc, template_id)
    run_id = f"sync-{template.template_id}"
    _audit_503(audit.REQUESTED, actor, run_id, "guardrail:sync", template.guardrail_id, is_test=False)
    try:
        refreshed = svc.sync_template_from_aws(template_id)
    except Exception as e:  # noqa: BLE001
        logger.error("sync-from-aws failed: %s", type(e).__name__)
        _audit_done(audit.FAILED, actor, run_id, "guardrail:sync", template.guardrail_id, is_test=False, details={"outcome": "no_write"})
        raise HTTPException(status_code=502, detail={"code": "read_failed", "message": "the guardrail could not be read from AWS"})
    done = _audit_done(audit.SUCCEEDED, actor, run_id, "guardrail:sync", template.guardrail_id, is_test=False, details={"outcome": "synced"})
    return {"template": _mask_egress(refreshed).model_dump(mode="json"), "audit": done}


# --- gated command plumbing ---

_PENDING = "pending"


def _pending_response(intent: "commands.CommandIntent", extra: Optional[Dict[str, Any]] = None) -> JSONResponse:
    return JSONResponse(status_code=202, content={
        "approval_request_id": intent.intent_id, "status": _PENDING, "action": intent.action,
        "required_role": intent.required_role, "quorum": intent.quorum, "expires_at": intent.expires_at,
        "message": "Waiting for approval. Nothing has been changed in AWS.", **(extra or {}),
    })


def _run_intent(intent: "commands.CommandIntent", transient: Optional[Dict[str, Any]] = None,
                extra: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """Pending -> 202. Approved and unexecuted -> run once. Already succeeded -> replay."""
    if intent.status == commands.PENDING:
        return _pending_response(intent, extra)
    if intent.status == commands.APPROVED and intent.execution_state == commands.EXEC_NONE:
        try:
            result = commands.dispatch(intent.intent_id, transient=transient)
        except commands.CommandError as e:
            raise _gate_http(e)
        except commands.DefinitiveFailure as e:
            raise HTTPException(status_code=e.status_code, detail={
                "code": e.result.get("code", "execution_failed"), "message": str(e), "approval_request_id": intent.intent_id,
                "audit": e.result.get("audit")})
        except gate.GuardrailCommandUnknown as e:
            raise HTTPException(status_code=502, detail={
                "code": "command_outcome_unknown", "approval_request_id": intent.intent_id, "result": e.result,
                "message": "AWS may have been changed. Reconcile this request; do not retry it."})
        body: Dict[str, Any] = {"approval_request_id": intent.intent_id,
                                "result": {k: v for k, v in result.items() if not k.startswith("_")}}
        if "_evaluation" in result:
            body["evaluation"] = result["_evaluation"]
        return JSONResponse(status_code=200, content=body)
    if intent.execution_state == commands.EXEC_SUCCEEDED:
        # Replay of a finished command: report what was recorded, never run again. Test inputs
        # and per-case results were never stored, so a replayed test has no `evaluation`.
        return JSONResponse(status_code=200, content={
            "approval_request_id": intent.intent_id, "result": dict(intent.row.get("execution_result") or {}),
            "evaluation": None, "replayed": True})
    raise HTTPException(status_code=409, detail={
        "code": "intent_not_executable", "approval_request_id": intent.intent_id,
        "status": intent.status, "execution_state": intent.execution_state,
        "message": f"approval request is {intent.status} with execution {intent.execution_state}"})


def _idem(key: Optional[str]) -> str:
    key = (key or "").strip()
    if not key:
        raise HTTPException(status_code=400, detail={"code": "idempotency_key_required",
                                                      "message": "send an Idempotency-Key header (8-128 chars of A-Z a-z 0-9 . _ : -)"})
    return key


def _started_intent(actor: "commands.Actor", action: str, target: str, key: str,
                    payload: Dict[str, Any]) -> Optional["commands.CommandIntent"]:
    """This caller's own request with this key and exactly this payload, once its run has started
    or ended. None otherwise: the normal path then checks the revision and any conflict."""
    try:
        intent = commands.get_intent(commands.intent_id_for(actor.principal, action, target, key))
        if intent.execution_state == commands.EXEC_NONE:
            return None
        commands.require_comparable_identity(intent.row)
    except commands.NotFound:
        return None
    except commands.CommandError as e:
        raise _gate_http(e)
    same = (intent.action, intent.target, intent.requested_by, commands.payload_of(intent.row)) == (
        action, target, commands.normalize_principal(actor.principal), payload)
    return intent if same else None


def _submit(request: Request, role, action: str, target: str, revision: str, key: str, payload: Dict[str, Any], *,
            label: str, justification: str, is_test: bool = False, transient: Optional[Dict[str, Any]] = None,
            extra: Optional[Dict[str, Any]] = None) -> JSONResponse:
    """prepare (policy verdict, durable intent) -> strict `requested` audit -> run/report.

    Nothing is created before `prepare_command` answers, and when the request cannot be
    audited the intent is withdrawn and the answer is 503 with nothing done."""
    actor = _actor(request, role)
    try:
        intent = commands.prepare_command(actor, action, target, revision, key, payload=payload, label=label,
                                          justification=justification)
    except commands.CommandError as e:
        raise _gate_http(e)
    if intent.created:
        try:
            audit.record(audit.REQUESTED, actor=actor.principal, intent_id=intent.intent_id, action=action, target=target,
                         is_test=is_test, details={"revision": revision, "status": intent.status, **(extra or {})})
        except audit.AuditUnavailable as exc:
            try:  # not auditable: withdraw the intent instead of leaving an orphan
                commands.cancel_command(actor, intent.intent_id, comment="audit unavailable")
            except commands.CommandError:
                logger.error("could not withdraw intent %s after an audit failure", intent.intent_id)
            raise HTTPException(status_code=503, detail={"code": "audit_unavailable", "reason": exc.code,
                                                         "message": "The request could not be audited. Nothing was done."}) from None
    return _run_intent(intent, transient, extra)


# --- import ---

class ImportRequest(BaseModel):
    envelope: Dict[str, Any]
    mode: Literal["create", "replace"]
    name: Optional[str] = Field(default=None, max_length=50, description="create: name of the new guardrail")
    template_id: Optional[str] = Field(default=None, description="replace: the tracked guardrail to overwrite")


def _plan(req: ImportRequest):
    svc = get_service()
    template = _tracked(svc, req.template_id) if (req.mode == "replace" and req.template_id) else None
    return _tools().plan_import(req.envelope, req.mode, req.name, template)


@router.post("/import/validate")
def validate_guardrail_import(req: ImportRequest, request: Request, role=Depends(require_role(Role.OPERATOR))):
    """Dry run: validate against the AWS service model and show what a replace would change.
    Writes nothing. OPERATOR because it is a POST (the RBAC write census treats every
    mutating verb at VIEWER as an ungated write) and because it is the first step of an import."""
    _actor(request, role)
    report, _config = _plan(req)
    return _mask_tree(report)


@router.post("/import/apply")
def apply_guardrail_import(
    req: ImportRequest,
    request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Persist a validated import as a real guardrail, behind the approval gate.

    400 for an invalid import (nothing is recorded). Otherwise 202 until approved; when
    approved the executor runs once, bound to the revision approved: for `replace` that is
    the exact current DRAFT, so an edit made after approval fails the run rather than being
    overwritten. The result is a DRAFT; publishing a numbered version is a separate act.
    """
    key = _idem(idempotency_key)
    report, config = _plan(req)
    if not report["valid"] or config is None:
        raise HTTPException(status_code=400, detail={"code": "invalid_import", "errors": report["errors"]})
    cdigest = report["config_digest"]
    if req.mode == "create":
        payload = {"op": "import_create", "config": config, "config_digest": cdigest}
        return _submit(request, role, gate.ACT_REGISTER, f"new:{config['name']}", gate.revision_import_create(cdigest), key, payload,
                       label=f"Import guardrail {config['name']}", justification="Import a guardrail configuration",
                       extra={"op": "import_create", "config_digest": cdigest})
    tgt = report["target"]
    payload = {"op": "import_replace", "config": config, "config_digest": cdigest, "guardrail_id": tgt["guardrail_id"],
               "template_id": tgt["template_id"], "expected_draft_digest": tgt["draft_digest"]}
    return _submit(request, role, gate.ACT_UPDATE, tgt["guardrail_id"],
                   gate.revision_import_replace(tgt["guardrail_id"], tgt["draft_digest"], cdigest), key, payload,
                   label=f"Replace guardrail {tgt['guardrail_id']} from import",
                   justification="Overwrite the DRAFT with an imported configuration",
                   extra={"op": "import_replace", "guardrail_id": tgt["guardrail_id"], "config_digest": cdigest})


# --- Automated Reasoning ---

_AR_NAME = re.compile(r"^[0-9a-zA-Z_ -]{1,256}$")
_AR_ARN = re.compile(r"^arn:aws(-[^:]+)?:bedrock:[a-z0-9-]{1,20}:[0-9]{12}:automated-reasoning-policy/[a-z0-9]{12}(:[1-9][0-9]{0,11})?$")
_AR_BUILD_ID = re.compile(r"^[a-f0-9]{8}-?[a-f0-9]{4}-?4[a-f0-9]{3}-?[89ab][a-f0-9]{3}-?[a-f0-9]{12}$")
_AR_TEST_CASE_ID = re.compile(r"^[0-9A-Z]{12}$")
_AR_DOC_MAX = 5_000_000


class ArPolicyRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=256)
    description: Optional[str] = Field(default=None, max_length=1024)


class ArBuildRequest(BaseModel):
    policy_arn: str
    document_text: str = Field(..., min_length=1)
    document_name: str = Field(..., min_length=1, max_length=256)


class ArTestRequest(BaseModel):
    policy_arn: str
    build_workflow_id: str
    test_case_id: Optional[str] = Field(default=None, description="One test case; omit to run all of the policy's test cases")


@router.get("/automated-reasoning/capability")
def automated_reasoning_capability(tests: bool = Query(default=False, description="also require the test-workflow operations"),
                                   ownership: bool = Query(default=False, description="also require the policy ownership check operations"),
                                   _=Depends(require_role(Role.VIEWER))):
    """Can this account, region and SDK use Automated Reasoning? One real read, no write.

    `data.capability.state` is available, permission_denied or unsupported with a reason
    code. A probe that could not complete is `state: unavailable`, not `unsupported`."""
    return _tools().ar_capability(require_tests=tests, require_ownership=ownership)


def _require_ar(tools: GuardrailToolsService, *, tests: bool = False, ownership: bool = False) -> None:
    blocked = tools.ar_available(require_tests=tests, require_ownership=ownership)
    if blocked:
        raise HTTPException(status_code=409, detail={
            "code": "capability_blocked", "capability": blocked,
            "message": "Automated Reasoning is not usable here (see GET /guardrails/automated-reasoning/capability)."})


def _verify_policy(tools: GuardrailToolsService, policy_arn: str) -> None:
    """Refuse an ARN that is not a control-plane-managed policy in this account and region,
    BEFORE any intent exists. The executor repeats the check before its write."""
    try:
        tools.verify_ar_policy(policy_arn)
    except ToolError as e:
        raise _tool_http(e)


@router.post("/automated-reasoning/policies")
def create_automated_reasoning_policy(
    req: ArPolicyRequest, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Create an (empty) Automated Reasoning policy. Gated; AWS decides what happens next
    (see the build endpoints). 409 `capability_blocked` before any approval when the
    account/region/permission cannot do it."""
    key = _idem(idempotency_key)
    if not _AR_NAME.match(req.name):
        raise HTTPException(status_code=400, detail="name may only contain letters, digits, space, '-' and '_'")
    _require_ar(_tools())
    payload = {"op": "ar_create", "name": req.name, "description": req.description}
    return _submit(request, role, gate.ACT_REGISTER, f"ar-policy:{req.name}", commands.revision_of(payload), key, payload,
                   label=f"Create Automated Reasoning policy {req.name}", justification="Create an Automated Reasoning policy",
                   extra={"op": "ar_create"})


@router.post("/automated-reasoning/builds")
def start_automated_reasoning_build(
    req: ArBuildRequest, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Start an INGEST_CONTENT build workflow from a text document. Gated.

    The policy must be one this control plane created (tags `managed-by`, `ck:owner`,
    `ck:purpose`) in this account and governed region; any other ARN is refused (403) before
    an intent exists and again before the write.

    The document is write-only input: the approval records its SHA-256 and name, not its
    text. After approval the requester resubmits the same request with the same
    Idempotency-Key and the run proceeds only if the text hashes to what was approved."""
    key = _idem(idempotency_key)
    if not _AR_ARN.match(req.policy_arn):
        raise HTTPException(status_code=400, detail="policy_arn is not an Automated Reasoning policy ARN")
    raw = req.document_text.encode()
    if len(raw) > _AR_DOC_MAX:
        raise HTTPException(status_code=400, detail=f"document_text is larger than {_AR_DOC_MAX} bytes")
    tools = _tools()
    _require_ar(tools, ownership=True)
    _verify_policy(tools, req.policy_arn)
    sha = hashlib.sha256(raw).hexdigest()
    payload = {"op": "ar_build", "policy_arn": req.policy_arn, "document_sha256": sha,
               "document_name": req.document_name, "write_only_fields": ["document_text"]}
    return _submit(request, role, gate.ACT_UPDATE, req.policy_arn,
                   commands.revision_of({k: v for k, v in payload.items() if k != "write_only_fields"}), key, payload,
                   label=f"Build Automated Reasoning policy from {req.document_name}",
                   justification="Start an Automated Reasoning ingest build",
                   transient={"document_text": req.document_text}, extra={"op": "ar_build", "document_sha256": sha})


@router.get("/automated-reasoning/builds/{build_id}")
def get_automated_reasoning_build(build_id: str, policy_arn: str = Query(...), _=Depends(require_role(Role.VIEWER))):
    """Status of a build workflow exactly as AWS reports it."""
    if not _AR_ARN.match(policy_arn) or not _AR_BUILD_ID.match(build_id):
        raise HTTPException(status_code=400, detail="policy_arn or build id is malformed")
    try:
        return _tools().ar_build_status(policy_arn, build_id)
    except ToolError as e:
        raise _tool_http(e)


@router.post("/automated-reasoning/tests")
def start_automated_reasoning_tests(
    req: ArTestRequest, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Start an Automated Reasoning policy test workflow on a build. Gated (`guardrail:invoke`,
    test traffic).

    Starting is all this does. The job's status is read from AWS (`GET .../tests`) and nothing
    here marks it complete. The approval is bound to the build workflow's CURRENT status as AWS
    reports it. 409 `capability_blocked` before any approval when the installed SDK, region or
    permission cannot run it."""
    key = _idem(idempotency_key)
    if not _AR_ARN.match(req.policy_arn) or not _AR_BUILD_ID.match(req.build_workflow_id):
        raise HTTPException(status_code=400, detail="policy_arn or build_workflow_id is malformed")
    if req.test_case_id and not _AR_TEST_CASE_ID.match(req.test_case_id):
        raise HTTPException(status_code=400, detail="test_case_id is malformed")
    tools = _tools()
    _require_ar(tools, tests=True, ownership=True)
    _verify_policy(tools, req.policy_arn)
    try:
        status = str(tools.ar_build_raw(req.policy_arn, req.build_workflow_id).get("status"))
    except ToolError as e:
        raise _tool_http(e)
    except Exception:  # noqa: BLE001 - cannot bind an approval to a state we could not read
        raise HTTPException(status_code=503, detail={"code": "build_unreadable", "message": "the build workflow could not be read from AWS"})
    payload = {"op": "ar_test", "policy_arn": req.policy_arn, "build_workflow_id": req.build_workflow_id,
               "test_case_id": req.test_case_id, "build_status": status}
    return _submit(request, role, gate.ACT_INVOKE, req.policy_arn,
                   gate.revision_ar_test(req.policy_arn, req.build_workflow_id, status, req.test_case_id), key, payload,
                   label="Run Automated Reasoning policy tests", justification="Start an Automated Reasoning test workflow",
                   is_test=True, extra={"op": "ar_test", "build_workflow_id": req.build_workflow_id, "build_status": status})


@router.get("/automated-reasoning/tests")
def get_automated_reasoning_test_results(policy_arn: str = Query(...), build_workflow_id: str = Query(...),
                                         _=Depends(require_role(Role.VIEWER))):
    """Per-test-case status and result exactly as AWS reports them for a build."""
    if not _AR_ARN.match(policy_arn) or not _AR_BUILD_ID.match(build_workflow_id):
        raise HTTPException(status_code=400, detail="policy_arn or build_workflow_id is malformed")
    try:
        return _mask_tree(_tools().ar_test_results(policy_arn, build_workflow_id))
    except ToolError as e:
        raise _tool_http(e)


# --- topic / grounding tests ---

class EvalCase(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    text: str = Field(..., min_length=1, max_length=5000, description="topics: the user input. grounding: the response to check")
    source: Optional[str] = Field(default=None, max_length=5000, description="grounding: the reference the response must be grounded in")
    query: Optional[str] = Field(default=None, max_length=1000, description="grounding: the user question")
    expected: Optional[Literal["blocked", "allowed"]] = None


class EvalTarget(BaseModel):
    template_id: str
    version: str


class EvalLabels(BaseModel):
    origin: str
    dataset_id: str = Field(..., min_length=1, max_length=128)
    dataset_version: str = Field(..., min_length=1, max_length=64)


class EvalRequest(BaseModel):
    kind: Literal["topics", "grounding"]
    target: Optional[EvalTarget] = None
    draft: Optional[GuardrailTemplateCreate] = None
    cases: List[EvalCase] = Field(..., min_length=1, max_length=MAX_CASES)
    labels: Optional[EvalLabels] = None


_LABEL_ORIGINS = {"human_annotated", "dataset"}


@router.post("/tools/evaluate-cases")
def evaluate_guardrail_cases(
    req: EvalRequest, request: Request,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    role=Depends(require_role(Role.OPERATOR)),
):
    """Run cases through Bedrock ApplyGuardrail. This is paid TEST traffic: every audit event
    says `is_test: true`.

    * `target` (a saved version): OPERATOR, strict audit before the first call. Creates no
      AWS resource.
    * `draft` (unsaved): creates a TEMPORARY Bedrock guardrail, so it goes through the
      approval gate as `guardrail:invoke` BEFORE any ledger row or AWS write. The cases and
      the draft are write-only: the approval keeps their digests and counts, and after
      approval the requester resubmits the same body with the same Idempotency-Key.

    Precision and recall are returned ONLY when every case is labeled and `labels` names a
    declared human-annotated or stored dataset. They are relative to the dataset the
    requester DECLARED (`labels.verified` is false): this control plane does not verify
    labels. A model judge is not ground truth and is refused."""
    if (req.target is None) == (req.draft is None):
        raise HTTPException(status_code=400, detail="send exactly one of target (a saved guardrail) or draft")
    if req.labels and req.labels.origin not in _LABEL_ORIGINS:
        raise HTTPException(status_code=400, detail=f"labels.origin must be one of {sorted(_LABEL_ORIGINS)}; a model judge is not ground truth")
    if len({c.id for c in req.cases}) != len(req.cases):
        raise HTTPException(status_code=400, detail="case ids must be unique")
    if req.kind == "grounding":
        bad = [c.id for c in req.cases if not (c.source and c.query)]
        if bad:
            raise HTTPException(status_code=400, detail=f"grounding cases need source and query: {', '.join(bad[:5])}")
    labels = req.labels.model_dump() if req.labels else None
    cases = [c.model_dump(exclude_none=True) for c in req.cases]
    if req.draft is not None:
        return _gated_draft_test(req, request, role, idempotency_key, cases, labels)
    return _saved_test(req, request, role, cases, labels)


def _saved_test(req: EvalRequest, request: Request, role, cases: List[Dict[str, Any]], labels: Optional[Dict[str, Any]]):
    tools = _tools()
    try:
        tools.check_version(req.target.version)
    except ToolError as e:
        raise _tool_http(e)
    actor = _actor(request, role)
    template = _tracked(get_service(), req.target.template_id)
    import uuid

    run_id = f"evalrun-{uuid.uuid4().hex[:16]}"
    target = f"{template.guardrail_id}:{req.target.version}"
    info = {"kind": req.kind, "cases": len(cases), "labels_origin": (labels or {}).get("origin")}
    _audit_503(audit.REQUESTED, actor, run_id, gate.ACT_INVOKE, target, is_test=True, details=info)
    try:
        out = tools.evaluate(kind=req.kind, cases=cases, labels=labels,
                             saved={"guardrail_id": template.guardrail_id, "version": req.target.version}, draft=None,
                             actor=actor.principal)
    except ToolError as e:
        _audit_done(audit.FAILED, actor, run_id, gate.ACT_INVOKE, target, is_test=True, details={"code": e.code})
        raise _tool_http(e)
    s = out["summary"]
    out["is_test"] = True
    out["audit"] = _audit_done(audit.SUCCEEDED, actor, run_id, gate.ACT_INVOKE, target, is_test=True,
                               details={**info, "intervened": s["blocked"], "not_intervened": s["allowed"], "not_evaluated": s["error"]})
    return out


def _gated_draft_test(req: EvalRequest, request: Request, role, idempotency_key: Optional[str],
                      cases: List[Dict[str, Any]], labels: Optional[Dict[str, Any]]):
    key = _idem(idempotency_key)
    _validate_draft_for(req.draft, req.kind)
    draft_in = req.draft.model_dump(mode="json")
    d_digest, c_digest = gate.digest(draft_in), gate.digest(cases)
    meta = {"origin": labels["origin"], "dataset_id": labels["dataset_id"], "dataset_version": labels["dataset_version"]} if labels else None
    payload = {"op": "draft_test", "kind": req.kind, "draft_digest": d_digest, "cases_digest": c_digest, "n_cases": len(cases),
               "labels": meta, "draft_summary": {"topics": [t.name for t in req.draft.denied_topics],
                                                 "grounding": bool(req.draft.contextual_grounding and req.draft.contextual_grounding.enabled)},
               "write_only_fields": ["draft", "cases"]}
    return _submit(request, role, gate.ACT_INVOKE, f"draft-test:{d_digest[:16]}",
                   gate.revision_draft_test(req.kind, d_digest, c_digest, meta), key, payload,
                   label=f"Test an unsaved guardrail draft ({len(cases)} cases)",
                   justification="Create a temporary guardrail and send test cases through it",
                   is_test=True, transient={"draft": draft_in, "cases": cases},
                   extra={"op": "draft_test", "kind": req.kind, "cases": len(cases), "draft_digest": d_digest, "cases_digest": c_digest})


def _validate_draft_for(draft: GuardrailTemplateCreate, kind: str) -> None:
    if kind == "topics" and not draft.denied_topics:
        raise HTTPException(status_code=400, detail="a topics test needs at least one denied topic in the draft")
    if kind == "grounding" and not (draft.contextual_grounding and draft.contextual_grounding.enabled):
        raise HTTPException(status_code=400, detail="a grounding test needs contextual grounding enabled in the draft")
    for t in draft.denied_topics:
        if not (t.definition and t.definition.strip()):
            raise HTTPException(status_code=400, detail=f"Denied topic '{t.name}' needs a definition")


@router.post("/temp-drafts/reconcile")
def reconcile_temp_drafts(request: Request, role=Depends(require_role(Role.OPERATOR))):
    """Delete temporary test guardrails left behind (failed delete, TTL passed, unknown create).

    Idempotent. Deletes only guardrails recorded in the ledger or named `ck-tmp-*`, and
    confirms each deletion by reading the guardrail back. A strict audit event is written
    BEFORE any delete (unavailable -> 503, nothing deleted) and a terminal one after."""
    actor = _actor(request, role)
    import uuid

    run_id = f"reconcile-{uuid.uuid4().hex[:16]}"
    _audit_503(audit.REQUESTED, actor, run_id, "guardrail:reconcile", "temp-drafts", is_test=True)
    try:
        out = _tools().reconcile_temp_drafts()
    except Exception as e:  # noqa: BLE001
        _audit_done(audit.UNKNOWN, actor, run_id, "guardrail:reconcile", "temp-drafts", is_test=True, details={"code": type(e).__name__})
        raise HTTPException(status_code=502, detail={"code": "reconcile_failed",
                                                     "message": "Cleanup stopped early; run it again. Nothing is assumed deleted."})
    out["audit"] = _audit_done(audit.SUCCEEDED, actor, run_id, "guardrail:reconcile", "temp-drafts", is_test=True,
                               details={k: out[k] for k in ("examined", "deleted", "absent", "failed")})
    return out
