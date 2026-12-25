"""Govern live signal — real Bedrock guardrail check → audit log.

This is the Govern module's first *live* signal end-to-end: it runs an actual
Amazon Bedrock guardrail evaluation (bedrock-runtime ApplyGuardrail) against a
guardrail template's real guardrail_id, and — when the guardrail intervenes —
writes a real audit event into the append-only govern audit log.

That closes the loop on real infrastructure: a real AWS safety signal produces a
real, persisted, examiner-facing audit record with decision-context ("why").

No mock fallback for the AWS call itself: the point is that it is genuinely live.
If Bedrock/credentials/guardrail are unavailable, the call raises and the route
surfaces the error honestly rather than fabricating a result.
"""

from __future__ import annotations

import logging
from typing import Optional

import boto3

from models.govern_audit import AuditCategory, AuditEventCreate, AuditSeverity
from services.govern_audit_service import GovernAuditService
from services.guardrail_service import GuardrailService
from core import aws_clients
from secure.guardrails import NUMERIC as NUMERIC_VERSION, GuardrailError, normalize, published_ready

logger = logging.getLogger(__name__)


class GuardrailNotReadyError(Exception):
    """The check cannot run, and nothing was sent to Bedrock. `code` says which reason it is and
    `status` is the HTTP status a route surfaces."""

    def __init__(self, message: str, code: str, status: int, **context) -> None:
        super().__init__(message)
        self.code, self.status, self.context = code, status, context

    def detail(self) -> dict:
        return {"code": self.code, "message": str(self), **self.context}


class GovernGuardrailCheckService:
    """Runs a real Bedrock guardrail check and records the outcome to the audit log."""

    def __init__(
        self,
        audit_service: GovernAuditService,
        guardrail_service: GuardrailService,
        region: str = "us-east-1",
    ):
        self.region = region
        self.audit = audit_service
        self.guardrails = guardrail_service
        self.runtime = aws_clients.client("bedrock-runtime", region)

    def check(
        self,
        template_id: str,
        text: str,
        source: str = "OUTPUT",
        agent: Optional[str] = None,
        actor: str = "system",
        version: Optional[str] = None,
    ) -> dict:
        """Apply one published version of the template's Bedrock guardrail to `text`; audit any
        intervention.

        `version` pins a published number the caller chose from the versions AWS lists; without it
        the version recorded on the template is used. DRAFT is refused either way.

        Returns the raw guardrail assessment plus the audit event id (if one was written). Raises
        GuardrailNotReadyError when there is nothing to check against.
        """
        template = self.guardrails.get_template(template_id)
        if template is None:
            # "has no published Bedrock guardrail_id" ASSERTS A CAUSE: that a row exists
            # and is unpublished. `get_template` also returns None when the template
            # TABLE could not be read - measured 2026-12-07, `fsi-control-plane-guardrails`
            # exists in none of the 12 probed regions - and the two are different answers.
            # `store_failure()` carries which one it was; read immediately after the call
            # it describes.
            store_error = self.guardrails.store_failure()
            if store_error:
                raise GuardrailNotReadyError(
                    f"The guardrail template store could not be read, so whether template "
                    f"'{template_id}' exists and is published is UNKNOWN - this is not a "
                    f"finding that it is unpublished. {store_error}",
                    code="template_store_unreadable", status=503,
                )
            # No row is not "unpublished": the ID is wrong, often because it is the Bedrock one.
            missing = self.guardrails.explain_missing_template(template_id)
            raise GuardrailNotReadyError(status=404, **missing)
        if not template.guardrail_id:
            raise GuardrailNotReadyError(
                f"Guardrail template '{template.name}' (template ID {template.template_id}) has no published Bedrock "
                f"guardrail: it was never created in Bedrock.",
                code="no_bedrock_guardrail", status=409,
            )

        # A published numeric version only (Secure T07): DRAFT is mutable, so a live signal
        # recorded against it could not say which policy produced it.
        if version is not None:
            if not NUMERIC_VERSION.match(version):
                raise GuardrailNotReadyError(
                    "A check needs a published version number. DRAFT can change at any time, so it is refused.",
                    code="numeric_version_required", status=409,
                )
            try:
                published_ready(self.guardrails.bedrock_client, template.guardrail_id, int(version))
            except GuardrailError as e:
                raise GuardrailNotReadyError(e.message, code=e.code, status=e.status) from None
        else:
            version = template.guardrail_version or ""
        if not NUMERIC_VERSION.match(version):
            raise GuardrailNotReadyError(
                f"Guardrail template '{template.name}' (template ID {template.template_id}) exists and uses Bedrock "
                f"guardrail {template.guardrail_id}, but no version number is recorded for it, only DRAFT. DRAFT can "
                f"change at any time, so it is not checked. Publish a version (this goes through approval) or choose "
                f"one that is already published.",
                code="numeric_version_required", status=409,
                template_id=template.template_id, guardrail_id=template.guardrail_id,
            )
        resp = self.runtime.apply_guardrail(
            guardrailIdentifier=template.guardrail_id,
            guardrailVersion=version,
            source=source,  # "INPUT" | "OUTPUT"
            content=[{"text": {"text": text}}],
        )

        action = resp.get("action", "NONE")  # GUARDRAIL_INTERVENED | NONE
        intervened = action == "GUARDRAIL_INTERVENED"
        # allowed | blocked | anonymized | error: an anonymization is not a block.
        outcome, _policies, _text, error_code = normalize(resp)
        audit_event_id: Optional[str] = None

        if intervened:
            reasons = self._summarize_assessments(resp.get("assessments", []))
            event = self.audit.append(
                AuditEventCreate(
                    category=AuditCategory.GUARDRAIL,
                    severity=self._severity_for(reasons),
                    actor=actor,
                    agent=agent,
                    summary=f"Guardrail {outcome} {source.lower()} for '{template.name}'",
                    action=outcome,
                    evidence=f"guardrail:{template.guardrail_id} v{version}",
                    decision_context=(
                        f"Bedrock ApplyGuardrail returned GUARDRAIL_INTERVENED ({outcome}"
                        f"{', ' + error_code if error_code else ''}) on a "
                        f"{source.lower()} check. Triggered policies: {reasons or 'unspecified'}. "
                        f"This is a live Bedrock safety signal recorded for accountability."
                    ),
                ),
                created_by=actor,
            )
            audit_event_id = event.id

        return {
            "action": action,
            "outcome": outcome,
            "intervened": intervened,
            "assessments": resp.get("assessments", []),
            "outputs": resp.get("outputs", []),
            "guardrail_id": template.guardrail_id,
            "guardrail_version": version,
            "audit_event_id": audit_event_id,
        }

    # --- helpers -----------------------------------------------------------

    def _summarize_assessments(self, assessments: list) -> str:
        """Flatten Bedrock's assessment blocks into a short reason string."""
        reasons: list[str] = []
        for a in assessments:
            for policy_key, label in (
                ("topicPolicy", "denied-topic"),
                ("contentPolicy", "content-filter"),
                ("wordPolicy", "word-filter"),
                ("sensitiveInformationPolicy", "sensitive-info"),
                ("contextualGroundingPolicy", "grounding"),
            ):
                if policy_key in a:
                    reasons.append(label)
        return ", ".join(sorted(set(reasons)))

    def _severity_for(self, reasons: str) -> AuditSeverity:
        # Sensitive-info / grounding failures are the highest-signal in FSI.
        if "sensitive-info" in reasons or "grounding" in reasons:
            return AuditSeverity.HIGH
        if reasons:
            return AuditSeverity.MEDIUM
        return AuditSeverity.LOW
