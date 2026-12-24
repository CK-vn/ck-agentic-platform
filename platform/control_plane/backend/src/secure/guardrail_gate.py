"""Approval-gated execution of guardrail authoring commands (Secure T08).

Actions (`<kind>:<verb>`; an unmatched action is fail-closed `require_approval`/ADMIN in
`approval_policy_engine.evaluate`, so none needs a seeded policy):

* `guardrail:register` import_create (a new guardrail) | ar_create (an Automated Reasoning policy)
* `guardrail:update`   import_replace (overwrite a DRAFT) | ar_build (ingest a document)
* `guardrail:invoke`   draft_test (create a TEMPORARY guardrail and send cases through it) |
                       ar_test (start an Automated Reasoning policy test workflow)

Flow, mirroring `registry_gate`: route validates read-only, `prepare_command` persists the
intent (metadata only), a strict durable audit `requested` event is written (or the intent is
withdrawn), and only after approval does `commands.dispatch` claim the single-use lease and
call an executor here. Every executor writes a strict `started` audit event BEFORE its first
AWS write: audit unavailable is a definite failure with nothing written.

WRITE-ONLY INPUTS. The text a test sends through a guardrail (cases) and the draft under test
are never stored in the approval row, the revision or the audit trail. The row carries
digests, counts and names; the requester resubmits the same request with the same
Idempotency-Key after approval (`lease.transient`), and the run proceeds only if the
resubmitted inputs hash to what was approved.

Executor outcomes (see `secure.commands`): `DefinitiveFailure` only when nothing changed in
AWS. Anything else is recorded `unknown` and reconciled, never re-run.
"""

from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Callable, Dict, Optional

from . import commands, guardrail_audit as audit

logger = logging.getLogger(__name__)

ACT_REGISTER = "guardrail:register"
ACT_UPDATE = "guardrail:update"
ACT_INVOKE = "guardrail:invoke"


class GuardrailCommandUnknown(Exception):
    """AWS may have been changed and the outcome cannot be told. `dispatch` records `unknown`."""

    def __init__(self, code: str, result: Optional[Dict[str, Any]] = None):
        super().__init__(code)
        self.code = code
        self.result = result or {}


def _default_tools():
    from api.routes import guardrails as route  # late: the route module imports this one
    from services.guardrail_tools_service import GuardrailToolsService

    return GuardrailToolsService(route.get_service())


#: Replaceable in tests. Production builds the service from the route's cached GuardrailService.
tools_provider: Callable[[], Any] = _default_tools


def digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


# --------------------------------------------------------------------------- audit helpers


def started(lease: "commands.ExecutionLease", is_test: bool, details: Optional[Dict[str, Any]] = None) -> None:
    """Strict audit BEFORE the first AWS write. Unavailable -> definite failure, nothing written."""
    try:
        audit.record(audit.STARTED, actor=lease.requested_by, intent_id=lease.intent_id, action=lease.action,
                     target=lease.target, is_test=is_test, details={"revision": lease.revision, **(details or {})})
    except audit.AuditUnavailable as exc:
        raise commands.DefinitiveFailure("audit_unavailable", {"code": "audit_unavailable", "reason": exc.code, "written": ""}, 503) from None


def finished(event: str, lease: "commands.ExecutionLease", is_test: bool, details: Dict[str, Any]) -> str:
    """Terminal event after the outcome is known. A failure here cannot undo the write, so it
    is reported as `audit=incomplete` (kept in the intent's result for reconciliation)."""
    try:
        audit.record(event, actor=lease.requested_by, intent_id=lease.intent_id, action=lease.action,
                     target=lease.target, is_test=is_test, details=details)
        return "recorded"
    except audit.AuditUnavailable:
        logger.error("terminal audit event %s for %s was not durable", event, lease.intent_id)
        return "incomplete"


def _flat(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in d.items() if isinstance(v, (str, int, float, bool)) or v is None}


def run(lease: "commands.ExecutionLease", *, is_test: bool, details: Dict[str, Any],
        work: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """started -> work -> terminal audit, with the executor-outcome contract applied."""
    started(lease, is_test, details)
    try:
        result = work()
    except commands.DefinitiveFailure as exc:
        exc.result = {**exc.result, "written": exc.result.get("written", ""),
                      "audit": finished(audit.FAILED, lease, is_test, {"outcome": "no_write", **_flat(exc.result)})}
        raise
    except GuardrailCommandUnknown as exc:
        exc.result = {**exc.result, "audit": finished(audit.UNKNOWN, lease, is_test, {"outcome": "unknown", **_flat(exc.result)})}
        raise
    except Exception as exc:  # noqa: BLE001 - AWS may have changed; never re-run
        flat = {**_flat(getattr(exc, "result", {}) or {}), "code": f"outcome_unknown_{type(exc).__name__}"[:80]}
        flat["audit"] = finished(audit.UNKNOWN, lease, is_test, {"outcome": "unknown", **flat})
        raise GuardrailCommandUnknown(flat["code"], flat) from None
    public = {k: v for k, v in result.items() if not k.startswith("_")}
    result["audit"] = finished(audit.SUCCEEDED, lease, is_test, {"outcome": "applied", **_flat(public)})
    return result


# --------------------------------------------------------------------------- revisions


def _live_draft_digest(payload: Dict[str, Any]) -> str:
    return tools_provider().live_draft_digest(payload["guardrail_id"])


def revision_import_create(config_digest: str) -> str:
    return commands.revision_of({"op": "import_create", "config_digest": config_digest})


def revision_import_replace(guardrail_id: str, draft_digest: str, config_digest: str) -> str:
    return commands.revision_of({"op": "import_replace", "guardrail_id": guardrail_id,
                                 "draft_digest": draft_digest, "config_digest": config_digest})


def revision_ar_test(policy_arn: str, build_id: str, build_status: str, test_case_id: Optional[str]) -> str:
    return commands.revision_of({"op": "ar_test", "policy_arn": policy_arn, "build_workflow_id": build_id,
                                 "build_status": build_status, "test_case_id": test_case_id})


def revision_draft_test(kind: str, draft_digest: str, cases_digest: str, labels: Optional[Dict[str, Any]]) -> str:
    return commands.revision_of({"op": "draft_test", "kind": kind, "draft_digest": draft_digest,
                                 "cases_digest": cases_digest, "labels": labels})


_LEGACY_OPS = ("legacy_create", "legacy_update", "legacy_publish")  # secure.guardrails (T07 legacy CRUD gate)


def _revision_register(payload: Dict[str, Any]) -> str:
    if payload.get("op") in _LEGACY_OPS:
        from . import guardrails

        return guardrails.legacy_revision(payload)
    if payload.get("op") == "import_create":
        return revision_import_create(payload["config_digest"])
    if payload.get("op") == "ar_create":
        return commands.revision_of({"op": "ar_create", "name": payload["name"], "description": payload.get("description")})
    raise commands.InvalidRequest("unknown guardrail registration operation")


def _revision_update(payload: Dict[str, Any]) -> str:
    if payload.get("op") in _LEGACY_OPS:
        from . import guardrails

        return guardrails.legacy_revision(payload)
    if payload.get("op") == "import_replace":
        return revision_import_replace(payload["guardrail_id"], _live_draft_digest(payload), payload["config_digest"])
    if payload.get("op") == "ar_build":
        return commands.revision_of({k: v for k, v in payload.items() if k != "write_only_fields"})
    raise commands.InvalidRequest("unknown guardrail update operation")


def _revision_invoke(payload: Dict[str, Any]) -> str:
    if payload.get("op") == "validation_run":  # durable validation/evaluation jobs (secure.jobs, T09)
        from . import jobs

        return jobs.admission_revision(payload)
    if payload.get("op") == "draft_test":
        return revision_draft_test(payload["kind"], payload["draft_digest"], payload["cases_digest"], payload.get("labels"))
    if payload.get("op") == "ar_test":
        live = tools_provider().ar_build_raw(payload["policy_arn"], payload["build_workflow_id"]).get("status")
        return revision_ar_test(payload["policy_arn"], payload["build_workflow_id"], str(live), payload.get("test_case_id"))
    raise commands.InvalidRequest("unknown guardrail invoke operation")


# --------------------------------------------------------------------------- executors


def _check_config_digest(payload: Dict[str, Any]) -> None:
    from . import guardrail_tools as gt

    if gt.config_digest(payload["config"]) != payload["config_digest"]:
        raise commands.DefinitiveFailure("stored configuration does not match its digest, nothing written", {"code": "digest_mismatch"}, 409)


def _execute_register(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    if lease.payload.get("op") in _LEGACY_OPS:
        from . import guardrails

        return guardrails._execute_legacy(lease)
    p, tools = lease.payload, tools_provider()
    if p.get("op") == "import_create":
        _check_config_digest(p)
        return run(lease, is_test=False, details={"op": "import_create", "config_digest": p["config_digest"]},
                   work=lambda: tools.execute_import_create(p, lease.intent_id, lease.requested_by))
    return run(lease, is_test=False, details={"op": "ar_create"}, work=lambda: tools.execute_ar_create(p, lease.intent_id, lease.requested_by))


def _execute_update(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    if lease.payload.get("op") in _LEGACY_OPS:
        from . import guardrails

        return guardrails._execute_legacy(lease)
    p, tools = lease.payload, tools_provider()
    if p.get("op") == "import_replace":
        _check_config_digest(p)
        return run(lease, is_test=False, details={"op": "import_replace", "guardrail_id": p["guardrail_id"], "config_digest": p["config_digest"]},
                   work=lambda: tools.execute_import_replace(p, lease.intent_id))
    return run(lease, is_test=False, details={"op": "ar_build", "document_sha256": p["document_sha256"]},
               work=lambda: tools.execute_ar_build(p, lease.intent_id, lease.transient["document_text"]))


def _execute_invoke(lease: "commands.ExecutionLease") -> Dict[str, Any]:
    if lease.payload.get("op") == "validation_run":
        from . import jobs

        return jobs.execute_admission(lease)
    p, tools = lease.payload, tools_provider()
    if p.get("op") == "ar_test":
        return run(lease, is_test=True, details={"op": "ar_test", "policy_arn_digest": digest(p["policy_arn"])[:16],
                                                 "build_workflow_id": p["build_workflow_id"]},
                   work=lambda: tools.execute_ar_test(p, lease.intent_id))
    return _execute_draft_test(lease, p, tools)


def _execute_draft_test(lease: "commands.ExecutionLease", p: Dict[str, Any], tools: Any) -> Dict[str, Any]:
    from pydantic import ValidationError

    from models.guardrail import GuardrailTemplateCreate
    from services.guardrail_tools_service import ToolError

    draft_in, cases = lease.transient.get("draft"), lease.transient.get("cases")
    # Checked BEFORE any audit or AWS write: the resubmitted inputs must be the approved ones.
    if digest(draft_in) != p["draft_digest"] or digest(cases) != p["cases_digest"]:
        raise commands.DefinitiveFailure("the resubmitted draft or cases differ from the approved ones, nothing sent",
                                         {"code": "inputs_changed", "written": ""}, 409)
    try:
        draft = GuardrailTemplateCreate(**draft_in)
    except ValidationError:
        raise commands.DefinitiveFailure("the draft is not a valid guardrail definition", {"code": "invalid_draft", "written": ""}, 400) from None

    def work() -> Dict[str, Any]:
        try:
            ev = tools.evaluate(kind=p["kind"], cases=cases, labels=p.get("labels"), saved=None, draft=draft,
                                actor=lease.requested_by)
        except ToolError as exc:
            result = {"code": exc.code, "cleanup": exc.ctx.get("cleanup", "unknown"), "draft_id": exc.ctx.get("draft_id", "")}
            if exc.ctx.get("definitive"):
                raise commands.DefinitiveFailure(exc.message, result, exc.status) from None
            raise GuardrailCommandUnknown(exc.code, result) from None
        s = ev["summary"]
        return {"code": "evaluated", "temporary": "true", "cleanup": ev["target"].get("cleanup", "done"),
                "draft_id": ev["target"].get("draft_id", ""), "cases": s["total"], "intervened": s["blocked"],
                "not_intervened": s["allowed"], "not_evaluated": s["error"], "metrics": "yes" if ev["metrics"] else "no",
                "_evaluation": ev}

    return run(lease, is_test=True, details={"op": "draft_test", "kind": p["kind"], "cases": p["n_cases"],
                                             "draft_digest": p["draft_digest"], "cases_digest": p["cases_digest"]},
               work=work)


commands.register_executor(ACT_REGISTER, _execute_register, _revision_register)
commands.register_executor(ACT_UPDATE, _execute_update, _revision_update)
commands.register_executor(ACT_INVOKE, _execute_invoke, _revision_invoke)
