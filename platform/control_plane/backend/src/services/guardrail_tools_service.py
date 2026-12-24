"""Guardrail authoring tools on real resources (Secure T08).

Reads: versions, one version's snapshot, compare, export (all GetGuardrail/ListGuardrails).
Dry run: import validation (no AWS write, ever).
Writes: import create/replace, Automated Reasoning create/build. These are executed ONLY by
`secure.commands` executors after the approval gate; this module never decides to write.
Tests: ApplyGuardrail against a saved version, or against a TEMPORARY guardrail that is
created for the run, recorded in a ledger first, and always deleted.

Nothing here invents a value. A failed read is `unavailable`, a missing version is a
NotFound, a metric needs labeled ground truth, and a job's status is whatever AWS says.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from botocore.exceptions import BotoCoreError, ClientError, ParamValidationError

from core import aws_clients
from core.security_utils import mask_account_id, mask_arn_in_text
from models.guardrail import GuardrailTemplate, GuardrailTemplateCreate
from secure import contracts, guardrail_tools as gt
from secure.commands import DefinitiveFailure

logger = logging.getLogger(__name__)

SYSTEM = "aws-bedrock-guardrails"
VERSION_RE = re.compile(r"^(DRAFT|[1-9][0-9]{0,7})$")
_TOKEN_OK = re.compile(r"[^A-Za-z0-9-]")
_LEDGER = "TEMPDRAFT#"
TEMP_TTL = timedelta(minutes=30)
_READY_WAIT_S = 30.0
MAX_CASES = 25
_VERSION_PAGES = 20

#: Errors after which AWS certainly did not create/change the resource. Anything else
#: (timeouts, 5xx, dropped connections) is an AMBIGUOUS outcome and must be reconciled.
_DEFINITIVE = {
    "ValidationException", "ConflictException", "AccessDeniedException", "ResourceNotFoundException",
    "ServiceQuotaExceededException", "TooManyTagsException", "UnrecognizedClientException",
}


#: Tags the control plane puts on every Automated Reasoning policy it creates. The first
#: three are CONSTANTS, so IAM can pin them with aws:RequestTag and aws:ResourceTag; the
#: fourth records who asked (a per-request value, so IAM can only restrict the KEY set).
#: Build and test workflows run only on a policy that carries all three constants.
AR_TAGS_BASE = {
    "managed-by": "control-plane",
    "ck:owner": "secure-guardrails",
    "ck:purpose": "automated-reasoning-authoring",
}
AR_TAG_REQUESTED_BY = "ck:requested-by"
_TAG_VALUE_BAD = re.compile(r"[^a-zA-Z0-9\s._:/=+@-]")
_AR_ARN_PARTS = re.compile(
    r"^arn:(aws[a-z-]*):bedrock:([a-z0-9-]{1,20}):(\d{12}):automated-reasoning-policy/([a-z0-9]{12})(?::([1-9][0-9]{0,11}))?$"
)


def ar_create_tags(requested_by: str) -> List[Dict[str, str]]:
    """Server-derived tags for a new policy. Nothing here comes from the request body."""
    who = _TAG_VALUE_BAD.sub("_", requested_by or "unknown")[:256]
    return [{"key": k, "value": v} for k, v in AR_TAGS_BASE.items()] + [{"key": AR_TAG_REQUESTED_BY, "value": who}]


class ToolError(Exception):
    """Carries the HTTP status and a machine code a route can surface."""

    def __init__(self, status: int, code: str, message: str, **ctx: Any) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.ctx = status, code, message, ctx

    def detail(self) -> Dict[str, Any]:
        return {"code": self.code, "message": self.message, **self.ctx}


def _code(e: BaseException) -> str:
    if isinstance(e, ClientError):
        return str(e.response.get("Error", {}).get("Code") or "Unknown")
    return type(e).__name__


def reason_code(e: BaseException) -> str:
    """A short machine code safe to publish: never AWS message text, ARN or account id."""
    return ("bedrock_" + re.sub(r"[^a-z0-9]+", "_", _code(e).lower()).strip("_"))[:79]


def _iso(v: Any) -> Optional[str]:
    return v.isoformat() if hasattr(v, "isoformat") else (str(v) if v is not None else None)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def idempotency_token(seed: str, suffix: str = "") -> str:
    """AWS clientRequestToken from an intent id: [a-zA-Z0-9-], 1..256."""
    return (_TOKEN_OK.sub("-", seed) + (f"-{suffix}" if suffix else ""))[:256].strip("-") or "token"


class GuardrailToolsService:
    def __init__(self, svc) -> None:
        self.svc = svc
        self.region = svc.governed_region

    # ------------------------------------------------------------------ plumbing

    @property
    def bedrock(self):
        return self.svc.bedrock_client

    @property
    def runtime(self):
        return aws_clients.client("bedrock-runtime", self.region)

    def _meta(self) -> contracts.SourceMeta:
        return contracts.SourceMeta(system=SYSTEM, region=self.region, fetched_at=_now(), complete=True)

    def unavailable(self, e: BaseException) -> Dict[str, Any]:
        return contracts.unavailable(self._meta(), reason_code(e)).model_dump(mode="json")

    @staticmethod
    def check_version(v: str) -> str:
        if not VERSION_RE.match(v or ""):
            raise ToolError(400, "invalid_version", "version must be DRAFT or a published version number")
        return v

    # ------------------------------------------------------------------ reads

    def read_snapshot(self, guardrail_id: str, version: str) -> Dict[str, Any]:
        """One real GetGuardrail, in canonical form. ToolError(404) when AWS has no such
        version; other AWS failures propagate for the caller to classify."""
        self.check_version(version)
        try:
            current = self.bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion=version)
        except ClientError as e:
            if _code(e) == "ResourceNotFoundException":
                raise ToolError(404, "version_not_found", f"guardrail version {version} does not exist") from e
            raise
        try:
            config, carried = gt.update_params_from_get(current)
        except ValueError as e:
            raise ToolError(502, "config_not_round_trippable", str(e)) from e
        return {
            "guardrail_id": guardrail_id,
            "version": current.get("version") or version,
            "status": current.get("status"),
            "name": current.get("name"),
            "created_at": _iso(current.get("createdAt")),
            "updated_at": _iso(current.get("updatedAt")),
            "config": config,
            "digest": gt.config_digest(config),
            "optional_blocks": carried,
        }

    def snapshot_result(self, template: GuardrailTemplate, version: str) -> Dict[str, Any]:
        try:
            return contracts.live(self.read_snapshot(template.guardrail_id, version), self._meta()).model_dump(mode="json")
        except (ClientError, BotoCoreError) as e:
            return self.unavailable(e)

    def versions_result(self, template: GuardrailTemplate) -> Dict[str, Any]:
        gid = template.guardrail_id
        rows: List[Dict[str, Any]] = []
        token: Optional[str] = None
        complete = False
        try:
            for _ in range(_VERSION_PAGES):
                kw: Dict[str, Any] = {"guardrailIdentifier": gid, "maxResults": 1000}
                if token:
                    kw["nextToken"] = token
                resp = self.bedrock.list_guardrails(**kw)
                for g in resp.get("guardrails", []):
                    rows.append({
                        "version": g.get("version"), "status": g.get("status"), "name": g.get("name"),
                        "description": g.get("description") or None,
                        "created_at": _iso(g.get("createdAt")), "updated_at": _iso(g.get("updatedAt")),
                    })
                token = resp.get("nextToken")
                if not token:
                    complete = True
                    break
        except (ClientError, BotoCoreError) as e:
            return self.unavailable(e)
        rows.sort(key=lambda r: (r["version"] != "DRAFT", -int(r["version"]) if str(r["version"]).isdigit() else 0))
        events = [
            {"status": h.status, "timestamp": h.timestamp,
             "message": mask_account_id(mask_arn_in_text(h.message or "")) or None}
            for h in template.status_history
        ]
        data = {
            "guardrail_id": gid,
            "versions": rows,
            "control_plane_events": events,
            "history_note": (
                "Versions come from AWS, which records no author or reason. Events are what this "
                "control plane recorded itself; anything before it began tracking this guardrail "
                "has no recorded author."
            ),
        }
        meta = self._meta()
        if not complete:
            return contracts.partial(data, meta, "version_list_truncated").model_dump(mode="json")
        return (contracts.live(data, meta) if rows else contracts.empty(data, meta)).model_dump(mode="json")

    def compare_result(self, template: GuardrailTemplate, left: str, right: str) -> Dict[str, Any]:
        try:
            a = self.read_snapshot(template.guardrail_id, left)
            b = self.read_snapshot(template.guardrail_id, right)
        except (ClientError, BotoCoreError) as e:
            return self.unavailable(e)
        changes = gt.diff_configs(a["config"], b["config"])
        data = {"left": a, "right": b, "changes": changes, "identical": not changes}
        return contracts.live(data, self._meta()).model_dump(mode="json")

    def export(self, template: GuardrailTemplate, version: str) -> Dict[str, Any]:
        snap = self.read_snapshot(template.guardrail_id, version)
        return gt.build_export(
            snap["config"], guardrail_id=template.guardrail_id, version=snap["version"],
            region=self.region, exported_at=_now().isoformat(),
        )

    # ------------------------------------------------------------------ import

    def plan_import(self, envelope: Any, mode: str, name: Optional[str], template: Optional[GuardrailTemplate]):
        """Dry run -> (report for the client, validated config or None). Validates; for
        'replace' also reads the live DRAFT and diffs. Never writes."""
        report = gt.validate_import(envelope, mode=mode, name=name, region=self.region)
        out: Dict[str, Any] = {
            "valid": report.valid, "mode": mode, "errors": list(report.errors), "warnings": list(report.warnings),
            "preserved": report.preserved, "config_digest": report.digest, "changes": [], "target": None,
            "name": (report.config or {}).get("name"),
        }
        if mode == "replace":
            if template is None or not template.guardrail_id:
                out["valid"] = False
                out["errors"].append("target: replace needs a tracked guardrail")
                return out, None
            try:
                cur = self.read_snapshot(template.guardrail_id, "DRAFT")
            except ToolError as e:
                out["valid"], out["errors"] = False, out["errors"] + [f"target: {e.message}"]
                return out, None
            except (ClientError, BotoCoreError) as e:
                out["valid"], out["errors"] = False, out["errors"] + [f"target: could not be read ({reason_code(e)})"]
                return out, None
            out["target"] = {"template_id": template.template_id, "guardrail_id": template.guardrail_id,
                             "draft_digest": cur["digest"]}
            if report.config is not None:
                out["changes"] = gt.diff_configs(cur["config"], report.config)
        return out, (report.config if out["valid"] else None)

    # -- executors (called by secure.commands.dispatch only)

    def execute_import_create(self, payload: Dict[str, Any], intent_id: str, created_by: str) -> Dict[str, Any]:
        config = dict(payload["config"])
        errs = gt.validate_config(config)
        if errs:
            raise DefinitiveFailure("configuration is no longer valid: " + "; ".join(errs[:3]), status_code=400)
        config["clientRequestToken"] = idempotency_token(intent_id)
        try:
            resp = self.bedrock.create_guardrail(**config)
        except ParamValidationError as e:
            raise DefinitiveFailure(f"request rejected before sending: {e}", status_code=400)
        except ClientError as e:
            if _code(e) in _DEFINITIVE:
                raise DefinitiveFailure(f"AWS refused the create ({_code(e)})", status_code=409 if _code(e) == "ConflictException" else 502)
            raise
        gid = resp["guardrailId"]
        result: Dict[str, Any] = {"guardrail_id": gid, "version": resp.get("version", "DRAFT"), "tracked": "false"}
        try:
            details = self.bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="DRAFT")
            t = GuardrailTemplate(name=config["name"], guardrail_id=gid, guardrail_arn=resp.get("guardrailArn"),
                                  guardrail_version="DRAFT", created_by=created_by)
            self.svc.refresh_template(t, details, "Imported through the control plane")
            result.update(template_id=t.template_id, tracked="true")
        except Exception as e:  # noqa: BLE001 - the guardrail EXISTS; discovery will track it
            logger.error("imported guardrail %s created but not tracked: %s", gid, type(e).__name__)
        return result

    def execute_import_replace(self, payload: Dict[str, Any], intent_id: str) -> Dict[str, Any]:
        gid, tid = payload["guardrail_id"], payload["template_id"]
        config = dict(payload["config"])
        errs = gt.validate_config(config)
        if errs:
            raise DefinitiveFailure("configuration is no longer valid: " + "; ".join(errs[:3]), status_code=400)
        try:
            cur = self.read_snapshot(gid, "DRAFT")
        except (ToolError, ClientError, BotoCoreError) as e:
            raise DefinitiveFailure(f"current DRAFT could not be read, nothing written ({type(e).__name__})", status_code=502)
        if cur["digest"] != payload["expected_draft_digest"]:
            raise DefinitiveFailure("the DRAFT changed after approval, nothing written", status_code=409)
        snap_version: Optional[str] = None
        try:
            snap = self.bedrock.create_guardrail_version(
                guardrailIdentifier=gid,
                description=f"Snapshot before import ({intent_id[:24]})"[:200],
                clientRequestToken=idempotency_token(intent_id, "snap"),
            )
            snap_version = snap.get("version")
            self.bedrock.update_guardrail(guardrailIdentifier=gid, **config)
        except ParamValidationError as e:
            raise DefinitiveFailure(f"request rejected before sending: {e}", {"previous_snapshot_version": snap_version}, 400)
        except ClientError as e:
            if _code(e) in _DEFINITIVE:
                raise DefinitiveFailure(f"AWS refused the update ({_code(e)})", {"previous_snapshot_version": snap_version}, 502)
            e.result = {"previous_snapshot_version": snap_version}  # type: ignore[attr-defined]
            raise
        result: Dict[str, Any] = {"guardrail_id": gid, "template_id": tid, "version": "DRAFT",
                                  "previous_snapshot_version": snap_version, "config_digest": gt.config_digest(config)}
        try:
            template = self.svc.get_template(tid)
            if template:
                details = self.bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="DRAFT")
                self.svc.refresh_template(template, details, "Replaced by import")
        except Exception as e:  # noqa: BLE001 - AWS is updated; the row can be re-synced
            logger.error("import replaced %s but the template row was not refreshed: %s", gid, type(e).__name__)
            result["template_refreshed"] = "false"
        return result

    def live_draft_digest(self, guardrail_id: str) -> str:
        return self.read_snapshot(guardrail_id, "DRAFT")["digest"]

    # ------------------------------------------------------------------ topics / grounding tests

    def _apply(self, gid: str, version: str, kind: str, case: Dict[str, Any]) -> Dict[str, Any]:
        if kind == "grounding":
            source, content = "OUTPUT", [
                {"text": {"text": case["source"], "qualifiers": ["grounding_source"]}},
                {"text": {"text": case["query"], "qualifiers": ["query"]}},
                {"text": {"text": case["text"], "qualifiers": ["guard_content"]}},
            ]
        else:
            source, content = "INPUT", [{"text": {"text": case["text"]}}]
        try:
            resp = self.runtime.apply_guardrail(
                guardrailIdentifier=gid, guardrailVersion=version, source=source, content=content
            )
        except (ClientError, BotoCoreError) as e:
            return {"id": case["id"], "action": "error", "error": reason_code(e)}
        blocked = resp.get("action") == "GUARDRAIL_INTERVENED"
        detail: Dict[str, Any] = {}
        for a in resp.get("assessments") or []:
            topics = [t["name"] for t in (a.get("topicPolicy") or {}).get("topics", []) if t.get("action") == "BLOCKED"]
            if topics:
                detail.setdefault("topics", []).extend(topics)
            ground = [{"type": f.get("type"), "score": f.get("score"), "threshold": f.get("threshold"),
                       "action": f.get("action")} for f in (a.get("contextualGroundingPolicy") or {}).get("filters", [])]
            if ground:
                detail.setdefault("grounding", []).extend(ground)
        return {"id": case["id"], "action": "blocked" if blocked else "allowed", "detail": detail}

    @staticmethod
    def score(cases: List[Dict[str, Any]], results: List[Dict[str, Any]], labels: Optional[Dict[str, Any]]):
        """(metrics | None, reason | None). Positive class = blocked. Needs a declared
        labeled dataset: every case labeled, labels carry provenance, no case errored.
        The provenance is DECLARED by the requester and not verified here."""
        expected = [c.get("expected") for c in cases]
        if not any(expected):
            return None, "no_labels"
        if not labels:
            return None, "labels_without_provenance"
        if not all(expected):
            return None, "incomplete_labels"
        if any(r["action"] == "error" for r in results):
            return None, "case_errors"
        tp = fp = tn = fn = 0
        for c, r in zip(cases, results):
            actual, want = r["action"] == "blocked", c["expected"] == "blocked"
            tp += actual and want
            fp += actual and not want
            fn += (not actual) and want
            tn += (not actual) and not want
        return {
            "labeled_cases": len(cases), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "precision": (tp / (tp + fp)) if (tp + fp) else None,
            "recall": (tp / (tp + fn)) if (tp + fn) else None,
            # What the REQUESTER declared. This control plane did not check the labels, so
            # the rates are relative to that declared dataset, not to verified human truth.
            "labels": {**labels, "declared_by_requester": True, "verified": False},
        }, None

    def evaluate(self, *, kind: str, cases: List[Dict[str, Any]], labels: Optional[Dict[str, Any]],
                 saved: Optional[Dict[str, Any]], draft: Optional[GuardrailTemplateCreate], actor: str) -> Dict[str, Any]:
        if saved is not None:
            gid, version, target = saved["guardrail_id"], saved["version"], {"temporary": False}
            results = [self._apply(gid, version, kind, c) for c in cases]
            target.update(guardrail_id=gid, version=version)
        else:
            gid = None
            ledger = self._ledger_create(actor)
            target = {"temporary": True, "version": "DRAFT", "draft_id": ledger["draft_id"], "cleanup": "done"}
            try:
                gid = self._create_temp(ledger, draft)
                results = [self._apply(gid, "DRAFT", kind, c) for c in cases]
            except ToolError as e:
                clean = self._cleanup(ledger, gid)
                # definitive: nothing is left in AWS (never created, or created and confirmed deleted)
                e.ctx.update(cleanup="done" if clean else "pending", definitive=bool(clean), draft_id=ledger["draft_id"])
                raise
            except BaseException:
                self._cleanup(ledger, gid)
                raise
            if not self._cleanup(ledger, gid):
                target["cleanup"] = "pending"
        metrics, why = self.score(cases, results, labels)
        summary = {k: sum(1 for r in results if r["action"] == k) for k in ("blocked", "allowed", "error")}
        summary["total"] = len(results)
        for c, r in zip(cases, results):
            if c.get("expected"):
                r["expected"] = c["expected"]
        return {"kind": kind, "target": target, "results": results, "summary": summary,
                "metrics": metrics, "metrics_reason": why,
                "evaluated_at": _now().isoformat(),
                "note": "Run through Bedrock ApplyGuardrail on the guardrail above. Metrics exist only for a labeled dataset."}

    # ------------------------------------------------------------------ temporary drafts

    def _ledger_put(self, row: Dict[str, Any]) -> None:
        row["updated_at"] = _now().isoformat()
        self.svc.table.put_item(Item=row)

    def _ledger_create(self, actor: str) -> Dict[str, Any]:
        draft_id = uuid.uuid4().hex[:12]
        now = _now()
        row = {"pk": f"{_LEDGER}{draft_id}", "sk": "META", "draft_id": draft_id, "state": "creating",
               "name": f"ck-tmp-{draft_id}", "created_by": actor, "created_at": now.isoformat(),
               "expires_at": (now + TEMP_TTL).isoformat()}
        self._ledger_put(row)  # BEFORE the AWS call: a crash after create_guardrail leaves a trail
        return row

    def _create_temp(self, ledger: Dict[str, Any], draft: GuardrailTemplateCreate) -> str:
        t = GuardrailTemplate(name=ledger["name"], description="Temporary guardrail for an unsaved test run",
                              **draft.model_dump(exclude={"name", "description"}))
        params = self.svc._build_bedrock_params(t)
        params["name"] = ledger["name"]
        params["clientRequestToken"] = ledger["draft_id"]
        try:
            resp = self.bedrock.create_guardrail(**params)
        except (ClientError, BotoCoreError) as e:
            if isinstance(e, ParamValidationError) or _code(e) in _DEFINITIVE:
                ledger["state"] = "deleted"
                ledger["note"] = f"create refused ({_code(e)}); nothing exists"
                self._ledger_put(ledger)
            raise ToolError(502, "temp_draft_create_failed", f"could not create the temporary guardrail ({reason_code(e)})") from e
        gid = resp["guardrailId"]
        ledger.update(guardrail_id=gid, state="ready")
        self._ledger_put(ledger)
        deadline = time.monotonic() + _READY_WAIT_S
        while True:
            status = self.bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="DRAFT").get("status")
            if status == "READY":
                return gid
            if status == "FAILED" or time.monotonic() > deadline:
                raise ToolError(502, "temp_draft_not_ready", f"the temporary guardrail did not become READY ({status})")
            time.sleep(1.0)

    def _cleanup(self, ledger: Dict[str, Any], gid: Optional[str]) -> bool:
        """Delete the temporary guardrail and READ BACK that it is gone.

        True only when GetGuardrail then answers ResourceNotFound (or the create never
        happened). The ledger moves to `deleting` BEFORE the delete call, so a crash between
        the call and the bookkeeping leaves a row reconcile resumes. A delete that returns
        but whose guardrail is still readable is `delete_unconfirmed`, never `deleted`."""
        gid = gid or ledger.get("guardrail_id")
        if not gid:
            return ledger.get("state") == "deleted"  # unknown create outcome stays for reconcile
        ledger.update(state="deleting")
        self._ledger_put(ledger)
        try:
            try:
                self.bedrock.delete_guardrail(guardrailIdentifier=gid)
            except ClientError as e:
                if _code(e) != "ResourceNotFoundException":
                    raise
            try:
                self.bedrock.get_guardrail(guardrailIdentifier=gid, guardrailVersion="DRAFT")
            except ClientError as e:
                if _code(e) != "ResourceNotFoundException":
                    raise
            else:
                ledger.update(state="delete_unconfirmed", last_error="still_readable_after_delete")
                self._ledger_put(ledger)
                return False
        except (ClientError, BotoCoreError) as e:
            ledger.update(state="delete_failed", last_error=reason_code(e))
            self._ledger_put(ledger)
            return False
        ledger.update(state="deleted", deleted_at=_now().isoformat())
        self._ledger_put(ledger)
        return True

    def reconcile_temp_drafts(self) -> Dict[str, Any]:
        """Finish cleanup of temporary drafts. Idempotent and safe to run on a schedule.

        A draft is deleted when its delete previously failed, or when its TTL has passed.
        A draft whose create outcome was unknown (no guardrail id) is found by its
        reserved name. Nothing outside the `ck-tmp-` ledger is ever touched."""
        from boto3.dynamodb.conditions import Attr

        rows: List[Dict[str, Any]] = []
        kw: Dict[str, Any] = {"FilterExpression": Attr("pk").begins_with(_LEDGER)}
        for _ in range(20):
            page = self.svc.table.scan(**kw)
            rows += page.get("Items", [])
            if not page.get("LastEvaluatedKey"):
                break
            kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]
        now = _now()
        out = {"examined": 0, "deleted": 0, "absent": 0, "failed": 0, "details": []}
        for row in rows:
            state = row.get("state")
            if state in ("deleted", "absent"):
                continue
            out["examined"] += 1
            expired = _parse(row.get("expires_at")) <= now
            if state in ("ready", "creating") and not expired:
                continue  # a run may still be using it; the TTL decides
            gid = row.get("guardrail_id") or self._find_by_name(row.get("name"))
            if gid is None:
                row.update(state="absent", note="no guardrail with the reserved name exists")
                self._ledger_put(row)
                out["absent"] += 1
                out["details"].append({"draft_id": row.get("draft_id"), "outcome": "absent"})
                continue
            if gid is False:  # listing failed: cannot tell, so do not conclude
                out["failed"] += 1
                out["details"].append({"draft_id": row.get("draft_id"), "outcome": "failed", "reason": "list_failed"})
                continue
            if self._cleanup(row, gid):
                out["deleted"] += 1
                out["details"].append({"draft_id": row.get("draft_id"), "outcome": "deleted"})
            else:
                out["failed"] += 1
                out["details"].append({"draft_id": row.get("draft_id"), "outcome": "failed", "reason": row.get("last_error")})
        return out

    def _find_by_name(self, name: Optional[str]):
        """Guardrail id with exactly this reserved name; None if the listing is complete
        without it; False if the listing failed or was cut short."""
        if not name or not name.startswith("ck-tmp-"):
            return None
        token = None
        try:
            for _ in range(_VERSION_PAGES):
                kw: Dict[str, Any] = {"maxResults": 1000}
                if token:
                    kw["nextToken"] = token
                resp = self.bedrock.list_guardrails(**kw)
                for g in resp.get("guardrails", []):
                    if g.get("name") == name:
                        return g.get("id")
                token = resp.get("nextToken")
                if not token:
                    return None
        except (ClientError, BotoCoreError):
            return False
        return False

    # ------------------------------------------------------------------ Automated Reasoning

    #: SDK methods the AR test workflow needs. A pinned boto3 that lacks them is a BLOCKED
    #: capability, never a simulated job.
    _AR_TEST_OPS = ("start_automated_reasoning_policy_test_workflow", "list_automated_reasoning_policy_test_results")

    _AR_OWNERSHIP_OPS = ("get_automated_reasoning_policy", "list_tags_for_resource")

    def ar_capability(self, *, require_tests: bool = False, require_ownership: bool = False) -> Dict[str, Any]:
        """Probe ListAutomatedReasoningPolicies. One read, no write. With `require_tests`
        the installed SDK must also carry the test-workflow operations."""
        meta = self._meta()
        probe = getattr(self.bedrock, "list_automated_reasoning_policies", None)
        if probe is None:
            state, reason = contracts.CapabilityState.UNSUPPORTED, "sdk_without_automated_reasoning"
        elif (require_tests or require_ownership) and not all(hasattr(self.bedrock, op) for op in self._AR_OWNERSHIP_OPS):
            state, reason = contracts.CapabilityState.UNSUPPORTED, "sdk_without_ar_ownership_check"
        elif require_tests and not all(hasattr(self.bedrock, op) for op in self._AR_TEST_OPS):
            state, reason = contracts.CapabilityState.UNSUPPORTED, "sdk_without_ar_test_workflow"
        else:
            try:
                probe(maxResults=1)
                state, reason = contracts.CapabilityState.AVAILABLE, None
            except ClientError as e:
                c = _code(e)
                if c in ("AccessDeniedException", "AccessDenied", "UnauthorizedOperation"):
                    state, reason = contracts.CapabilityState.PERMISSION_DENIED, reason_code(e)
                elif c in ("ValidationException", "UnknownOperationException", "UnsupportedOperation"):
                    state, reason = contracts.CapabilityState.UNSUPPORTED, reason_code(e)
                else:
                    return contracts.unavailable(meta, reason_code(e)).model_dump(mode="json")
            except BotoCoreError as e:
                return contracts.unavailable(meta, reason_code(e)).model_dump(mode="json")
        cap = contracts.Capability(name="automated_reasoning", state=state, reason=reason)
        return contracts.live({"capability": cap.model_dump(mode="json"), "region": self.region}, meta).model_dump(mode="json")

    def ar_available(self, *, require_tests: bool = False, require_ownership: bool = False) -> Optional[str]:
        """None when AR can be used here, else the capability state name."""
        res = self.ar_capability(require_tests=require_tests, require_ownership=require_ownership)
        if res["state"] != "live":
            return res["source"].get("reason") or "unavailable"
        state = res["data"]["capability"]["state"]
        return None if state == "available" else state

    def execute_ar_create(self, payload: Dict[str, Any], intent_id: str, requested_by: str = "unknown") -> Dict[str, Any]:
        kw = {"name": payload["name"], "clientRequestToken": idempotency_token(intent_id),
              "tags": ar_create_tags(requested_by)}
        if payload.get("description"):
            kw["description"] = payload["description"]
        try:
            resp = self.bedrock.create_automated_reasoning_policy(**kw)
        except ParamValidationError as e:
            raise DefinitiveFailure(f"request rejected before sending: {e}", status_code=400)
        except ClientError as e:
            if _code(e) in _DEFINITIVE:
                raise DefinitiveFailure(f"AWS refused the create ({_code(e)})", status_code=502)
            raise
        return {"policy_arn": resp["policyArn"], "version": resp.get("version")}

    def _caller(self) -> "tuple[str, str]":
        """(account id, partition) of the credentials this backend runs with."""
        who = aws_clients.client("sts", self.region).get_caller_identity()
        return str(who["Account"]), str(who["Arn"]).split(":")[1]

    def verify_ar_policy(self, policy_arn: str) -> Dict[str, Any]:
        """Is this policy one the control plane created, in this account and governed region?

        Read-only (STS identity, GetAutomatedReasoningPolicy, ListTagsForResource). Run before
        every build/test, at request time AND again inside the executor, so an arbitrary ARN
        is never written to. ToolError: 400 malformed, 403 wrong account/region/partition or
        not control-plane managed, 404 no such policy, 503 could not be verified."""
        m = _AR_ARN_PARTS.match(policy_arn or "")
        if not m:
            raise ToolError(400, "policy_arn_invalid", "not an Automated Reasoning policy ARN")
        partition, region, account, pid, version = m.groups()
        if region != self.region:
            raise ToolError(403, "policy_scope_mismatch", "the policy is not in the governed region")
        try:
            caller_account, caller_partition = self._caller()
        except (ClientError, BotoCoreError, KeyError, IndexError) as e:
            raise ToolError(503, "policy_unverifiable", "the caller identity could not be established") from e
        if account != caller_account or partition != caller_partition:
            raise ToolError(403, "policy_scope_mismatch", "the policy is not in this account")
        base = f"arn:{partition}:bedrock:{region}:{account}:automated-reasoning-policy/{pid}"
        try:
            self.bedrock.get_automated_reasoning_policy(policyArn=policy_arn)
            tags = self.bedrock.list_tags_for_resource(resourceARN=base).get("tags", [])
        except ClientError as e:
            if _code(e) == "ResourceNotFoundException":
                raise ToolError(404, "policy_not_found", "no such Automated Reasoning policy") from e
            raise ToolError(503, "policy_unverifiable", f"the policy could not be verified ({reason_code(e)})") from e
        except (BotoCoreError, AttributeError) as e:
            raise ToolError(503, "policy_unverifiable", f"the policy could not be verified ({reason_code(e)})") from e
        have = {t.get("key"): t.get("value") for t in tags}
        if any(have.get(k) != v for k, v in AR_TAGS_BASE.items()):
            raise ToolError(403, "policy_not_managed",
                            "this policy was not created by the control plane for guardrail authoring")
        return {"policy_id": pid, "version": version, "requested_by": have.get(AR_TAG_REQUESTED_BY)}

    def _verified_or_refuse(self, policy_arn: str) -> None:
        """Executor-side check: a refusal is definite (nothing has been written yet)."""
        try:
            self.verify_ar_policy(policy_arn)
        except ToolError as e:
            raise DefinitiveFailure(e.message, {"code": e.code, "written": ""}, e.status) from None

    def execute_ar_build(self, payload: Dict[str, Any], intent_id: str, text: str) -> Dict[str, Any]:
        import hashlib

        self._verified_or_refuse(payload["policy_arn"])
        if hashlib.sha256(text.encode()).hexdigest() != payload["document_sha256"]:
            raise DefinitiveFailure("the resubmitted document differs from the approved one, nothing sent", status_code=409)
        try:
            resp = self.bedrock.start_automated_reasoning_policy_build_workflow(
                policyArn=payload["policy_arn"],
                buildWorkflowType="INGEST_CONTENT",
                clientRequestToken=idempotency_token(intent_id),
                sourceContent={"workflowContent": {"documents": [{
                    "document": text.encode(), "documentContentType": "txt",
                    "documentName": payload["document_name"],
                }]}},
            )
        except ParamValidationError as e:
            raise DefinitiveFailure(f"request rejected before sending: {e}", status_code=400)
        except ClientError as e:
            if _code(e) in _DEFINITIVE:
                raise DefinitiveFailure(f"AWS refused the build ({_code(e)})", status_code=502)
            raise
        return {"policy_arn": payload["policy_arn"], "build_workflow_id": resp["buildWorkflowId"]}

    def ar_build_status(self, policy_arn: str, build_id: str) -> Dict[str, Any]:
        try:
            resp = self.bedrock.get_automated_reasoning_policy_build_workflow(policyArn=policy_arn, buildWorkflowId=build_id)
        except ClientError as e:
            if _code(e) == "ResourceNotFoundException":
                raise ToolError(404, "build_not_found", "no such build workflow") from e
            return self.unavailable(e)
        except BotoCoreError as e:
            return self.unavailable(e)
        data = {"build_workflow_id": resp.get("buildWorkflowId"), "status": resp.get("status"),
                "build_workflow_type": resp.get("buildWorkflowType"), "created_at": _iso(resp.get("createdAt")),
                "updated_at": _iso(resp.get("updatedAt"))}
        return contracts.live(data, self._meta()).model_dump(mode="json")



    # ---- AR policy test workflow (adapter). One real AWS operation per method; nothing
    # here completes, scores or summarizes a job on its own. The job's identity is
    # (policy ARN, build workflow id): StartAutomatedReasoningPolicyTestWorkflow returns
    # only the policy ARN, and AWS reports progress per test case through
    # ListAutomatedReasoningPolicyTestResults.

    def ar_build_raw(self, policy_arn: str, build_id: str) -> Dict[str, Any]:
        """GetAutomatedReasoningPolicyBuildWorkflow. ToolError(404) when AWS has no such build."""
        try:
            return self.bedrock.get_automated_reasoning_policy_build_workflow(policyArn=policy_arn, buildWorkflowId=build_id)
        except ClientError as e:
            if _code(e) == "ResourceNotFoundException":
                raise ToolError(404, "build_not_found", "no such build workflow") from e
            raise

    def execute_ar_test(self, payload: Dict[str, Any], intent_id: str) -> Dict[str, Any]:
        self._verified_or_refuse(payload["policy_arn"])
        kw: Dict[str, Any] = {"policyArn": payload["policy_arn"], "buildWorkflowId": payload["build_workflow_id"],
                              "clientRequestToken": idempotency_token(intent_id)}
        if payload.get("test_case_id"):
            kw["testCaseIds"] = [payload["test_case_id"]]
        try:
            self.bedrock.start_automated_reasoning_policy_test_workflow(**kw)
        except AttributeError:
            raise DefinitiveFailure("the installed AWS SDK has no Automated Reasoning test workflow", status_code=501)
        except ParamValidationError as e:
            raise DefinitiveFailure(f"request rejected before sending: {e}", status_code=400)
        except ClientError as e:
            if _code(e) in _DEFINITIVE:
                raise DefinitiveFailure(f"AWS refused the test run ({_code(e)})", status_code=502)
            raise
        # Started, not finished: the status is read from AWS later, never assumed here.
        return {"policy_arn": payload["policy_arn"], "build_workflow_id": payload["build_workflow_id"],
                "scope": payload.get("test_case_id") or "all_test_cases", "started": "true"}

    def ar_test_results(self, policy_arn: str, build_id: str) -> Dict[str, Any]:
        """Per-test-case status exactly as AWS reports it. The guarded text of each test case
        is not returned: the ids, statuses and findings are what a reader needs."""
        rows: List[Dict[str, Any]] = []
        token: Optional[str] = None
        complete = False
        try:
            for _ in range(_VERSION_PAGES):
                kw: Dict[str, Any] = {"policyArn": policy_arn, "buildWorkflowId": build_id, "maxResults": 1000}
                if token:
                    kw["nextToken"] = token
                resp = self.bedrock.list_automated_reasoning_policy_test_results(**kw)
                for r in resp.get("testResults", []):
                    tc = r.get("testCase") or {}
                    rows.append({
                        "test_case_id": tc.get("testCaseId"), "expected": tc.get("expectedAggregatedFindingsResult"),
                        "run_status": r.get("testRunStatus"), "run_result": r.get("testRunResult"),
                        "aggregated_findings": r.get("aggregatedTestFindingsResult"), "updated_at": _iso(r.get("updatedAt")),
                    })
                token = resp.get("nextToken")
                if not token:
                    complete = True
                    break
        except ClientError as e:
            if _code(e) == "ResourceNotFoundException":
                raise ToolError(404, "build_not_found", "no such policy or build workflow") from e
            return self.unavailable(e)
        except (BotoCoreError, AttributeError) as e:
            return self.unavailable(e)
        counts: Dict[str, int] = {}
        for r in rows:
            counts[str(r["run_status"])] = counts.get(str(r["run_status"]), 0) + 1
        data = {"policy_arn": policy_arn, "build_workflow_id": build_id, "results": rows, "by_status": counts}
        meta = self._meta()
        if not complete:
            return contracts.partial(data, meta, "test_results_truncated").model_dump(mode="json")
        return (contracts.live(data, meta) if rows else contracts.empty(data, meta)).model_dump(mode="json")


def _parse(v: Any) -> datetime:
    try:
        d = datetime.fromisoformat(str(v))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)  # unparseable expiry counts as expired
