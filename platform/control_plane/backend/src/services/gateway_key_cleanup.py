"""Revoke gateway keys that nothing uses any more.

Runs as a scheduled task (`python -m cli.gateway_key_cleanup`), and once inside a deploy whose
pipeline certainly never started. No HTTP route reaches it and no read triggers it.

What makes a key due, and nothing else does:

* its deployment is `destroyed` AND carries `destroy_confirmed_at`, which only the state machine
  writes, after a teardown build succeeded. `destroyed` alone is not proof: earlier releases
  could write it while resources kept running;
* its deploy failed before a pipeline was started (`abandon`);
* its deploy left the outcome open (a crash, a lost answer), and Step Functions itself says,
  after a wait, that the execution does not exist.

Whether the key may then be revoked is decided by `LLMGatewayProvisioningService` from the
secret's name, tags and content. Failures are retried with growing pauses and a limit. Each
attempt is claimed first, so workers that overlap never act together, and every step of an
attempt is safe to repeat.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Dict, Iterator, Mapping, Optional

from boto3.dynamodb.conditions import Attr
from botocore.exceptions import ClientError

from core import aws_clients
from core.config import settings
from models.govern_audit import AuditCategory, AuditSeverity
from secure import audit, deploy_inputs
from services import gateway_key_ledger as ledger
from services import llm_gateway_provisioning as keys

logger = logging.getLogger(__name__)

ACTOR = "system:gateway-key-cleanup"
UNRESOLVED = "unresolved"
REOPENED, NOT_UNRESOLVED, AUDIT_UNAVAILABLE = "reopened", "no_unresolved_key", "audit_unavailable"
FIRST_PAUSE, LONGEST_PAUSE = timedelta(minutes=15), timedelta(hours=6)
#: About two days of attempts with the pauses above.
MAX_ATTEMPTS = 12
#: Longer than one attempt can take; after it a dead worker's claim is free.
LEASE = timedelta(minutes=10)
#: A deploy request, or a mint whose answer was lost, cannot still be in flight after this.
SETTLED_AFTER = timedelta(hours=1)
#: Step Functions forgets executions after 90 days. Past this, "does not exist" proves nothing.
EVIDENCE_LIMIT = timedelta(days=30)
AUDIT_RETRY_LIMIT = timedelta(days=7)

#: What a record can look like when no execution has ever touched it.
_BEFORE_PIPELINE = frozenset({"pending", "failed"})
_NOTES = {
    keys.KEY_REVOKED: "The LLM gateway key was revoked.",
    keys.KEY_ABSENT: "There was no LLM gateway key left to revoke.",
    keys.KEY_KEPT: "The LLM gateway key was not revoked and may still work: it is shared, or not provably this "
                   "deployment's. An operator must check it (docs/llm-gateway-key-ownership.md).",
    keys.KEY_RETRY: "The LLM gateway key is not revoked yet and may still work. The platform tries again.",
    UNRESOLVED: "The LLM gateway key was not revoked and may still work: every attempt failed. An operator must "
                "revoke it (docs/llm-gateway-key-ownership.md).",
}


def _table() -> Any:
    return aws_clients.resource("dynamodb", settings.AWS_REGION).Table(settings.DEPLOYMENTS_TABLE_NAME)


# ------------------------------------------------------------------ evidence


def teardown_confirmed(record: Optional[Mapping[str, Any]]) -> bool:
    if not record or record.get("status") != "destroyed":
        return False
    try:
        return isinstance(datetime.fromisoformat(str(record["destroy_confirmed_at"]).replace("Z", "+00:00")), datetime)
    except (KeyError, ValueError):
        return False


def _touched_by_pipeline(record: Mapping[str, Any]) -> bool:
    """The record itself shows that an execution ran, whatever its name was."""
    history = {h.get("status") for h in record.get("status_history") or [] if isinstance(h, Mapping)}
    return bool(record.get("execution_arn") or record.get("build_id") or record.get("failed_stage")
                or record.get("status") not in _BEFORE_PIPELINE or history - _BEFORE_PIPELINE)


def pipeline_ran(row: Mapping[str, Any], record: Optional[Mapping[str, Any]]) -> Optional[bool]:
    """Whether the deploy's execution exists. None means "not known": keep the key.

    The first deploy of a Foundry record is always started as `deploy-<deployment id>`. A
    redrive keeps that name, and any other execution leaves its mark on the record, which is
    looked at first. False needs Step Functions' own answer, inside the time it can be trusted."""
    if record and _touched_by_pipeline(record):
        return True
    machine = str(row.get("key_state_machine_arn") or "")
    age = ledger.now() - ledger.parse(row["key_opened_at"])
    if machine.count(":stateMachine:") != 1 or not SETTLED_AFTER <= age <= EVIDENCE_LIMIT:
        return None
    arn = f"{machine.replace(':stateMachine:', ':execution:')}:deploy-{ledger.deployment_of(row)}"
    try:
        aws_clients.client("stepfunctions", settings.AWS_REGION).describe_execution(executionArn=arn)
        return True
    except ClientError as exc:
        if exc.operation_name == "DescribeExecution" and exc.response["Error"]["Code"] == "ExecutionDoesNotExist":
            return False
        logger.warning("gateway key cleanup: execution of %s could not be read: %s", ledger.deployment_of(row),
                       exc.response["Error"]["Code"])
    except Exception as exc:  # noqa: BLE001 - no answer is not an answer
        logger.warning("gateway key cleanup: execution of %s could not be read: %s", ledger.deployment_of(row), type(exc).__name__)
    return None


# ------------------------------------------------------------------ one attempt


def _record(table: Any, deployment_id: str) -> Optional[Dict[str, Any]]:
    return table.get_item(Key={"pk": f"DEPLOY#{deployment_id}", "sk": "META"}, ConsistentRead=True).get("Item")


def _revoke(row: Mapping[str, Any], record: Optional[Mapping[str, Any]]) -> "keys.Revocation":
    """The secret the deployment's own record names, else the one its key row names."""
    recorded = ((record or {}).get("parameters") or {}).get(deploy_inputs.GATEWAY_KEY_REF)
    result = keys.LLMGatewayProvisioningService(
        region=row["key_region"], deployments_table_name=settings.DEPLOYMENTS_TABLE_NAME,
    ).revoke_virtual_key(
        secret_id=recorded or row["key_secret_name"], use_case_name=row["key_use_case"], framework=row["key_framework"],
        deployment_id=ledger.deployment_of(row),
        minted_on={"deployment_id": row["key_gateway_id"], "endpoint": row["key_gateway_endpoint"]})
    if result.outcome == keys.KEY_ABSENT and ledger.now() - ledger.parse(row["key_opened_at"]) < SETTLED_AFTER:
        return keys.Revocation(keys.KEY_RETRY, "mint_may_still_finish")
    return result


def _attempt(table: Any, deployment_id: str) -> Optional[str]:
    """One claimed attempt. Returns its outcome, or None when another worker has it."""
    token = uuid.uuid4().hex
    row = ledger.claim(table, deployment_id, token, LEASE)
    if row is None:
        return None
    record = _record(table, deployment_id)
    outcome, code = _revoke(row, record)
    attempts, state, next_at = int(row["key_attempts"]), ledger.CLOSED, ledger.now()
    if outcome == keys.KEY_RETRY:
        if attempts >= MAX_ATTEMPTS:
            outcome = UNRESOLVED
        else:
            state, next_at = ledger.DUE, next_at + min(FIRST_PAUSE * 2 ** (attempts - 1), LONGEST_PAUSE)
    history = None
    if record and (state == ledger.CLOSED or attempts == 1):  # one note when it starts failing, one when it ends
        history = {"status": record["status"], "timestamp": ledger.now().replace(tzinfo=None).isoformat(), "message": _NOTES[outcome]}
    if not ledger.finish(table, deployment_id, token, state=state, outcome=outcome, code=code, next_attempt_at=next_at,
                         history=history):
        logger.warning("gateway key cleanup: the claim on %s was lost before it was recorded", deployment_id)
        return None
    logger.info("gateway key cleanup: %s attempt %s: %s (%s)", deployment_id, attempts, outcome, code)
    if state == ledger.CLOSED:
        _audit(table, deployment_id)
    return outcome


def _audit(table: Any, deployment_id: str) -> bool:
    """Copy the end of a cleanup to the governance audit log. The key's own row already holds
    every attempt, so a missing log delays nothing; the next sweep tries this again.

    Everything in the event comes from the closed row, and so does its identity: workers that
    overlap, and a retry after one died before `key_audited` was set, write one record."""
    try:
        row = ledger.read(table, deployment_id)
        if not row or row["key_state"] != ledger.CLOSED:
            return False
        ok = row["key_outcome"] in (keys.KEY_REVOKED, keys.KEY_ABSENT)
        closing = len(row["key_events"])  # reopening and every later attempt append, so each closing differs
        identity = f"gateway-key:{deployment_id}:{row['key_finished_at']}:{closing}"
        audit.append_strict_once(audit.command_event(
            f"secure.gateway_key.cleanup.{'succeeded' if ok else 'failed'}", source="ck-gateway-key-cleanup",
            category=AuditCategory.DEPLOYMENT, actor=ACTOR, intent_id=f"gateway-key:{deployment_id}",
            action="gateway_key:revoke", target=deployment_id, severity=AuditSeverity.LOW if ok else AuditSeverity.HIGH,
            details={"outcome": row["key_outcome"], "code": row["key_code"], "reason": row["key_reason"],
                     "attempts": int(row["key_attempts"]), "gateway_deployment_id": row["key_gateway_id"],
                     "secret_name": row["key_secret_name"]}),
            event_id=f"ae-{hashlib.sha256(identity.encode()).hexdigest()[:32]}",
            ts=ledger.parse(row["key_finished_at"]).replace(tzinfo=None), created_by=ACTOR)
        ledger.audited(table, deployment_id, closing)
        return True
    except Exception as exc:  # noqa: BLE001 - reported, retried, and never the reason a revocation is lost
        logger.warning("gateway key cleanup: audit of %s not recorded: %s", deployment_id, type(exc).__name__)
        return False


# ------------------------------------------------------------------ an operator's retry


def retry(deployment_id: str) -> str:
    """New attempts for a key that ended `unresolved`: REOPENED, NOT_UNRESOLVED, or
    AUDIT_UNAVAILABLE when that ending is not in the audit log and cannot be written now.
    Then nothing changes and the command can be run again."""
    table = _table()
    row = ledger.read(table, deployment_id)
    if not row or row["key_state"] != ledger.CLOSED or row.get("key_outcome") != UNRESOLVED:
        return NOT_UNRESOLVED
    if not (row.get("key_audited") or _audit(table, deployment_id)):
        return AUDIT_UNAVAILABLE
    # Refused when another worker reopened it, or it ended again since: that ending is not published.
    return REOPENED if ledger.reopen(table, deployment_id, UNRESOLVED) else NOT_UNRESOLVED


# ------------------------------------------------------------------ called by a deploy


def abandon(deployment_id: str, reason: str) -> None:
    """The pipeline of this new deployment CERTAINLY never started: revoke its key now, and
    leave the rest to the schedule. Never raises: the caller is reporting its own failure."""
    try:
        table = _table()
        if ledger.move(table, deployment_id, leave=ledger.HELD, to=ledger.DUE, reason=reason):
            _attempt(table, deployment_id)
    except Exception as exc:  # noqa: BLE001 - the row is still there; the sweep takes over
        logger.warning("gateway key cleanup: %s left to the schedule: %s", deployment_id, type(exc).__name__)


def pipeline_started(deployment_id: str) -> None:
    """Never raises: a row that stays `held` is settled by the sweep from Step Functions."""
    try:
        ledger.move(_table(), deployment_id, leave=ledger.HELD, to=ledger.IN_USE, reason="pipeline_started")
    except Exception as exc:  # noqa: BLE001
        logger.warning("gateway key cleanup: start of %s not noted: %s", deployment_id, type(exc).__name__)


# ------------------------------------------------------------------ the schedule


def _rows(table: Any) -> Iterator[Dict[str, Any]]:
    """Deployment records and key rows only; other rows in the table belong to others."""
    query = {"FilterExpression": Attr("sk").is_in(["META", ledger.SK]), "ConsistentRead": True}
    page = table.scan(**query)
    yield from page["Items"]
    while page.get("LastEvaluatedKey"):
        page = table.scan(**query, ExclusiveStartKey=page["LastEvaluatedKey"])
        yield from page["Items"]


def _adopt(table: Any, deployment_id: str, record: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """A row for a key issued before rows existed. Such a key is usually shared; the ownership
    check then keeps it, and the history says so once."""
    params = record.get("parameters") or {}
    template, secret = str(record.get("template_id") or ""), params.get(deploy_inputs.GATEWAY_KEY_REF)
    if not (template.startswith("foundry-") and secret and teardown_confirmed(record)):
        return None
    ledger.open_row(
        table, deployment_id=deployment_id, use_case=template.removeprefix("foundry-"),
        framework=str(params.get("FRAMEWORK") or record.get("framework_id") or "strands"),
        region=str(record.get("aws_region") or settings.AWS_REGION), secret_name=str(secret), gateway={}, state_machine_arn="",
        state=ledger.DUE, reason="teardown_confirmed")
    return ledger.read(table, deployment_id)


def _settle(table: Any, row: Dict[str, Any], record: Optional[Dict[str, Any]]) -> str:
    """Move one row on as far as the evidence allows. Returns a word for the summary."""
    deployment_id, state = ledger.deployment_of(row), row["key_state"]
    if state == ledger.CLOSED:
        recent = ledger.now() - ledger.parse(row["key_finished_at"]) < AUDIT_RETRY_LIMIT
        told = row.get("key_audited") or not recent or _audit(table, deployment_id)
        if row["key_outcome"] == UNRESOLVED:  # keeps the alarm on until an operator settles it with `--retry`
            return UNRESOLVED
        return "closed" if told else "audit_pending"
    if state in (ledger.HELD, ledger.IN_USE):
        reason = "teardown_confirmed" if teardown_confirmed(record) else None
        if reason is None and state == ledger.HELD:
            ran = pipeline_ran(row, record)
            if ran:
                ledger.move(table, deployment_id, leave=ledger.HELD, to=ledger.IN_USE, reason="pipeline_found")
                return ledger.IN_USE
            if ran is False:
                reason = "pipeline_never_started"
        if reason is None:
            stuck = state == ledger.HELD and ledger.now() - ledger.parse(row["key_opened_at"]) > EVIDENCE_LIMIT
            return "held_without_evidence" if stuck else state
        if not ledger.move(table, deployment_id, leave=state, to=ledger.DUE, reason=reason):
            return "changed_meanwhile"
    return _attempt(table, deployment_id) or "waiting"


def sweep() -> Dict[str, int]:
    """Every key row once. One failing row never stops the others. Raises only when the table
    cannot be read, so that a sweep which saw nothing is not taken for one with nothing to do."""
    table = _table()
    records, rows = {}, {}
    for item in _rows(table):
        (rows if item["sk"] == ledger.SK else records)[item["pk"].removeprefix("DEPLOY#")] = item
    summary: Counter = Counter()
    for deployment_id in sorted(set(rows) | set(records)):
        record = records.get(deployment_id)
        try:
            row = rows.get(deployment_id) or _adopt(table, deployment_id, record or {})
            if row:
                summary[_settle(table, row, record)] += 1
        except Exception as exc:  # noqa: BLE001
            logger.error("gateway key cleanup: %s failed: %s", deployment_id, type(exc).__name__)
            summary["errors"] += 1
    return dict(summary)
