"""Secure T09 Lambda entry points. Two functions, one image, two commands, separate concurrency.

* `handler`              the JOBS function. Event source: the jobs queue only (batch of 1, partial batch failure).
                         Runs `execute_job(job_id)`. Reserved concurrency 2 = the mapping's maximum concurrency 2,
                         so SQS never polls a job it cannot run (no throttle, no inflated receive count).
* `maintenance_handler`  the MAINTENANCE function. Event source: one EventBridge schedule, nothing else. Reserved
                         concurrency 1, so it cannot starve the jobs function and runs once at a time:
                         send unsent job messages, settle abandoned jobs, drain the dead-letter queue (it polls it:
                         the DLQ is not an event source, so it adds no concurrency demand), delete gateway key
                         references nobody can use, and delete expired temporary guardrail drafts.

A message body is `{"v":1,"job_id":"job-..."}` and nothing else (anything else is dropped). The jobs handler returns
`batchItemFailures`: only a record whose work could not be recorded is retried, and retrying is safe because every
step is conditional (see `secure.jobs`).

Temporary draft cleanup calls `GuardrailToolsService.reconcile_temp_drafts()` unchanged. That method works from the
ledger it wrote BEFORE each AWS create: a draft whose create outcome is unknown is found by its reserved `ck-tmp-` name
and is concluded absent only after a complete, successful listing. A timeout or a partial read leaves the row for the
next run. Nothing outside that ledger is ever deleted. The service is built with `auto_sync=False`: the default would
run an AWS discovery and write template rows on every cold start, which this function neither needs nor is granted.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Callable, Dict, List, Optional

from . import jobs

logger = logging.getLogger(__name__)

#: The constant input of the maintenance schedule (infrastructure/aws-backend/generate.py `SecureMaintenanceSchedule`).
SCHEDULE_SOURCE = "aws.events"
SCHEDULE_DETAIL_TYPE = "Scheduled Event"
_JOB_ID = re.compile(r"^job-[a-f0-9]{24}$")
#: Stop starting new cases this long before the function's hard timeout, so the run can be finalized.
FINALIZE_MARGIN_S = 25.0


def parse_message(record: Dict[str, Any]) -> Optional[str]:
    """The job id of one SQS record, or None for anything that is not exactly a v1 id message."""
    try:
        body = json.loads(record.get("body") or "")
    except ValueError:
        return None
    job_id = body.get("job_id") if isinstance(body, dict) else None
    if not (isinstance(job_id, str) and _JOB_ID.match(job_id) and body.get("v") == 1 and set(body) == {"v", "job_id"}):
        return None
    return job_id


def _deadline(context: Any, d: "jobs.Deps") -> Optional[float]:
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    if remaining is None:
        return None
    return d.clock() + max(0.0, remaining() / 1000.0 - FINALIZE_MARGIN_S)


def process_record(record: Dict[str, Any], context: Any = None) -> str:
    """One record. Returns a short outcome; raises only when the work could not be recorded (retry)."""
    job_id = parse_message(record)
    if job_id is None:
        # A malformed message can never succeed. Drop it (log the id-free fact) instead of cycling it to the DLQ.
        logger.error("dropping an SQS record that is not a v1 job message (%s)", record.get("messageId", "?"))
        return "malformed_dropped"
    d = jobs.deps_provider()
    result = jobs.execute_job(job_id, deadline=_deadline(context, d))
    return result.outcome


def handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    """The jobs function: SQS records of the jobs queue."""
    failures: List[Dict[str, str]] = []
    for record in event.get("Records") or []:
        try:
            outcome = process_record(record, context)
            logger.info("job message %s: %s", record.get("messageId", "?"), outcome)
        except Exception as exc:  # noqa: BLE001 - never lose the batch; SQS redelivers the record
            logger.error("job message %s not processed: %s", record.get("messageId", "?"), type(exc).__name__)
            failures.append({"itemIdentifier": record["messageId"]})
    return {"batchItemFailures": failures}


# ----------------------------------------------------------------------------- scheduled reconcile


def _default_tools() -> Any:
    from core.config import settings
    from services.guardrail_service import GuardrailService
    from services.guardrail_tools_service import GuardrailToolsService

    return GuardrailToolsService(GuardrailService(table_name=settings.GUARDRAILS_TABLE_NAME, auto_sync=False))


#: Replaceable in tests. Production builds the service the API route builds.
tools_provider: Callable[[], Any] = _default_tools


def _part(fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - one part failing never hides the others, and is never reported as done
        return {"state": "failed", "code": type(exc).__name__[:60]}


def reconcile() -> Dict[str, Any]:
    """Every maintenance duty, each reported on its own."""
    out = {
        "jobs": _part(jobs.sweep),
        "dead_letters": _part(jobs.drain_dead_letters),
        "key_references": _part(jobs.sweep_key_references),
        "temp_drafts": _part(lambda: tools_provider().reconcile_temp_drafts()),
    }
    logger.info("scheduled maintenance finished")
    return out


def maintenance_handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    """The maintenance function: the 5-minute schedule only."""
    # BOTH markers, exactly as the EventBridge rule's constant input sends them. One marker, a different value or a record
    # batch is somebody else's invocation: refused before any duty runs or any dependency is built.
    if not (isinstance(event, dict) and event.get("source") == SCHEDULE_SOURCE and event.get("detail-type") == SCHEDULE_DETAIL_TYPE):
        return {"error": "not_a_schedule_event"}
    return {"reconcile": reconcile()}
