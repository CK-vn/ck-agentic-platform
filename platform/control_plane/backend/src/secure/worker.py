"""Secure T09 worker: the Lambda entry point for validation jobs, dead letters and scheduled reconcile.

One function, three event sources, told apart by what the event is:

* SQS records from the jobs queue   -> `execute_job(job_id)`
* SQS records from the dead-letter queue (`eventSourceARN` == SECURE_JOBS_DLQ_ARN)
                                    -> `handle_dead_letter(job_id)`
* an EventBridge schedule (`source: aws.events`) -> `reconcile()`: send unsent job messages,
  settle jobs whose worker is gone, and clean up temporary guardrail drafts.

A message body is `{"v":1,"job_id":"job-..."}` and nothing else. The handler returns SQS partial
batch failures (`batchItemFailures`): only a record whose work could not be recorded is retried,
and retrying is safe because every step is conditional (see `secure.jobs`).

Temporary draft cleanup calls `GuardrailToolsService.reconcile_temp_drafts()` unchanged. That
method works from the ledger it wrote BEFORE each AWS create: a draft whose create outcome is
unknown is found by its reserved `ck-tmp-` name and is concluded absent only after a complete,
successful listing. A timeout or a partial read leaves the row for the next run. Nothing outside
that ledger is ever deleted.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any, Callable, Dict, List, Optional

from . import jobs

logger = logging.getLogger(__name__)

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


def _is_dlq(record: Dict[str, Any]) -> bool:
    dlq = os.environ.get("SECURE_JOBS_DLQ_ARN", "").strip()
    return bool(dlq) and record.get("eventSourceARN") == dlq


def process_record(record: Dict[str, Any], context: Any = None) -> str:
    """One record. Returns a short outcome; raises only when the work could not be recorded (retry)."""
    job_id = parse_message(record)
    if job_id is None:
        # A malformed message can never succeed. Drop it (log the id-free fact) instead of cycling it to the DLQ.
        logger.error("dropping an SQS record that is not a v1 job message (%s)", record.get("messageId", "?"))
        return "malformed_dropped"
    if _is_dlq(record):
        return jobs.handle_dead_letter(job_id)
    d = jobs.deps_provider()
    result = jobs.execute_job(job_id, deadline=_deadline(context, d))
    return result.outcome


def handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    if event.get("source") == "aws.events" or event.get("detail-type") == "Scheduled Event":
        return {"reconcile": reconcile()}
    failures: List[Dict[str, str]] = []
    for record in event.get("Records") or []:
        try:
            outcome = process_record(record, context)
            logger.info("job message %s: %s", record.get("messageId", "?"), outcome)
            if outcome == "held":  # a dead letter whose worker is still alive: look again later
                failures.append({"itemIdentifier": record["messageId"]})
        except Exception as exc:  # noqa: BLE001 - never lose the batch; SQS redelivers the record
            logger.error("job message %s not processed: %s", record.get("messageId", "?"), type(exc).__name__)
            failures.append({"itemIdentifier": record["messageId"]})
    return {"batchItemFailures": failures}


# ----------------------------------------------------------------------------- scheduled reconcile


def _default_tools() -> Any:
    from core.config import settings
    from services.guardrail_service import GuardrailService
    from services.guardrail_tools_service import GuardrailToolsService

    return GuardrailToolsService(GuardrailService(table_name=settings.GUARDRAILS_TABLE_NAME))


#: Replaceable in tests. Production builds the service the API route builds.
tools_provider: Callable[[], Any] = _default_tools


def reconcile() -> Dict[str, Any]:
    """Queue sweep and temporary-draft cleanup. Each part reports its own outcome; one failing never
    hides the other, and neither is reported as done when it raised."""
    out: Dict[str, Any] = {}
    try:
        out["jobs"] = jobs.sweep()
    except Exception as exc:  # noqa: BLE001
        out["jobs"] = {"state": "failed", "code": type(exc).__name__[:60]}
    try:
        out["temp_drafts"] = tools_provider().reconcile_temp_drafts()
    except Exception as exc:  # noqa: BLE001 - the ledger rows remain; the next run retries them
        out["temp_drafts"] = {"state": "failed", "code": type(exc).__name__[:60]}
    logger.info("scheduled reconcile finished")
    return out
