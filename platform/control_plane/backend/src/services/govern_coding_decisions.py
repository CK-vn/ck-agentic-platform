"""Read decision metadata from an explicitly authorized private gateway log group.

The caller authorizes the session, obtains the current verified registry binding, and
supplies the revision pinned to that session. Log group ARNs come from server-side
authorization, keyed by integration ID. The injected client factory receives the
verified region and should use bounded SDK timeouts and retries.

The runtime emits standalone JSON with `event` set to `ck.coding.model_decision`.
It mints both IDs as UUID4 hex and gets the other fields from effective server-side
session and enforcement context. Only the gateway runtime should write decision
records to the authorized ECS streams. In particular, the runtime must never write
client-provided IDs, session metadata or policy verdicts as decision records.
"""

from __future__ import annotations

import base64
import hmac
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal, Protocol, TypedDict

from botocore.exceptions import BotoCoreError, ClientError

from secure.contracts import IntegrationBinding, is_integration_id, parse_arn

if TYPE_CHECKING:
    from services.govern_coding_gateway import CodingBinding

DECISION_EVENT = "ck.coding.model_decision"
DECISION_SOURCE = "gateway_decision"
_STREAM_PREFIX = "litellm/litellm/"
_TASK_STREAM = re.compile(fr"{_STREAM_PREFIX}[0-9a-f]{{32}}")
_UUID4_HEX = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .:/_+-]{0,127}")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", re.ASCII)
_CURSOR = re.compile(r"[!-~]{1,4096}")
_PAGE_LIMIT = 100
_MAX_PAGES = 5
_MAX_MESSAGE_CHARS = 8192
DECISION_CURSOR_MAX_LENGTH = 6400
DECISION_WINDOW = timedelta(days=30)

# A small vocabulary keeps otherwise well-shaped log rows from exporting arbitrary text.
_ALLOW_REASONS = frozenset({"ck_guardrail_allowed", "ck_guardrail_anonymized"})
_DENY_REASONS = frozenset({
    "ck_guardrail_blocked",
    "ck_guardrail_unavailable",
    "ck_guardrail_unsupported_route",
    "ck_guardrail_unscannable_content",
    "coding_model_not_allowed",
})


class DecisionLogsClient(Protocol):
    def filter_log_events(self, **kwargs: Any) -> Mapping[str, Any]: ...


class GatewayDecision(TypedDict):
    event_id: str
    type: str
    source: str
    request_id: str
    integration_id: str
    session_id: str
    observed_at: str
    guardrail_revision: int
    model_alias: str
    decision: Literal["allow", "deny"]
    reason_code: str


@dataclass(frozen=True)
class DecisionEvidence:
    state: Literal["complete", "partial", "unknown", "not_configured", "unavailable"]
    reason: str | None = None
    items: tuple[GatewayDecision, ...] = ()
    next_cursor: str | None = None
    source_readable: bool = False
    scan_exhausted: bool = False


def authorized_decision_log_groups(value: str) -> Mapping[str, str]:
    """Parse the operator's explicit integration ID to log group ARN map."""
    groups = json.loads(value, object_pairs_hook=_unique_fields) if value else {}
    if not isinstance(groups, dict) or any(
        not is_integration_id(key) or not isinstance(arn, str) or not arn for key, arn in groups.items()
    ):
        raise ValueError("invalid decision log group configuration")
    return groups


def _cursor_signature(secret: str, scope: tuple[str | int, ...], body: str) -> str:
    payload = json.dumps(["ck.coding.decision-cursor.v1", scope, body], separators=(",", ":"))
    return hmac.digest(secret.encode(), payload.encode(), "sha256").hex()


def encode_decision_cursor(secret: str, scope: tuple[str | int, ...], end: datetime, token: str) -> str:
    value = f"{end.isoformat()}\n{token}".encode()
    body = base64.urlsafe_b64encode(value).decode("ascii")
    return f"{body}.{_cursor_signature(secret, scope, body)}"


def decode_decision_cursor(secret: str, scope: tuple[str | int, ...], cursor: str) -> tuple[datetime, str]:
    if len(cursor) > DECISION_CURSOR_MAX_LENGTH or not cursor.isascii():
        raise ValueError("invalid decision cursor")
    body, _, signature = cursor.partition(".")
    if not hmac.compare_digest(_cursor_signature(secret, scope, body), signature):
        raise ValueError("invalid decision cursor")
    stamp, token = base64.b64decode(body, altchars=b"-_", validate=True).decode().split("\n", 1)
    return datetime.fromisoformat(stamp), token


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def _reject_json_constant(_value: str) -> None:
    raise ValueError("non-JSON constant")


def _parse_event(
    row: Any, binding: CodingBinding, revision: int, start: datetime, end: datetime,
) -> GatewayDecision | None:
    if not isinstance(row, dict):
        return None
    stream = row.get("logStreamName")
    message = row.get("message")
    if (
        not isinstance(stream, str) or not _TASK_STREAM.fullmatch(stream)
        or not isinstance(message, str) or len(message) > _MAX_MESSAGE_CHARS
    ):
        return None
    try:
        fields = json.loads(message, object_pairs_hook=_unique_fields, parse_constant=_reject_json_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(fields, dict) or (
        fields.get("event"), fields.get("integration_id"), fields.get("session_id"),
        fields.get("model_alias"), fields.get("guardrail_revision"),
    ) != (DECISION_EVENT, binding.integration_id, binding.session_id, binding.model, revision):
        return None
    if type(fields["guardrail_revision"]) is not int:
        return None

    event_id = fields.get("event_id")
    request_id = fields.get("request_id")
    timestamp = fields.get("observed_at")
    decision = fields.get("decision")
    reason = fields.get("reason_code")
    if (
        not isinstance(event_id, str) or not _UUID4_HEX.fullmatch(event_id)
        or not isinstance(request_id, str) or not _UUID4_HEX.fullmatch(request_id)
        or not isinstance(timestamp, str) or not _TIMESTAMP.fullmatch(timestamp)
        or decision not in ("allow", "deny")
        or not isinstance(reason, str)
        or reason not in (_ALLOW_REASONS if decision == "allow" else _DENY_REASONS)
    ):
        return None
    try:
        observed_at = datetime.fromisoformat(timestamp)
    except ValueError:
        return None
    if not start <= observed_at < end:
        return None
    return GatewayDecision(
        event_id=event_id, type=DECISION_EVENT, source=DECISION_SOURCE, request_id=request_id,
        integration_id=binding.integration_id, session_id=binding.session_id,
        observed_at=observed_at.isoformat(), guardrail_revision=revision,
        model_alias=binding.model, decision=decision, reason_code=reason,
    )


def read_model_decisions(
    *,
    session_id: str,
    binding: CodingBinding | None,
    verified_binding: IntegrationBinding | None,
    guardrail_revision: int | None,
    authorized_log_groups: Mapping[str, str],
    logs_client: Callable[[str], DecisionLogsClient],
    start: datetime,
    end: datetime,
    cursor: str | None = None,
) -> DecisionEvidence:
    """Read up to five CloudWatch pages within an explicitly bounded UTC window.

    Resume with the same session, binding, authorization and window. The cursor is
    an internal CloudWatch token. An export endpoint should keep it scoped to that
    context and dedupe across reader calls using (source, session_id, event_id).
    `scan_exhausted` only describes pagination. A readable source may lag or may
    have no decisions for this window. It cannot attest all requests were recorded.
    """
    if binding is None or verified_binding is None or verified_binding.verified_at is None:
        return DecisionEvidence("unknown", "decision_binding_unverified")
    if (
        not _UUID4_HEX.fullmatch(session_id)
        or binding.session_id != session_id
        or (binding.integration_id, binding.gateway_id, binding.gateway_endpoint)
        != (verified_binding.id, verified_binding.gateway_id, verified_binding.gateway_endpoint)
    ):
        return DecisionEvidence("unknown", "decision_binding_mismatch")
    log_group = authorized_log_groups.get(verified_binding.id)
    if log_group is None:
        return DecisionEvidence("not_configured", "decision_log_group_not_authorized")
    if not isinstance(binding.model, str) or not _ALIAS.fullmatch(binding.model):
        return DecisionEvidence("unknown", "decision_model_alias_invalid")
    if type(guardrail_revision) is not int or guardrail_revision < 1:
        return DecisionEvidence("unknown", "decision_guardrail_revision_unknown")

    if not isinstance(log_group, str):
        return DecisionEvidence("unavailable", "decision_log_group_invalid")
    try:
        logs_arn = parse_arn(log_group, "logs", r"log-group:[A-Za-z0-9._/#-]{1,512}")
    except ValueError:
        return DecisionEvidence("unavailable", "decision_log_group_invalid")
    _, partition, _, region, account, _ = verified_binding.service_arn.split(":", 5)
    if (logs_arn[1], logs_arn[3], logs_arn[4]) != (partition, region, account):
        return DecisionEvidence("unavailable", "decision_log_group_outside_binding")

    if (
        start.utcoffset() != timedelta(0) or end.utcoffset() != timedelta(0)
        or start < datetime(1970, 1, 1, tzinfo=UTC)
        or not timedelta(0) < end - start <= DECISION_WINDOW
    ):
        return DecisionEvidence("unknown", "decision_window_invalid")
    if cursor is not None and not _CURSOR.fullmatch(cursor):
        return DecisionEvidence("unknown", "decision_cursor_invalid")
    query = {
        "logGroupIdentifier": log_group,
        "logStreamNamePrefix": _STREAM_PREFIX,
        "filterPattern": (
            f'{{ ($.event = "{DECISION_EVENT}") && ($.session_id = "{session_id}")'
            f' && ($.integration_id = "{verified_binding.id}") }}'
        ),
        "startTime": int(start.timestamp() * 1000),
        "endTime": int(end.timestamp() * 1000),
        "limit": _PAGE_LIMIT,
        "unmask": False,
    }
    items: dict[str, GatewayDecision] = {}
    source_readable = False
    used_cursors = {cursor}
    failure = "decision_log_unavailable"
    try:
        client = logs_client(region)
        for _ in range(_MAX_PAGES):
            page = client.filter_log_events(**query, **({"nextToken": cursor} if cursor else {}))
            events = page.get("events") if isinstance(page, Mapping) else None
            next_cursor = page.get("nextToken") if isinstance(page, Mapping) else None
            if (
                not isinstance(events, list) or len(events) > _PAGE_LIMIT
                or (next_cursor is not None and (
                    not isinstance(next_cursor, str)
                    or not _CURSOR.fullmatch(next_cursor)
                    or next_cursor in used_cursors
                ))
            ):
                failure = "decision_log_page_invalid"
                break
            source_readable = True
            for row in events:
                event = _parse_event(row, binding, guardrail_revision, start, end)
                if event is not None:
                    items.setdefault(event["event_id"], event)
            cursor = next_cursor
            if cursor is None:
                if not items:
                    return DecisionEvidence(
                        "unknown", "decisions_not_observed", source_readable=True, scan_exhausted=True,
                    )
                return DecisionEvidence("complete", items=tuple(items.values()), source_readable=True, scan_exhausted=True)
            used_cursors.add(cursor)
        else:
            failure = "decision_page_limit_reached"
    except (BotoCoreError, ClientError, TimeoutError):
        pass  # Backend exceptions can contain vendor payloads. Return only the fixed reason.

    if source_readable:
        return DecisionEvidence("partial", failure, tuple(items.values()), cursor, source_readable=True)
    return DecisionEvidence("unavailable", failure)
