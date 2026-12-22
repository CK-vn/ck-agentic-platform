"""Usage records and the correlation that counts a logical request exactly once.

Authority (design spec rule 11): LiteLLM owns usage and budget, Langfuse owns traces.
So usage totals are taken from LiteLLM only. Langfuse records are matched to LiteLLM
attempts by `attempt_id` to report trace coverage, and are never added to a total, which
is what prevents the same request being counted by both sources.

Vocabulary
----------
* logical request: one client call. Stamped by the gateway as `ck_request_id`.
* attempt: one upstream try of a logical request (retry/fallback). LiteLLM's
  `request_id` (= `litellm_call_id`) is the attempt id. Spend is summed over distinct
  attempts of a logical request, because each reached the provider.
* chunk: a streaming fragment or a duplicated row. Several rows with one attempt id inside
  one source collapse to a single attempt (the latest `ended_at`, then the larger total).

The gateway-stamped metadata keys below are a contract with the runtime lane. Until the
gateway emits them (`ck_request_id`, `ck_is_test`) a LiteLLM row's logical id falls back
to its own request id, which is true but means retries are not grouped.
"""

from __future__ import annotations

import math
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Literal, Optional

from pydantic import BaseModel, ConfigDict

from .contracts import SourceMeta, SourceResult, SourceState, empty, live, not_configured, partial, stale, unavailable

CK_REQUEST_ID = "ck_request_id"
CK_ATTEMPT_ID = "ck_attempt_id"
CK_IS_TEST = "ck_is_test"
LITELLM_CALL_ID = "litellm_call_id"

_UNKNOWN_MODEL = "unknown"
_EPOCH = datetime.min.replace(tzinfo=timezone.utc)


class RowInvalid(ValueError):
    """A vendor row whose usage fields cannot be trusted. The row is skipped and counted."""


# ----------------------------------------------------------------------------- parsing


def strict_int(value: Any, *, required: bool = False) -> Optional[int]:
    """Non-negative int, bool and float refused. None only when absent and not required."""
    if value is None:
        if required:
            raise RowInvalid("missing")
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RowInvalid("not_a_count")
    return value


def strict_cost(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise RowInvalid("not_a_cost")
    return float(value)


def strict_number(value: Any) -> float:
    """Finite number or a numeric string (Langfuse metrics return numbers as strings)."""
    if isinstance(value, bool):
        raise RowInvalid("not_a_number")
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError as exc:
            raise RowInvalid("not_a_number") from exc
    if not isinstance(value, (int, float)) or not math.isfinite(value):
        raise RowInvalid("not_a_number")
    return float(value)


def parse_ts(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def flag(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return isinstance(value, str) and value.strip().lower() == "true"


def clean_id(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and 0 < len(value) <= 256 else None


# ----------------------------------------------------------------------------- models


class UsageRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: Literal["litellm", "langfuse"]
    attempt_id: Optional[str] = None
    logical_request_id: Optional[str] = None
    trace_id: Optional[str] = None
    model: Optional[str] = None
    input_tokens: Optional[int] = None
    output_tokens: Optional[int] = None
    total_tokens: Optional[int] = None
    cost_usd: Optional[float] = None
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    is_test: bool = False


class UsageTotals(BaseModel):
    logical_requests: int = 0
    attempts: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cost_usd: float = 0.0
    records_missing_tokens: int = 0
    records_missing_cost: int = 0


class ModelUsage(BaseModel):
    model: str
    attempts: int
    total_tokens: int
    cost_usd: float


class TraceCoverage(BaseModel):
    state: SourceState
    attempts_traced: Optional[int] = None
    attempts_untraced: Optional[int] = None


class UsageSummary(BaseModel):
    production: UsageTotals
    test: UsageTotals
    by_model: List[ModelUsage]
    trace_coverage: TraceCoverage
    duplicates_collapsed: int = 0
    token_mismatches: int = 0
    trace_only_attempts: int = 0
    unkeyed_records: int = 0


# ----------------------------------------------------------------------------- correlate


def _collapse(records: Iterable[UsageRecord]):
    """One record per attempt id. Returns (by_attempt, unkeyed_count, collapsed_count)."""
    groups: Dict[str, List[UsageRecord]] = defaultdict(list)
    unkeyed = 0
    for r in records:
        if r.attempt_id is None:
            unkeyed += 1
        else:
            groups[r.attempt_id].append(r)
    winners = {
        k: max(v, key=lambda r: (r.ended_at or _EPOCH, r.total_tokens if r.total_tokens is not None else -1))
        for k, v in groups.items()
    }
    return winners, unkeyed, sum(len(v) - 1 for v in groups.values())


def _totals(attempts: List[UsageRecord]) -> UsageTotals:
    t = UsageTotals(attempts=len(attempts))
    t.logical_requests = len({r.logical_request_id or r.attempt_id for r in attempts})
    for r in attempts:
        t.input_tokens += r.input_tokens or 0
        t.output_tokens += r.output_tokens or 0
        if r.total_tokens is None:
            t.records_missing_tokens += 1
        else:
            t.total_tokens += r.total_tokens
        if r.cost_usd is None:
            t.records_missing_cost += 1
        else:
            t.cost_usd += r.cost_usd
    t.cost_usd = round(t.cost_usd, 10)
    return t


_USABLE = (SourceState.LIVE, SourceState.EMPTY, SourceState.PARTIAL, SourceState.STALE)


def correlate_usage(
    litellm: SourceResult[Any],
    langfuse: Optional[SourceResult[Any]] = None,
    *,
    now: datetime,
) -> SourceResult[Any]:
    """Usage summary from LiteLLM, with Langfuse used for trace coverage only."""
    src = litellm.source
    meta = SourceMeta(
        system="ck-correlation", region=src.region, gateway_id=src.gateway_id,
        project_id=langfuse.source.project_id if langfuse else None,
        window_start=src.window_start, window_end=src.window_end, fetched_at=now, complete=True,
        last_success_at=src.last_success_at, expected_delay_s=langfuse.source.expected_delay_s if langfuse else None,
    )
    if litellm.state is SourceState.UNAVAILABLE:
        return unavailable(meta, "litellm_unavailable")
    if litellm.state is SourceState.NOT_CONFIGURED:
        return not_configured(meta, "litellm_not_configured")

    attempts, unkeyed, collapsed = _collapse(litellm.data)
    traced = untraced = None
    mismatches = trace_only = 0
    lf_state = SourceState.NOT_CONFIGURED if langfuse is None else langfuse.state
    if langfuse is not None and langfuse.state in _USABLE:
        lf_attempts, _, lf_collapsed = _collapse(langfuse.data)
        collapsed += lf_collapsed
        matched = [k for k in attempts if k in lf_attempts]
        traced = len(matched)
        for k in matched:
            a, b = attempts[k].total_tokens, lf_attempts[k].total_tokens
            if a is not None and b is not None and a != b:
                mismatches += 1
        # A page-limited LiteLLM read cannot say a trace has no request, nor the reverse.
        if litellm.source.complete:
            trace_only = len(set(lf_attempts) - set(attempts))
        if langfuse.source.complete:
            untraced = len(attempts) - traced

    prod = [r for r in attempts.values() if not r.is_test]
    test = [r for r in attempts.values() if r.is_test]
    by_model: Dict[str, List[UsageRecord]] = defaultdict(list)
    for r in prod:
        by_model[r.model or _UNKNOWN_MODEL].append(r)
    summary = UsageSummary(
        production=_totals(prod), test=_totals(test),
        by_model=[
            ModelUsage(model=m, attempts=len(rs), total_tokens=sum(r.total_tokens or 0 for r in rs),
                       cost_usd=round(sum(r.cost_usd or 0.0 for r in rs), 10))
            for m, rs in sorted(by_model.items())
        ],
        trace_coverage=TraceCoverage(state=lf_state, attempts_traced=traced, attempts_untraced=untraced),
        duplicates_collapsed=collapsed, token_mismatches=mismatches,
        trace_only_attempts=trace_only, unkeyed_records=unkeyed,
    )

    if litellm.state is SourceState.STALE:
        return stale(summary, meta, f"litellm_{src.reason}" if src.reason else "litellm_stale")
    if litellm.state is SourceState.PARTIAL:
        return partial(summary, meta, f"litellm_{src.reason}"[:80], next_cursor=litellm.next_cursor)
    if unkeyed:
        return partial(summary, meta, f"unkeyed_records:{unkeyed}")
    if trace_only:
        return partial(summary, meta, f"trace_only_records:{trace_only}")
    if litellm.state is SourceState.EMPTY:
        return empty(summary, meta)
    return live(summary, meta, next_cursor=litellm.next_cursor)
