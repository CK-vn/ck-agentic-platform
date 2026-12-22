"""Usage correlation: one logical request is counted once, whatever the source or shape."""

from __future__ import annotations

from datetime import timedelta

import pytest

from secure.contracts import SourceMeta, SourceState, empty, live, not_configured, partial, unavailable
from secure.telemetry import UsageRecord, correlate_usage
from secure_fixtures import NOW


def meta(system):
    return SourceMeta(system=system, region="us-east-1", gateway_id="gw-alpha", fetched_at=NOW, complete=True)


def rec(source, attempt, logical, total=150, *, i=100, o=50, cost=0.0012, model="m1", test=False, end=0, trace=None):
    return UsageRecord(
        source=source, attempt_id=attempt, logical_request_id=logical, model=model,
        input_tokens=i, output_tokens=o, total_tokens=total, cost_usd=cost, is_test=test,
        ended_at=NOW + timedelta(seconds=end), trace_id=trace,
    )


def lite(*recs):
    return live(list(recs), meta("litellm")) if recs else empty([], meta("litellm"))


def lf(*recs):
    return live(list(recs), meta("langfuse")) if recs else empty([], meta("langfuse"))


def test_same_request_in_both_sources_is_counted_once():
    r = correlate_usage(lite(rec("litellm", "a1", "L1")), lf(rec("langfuse", "a1", "L1", trace="t1")), now=NOW)
    s = r.data.production
    assert (s.logical_requests, s.attempts, s.total_tokens) == (1, 1, 150)
    assert s.cost_usd == pytest.approx(0.0012)
    assert r.data.trace_coverage.attempts_traced == 1 and r.data.trace_coverage.attempts_untraced == 0


def test_stream_chunks_and_duplicate_rows_do_not_inflate_counts():
    chunks = [rec("langfuse", "a1", "L1", total=t, end=t) for t in (10, 60, 150)]
    dupes = [rec("litellm", "a1", "L1", end=1), rec("litellm", "a1", "L1", end=1)]
    r = correlate_usage(lite(*dupes), lf(*chunks), now=NOW)
    assert (r.data.production.attempts, r.data.production.total_tokens) == (1, 150)
    assert r.data.duplicates_collapsed == 3  # 1 extra litellm row + 2 extra langfuse chunks
    assert r.data.trace_coverage.attempts_traced == 1


def test_retries_are_distinct_attempts_of_one_logical_request():
    litellm = lite(rec("litellm", "a1", "L1"), rec("litellm", "a2", "L1", total=40, i=30, o=10, cost=0.0003))
    r = correlate_usage(litellm, lf(rec("langfuse", "a1", "L1"), rec("langfuse", "a2", "L1", total=40)), now=NOW)
    p = r.data.production
    assert (p.logical_requests, p.attempts, p.total_tokens) == (1, 2, 190)
    assert p.cost_usd == pytest.approx(0.0015)


def test_langfuse_only_records_are_never_added_to_usage():
    r = correlate_usage(lite(rec("litellm", "a1", "L1")), lf(rec("langfuse", "a1", "L1"), rec("langfuse", "zz", "L9", total=9999)), now=NOW)
    assert r.data.production.total_tokens == 150
    assert r.data.trace_only_attempts == 1
    assert r.state is SourceState.PARTIAL and r.source.reason == "trace_only_records:1"


def test_litellm_attempt_without_trace_is_a_gap_not_a_zero():
    r = correlate_usage(lite(rec("litellm", "a1", "L1"), rec("litellm", "a2", "L2")), lf(rec("langfuse", "a1", "L1")), now=NOW)
    assert r.state is SourceState.LIVE
    assert (r.data.trace_coverage.attempts_traced, r.data.trace_coverage.attempts_untraced) == (1, 1)


def test_langfuse_down_keeps_usage_and_marks_coverage_unknown():
    r = correlate_usage(lite(rec("litellm", "a1", "L1")), unavailable(meta("langfuse"), "timeout"), now=NOW)
    assert r.state is SourceState.LIVE and r.data.production.total_tokens == 150
    cov = r.data.trace_coverage
    assert cov.state is SourceState.UNAVAILABLE and cov.attempts_traced is None and cov.attempts_untraced is None


def test_litellm_down_means_unavailable_even_if_langfuse_has_data():
    r = correlate_usage(unavailable(meta("litellm"), "http_503"), lf(rec("langfuse", "a1", "L1")), now=NOW)
    assert r.state is SourceState.UNAVAILABLE and r.data is None and r.source.reason == "litellm_unavailable"
    r = correlate_usage(not_configured(meta("litellm"), "no_binding"), None, now=NOW)
    assert r.state is SourceState.NOT_CONFIGURED and r.data is None


def test_partial_litellm_stays_partial_and_zero_requires_a_successful_empty_read():
    r = correlate_usage(partial([rec("litellm", "a1", "L1")], meta("litellm"), "page_limit", next_cursor="2"), None, now=NOW)
    assert r.state is SourceState.PARTIAL and r.next_cursor == "2" and r.source.reason == "litellm_page_limit"
    r = correlate_usage(lite(), lf(), now=NOW)
    assert r.state is SourceState.EMPTY and r.data.production.attempts == 0 and r.source.complete is True


def test_test_traffic_is_separated_from_production():
    r = correlate_usage(lite(rec("litellm", "a1", "L1"), rec("litellm", "t1", "T1", test=True, total=10, i=5, o=5)), None, now=NOW)
    assert r.data.production.total_tokens == 150 and r.data.test.total_tokens == 10
    assert r.data.test.logical_requests == 1


def test_records_without_an_attempt_id_are_flagged_not_guessed():
    r = correlate_usage(lite(rec("litellm", None, None), rec("litellm", "a1", "L1")), None, now=NOW)
    assert r.state is SourceState.PARTIAL and r.source.reason == "unkeyed_records:1"
    assert r.data.production.attempts == 1


def test_mismatching_totals_keep_litellm_and_report_the_disagreement():
    r = correlate_usage(lite(rec("litellm", "a1", "L1", total=150)), lf(rec("langfuse", "a1", "L1", total=149)), now=NOW)
    assert r.data.production.total_tokens == 150 and r.data.token_mismatches == 1


def test_summary_by_model_is_sorted_and_missing_tokens_are_not_zero_filled():
    r = correlate_usage(
        lite(rec("litellm", "a1", "L1", model="zeta"), rec("litellm", "a2", "L2", model="alpha"),
             UsageRecord(source="litellm", attempt_id="a3", logical_request_id="L3", model="alpha")),
        None, now=NOW,
    )
    assert [m.model for m in r.data.by_model] == ["alpha", "zeta"]
    assert r.data.production.records_missing_tokens == 1
    assert r.data.production.total_tokens == 300
