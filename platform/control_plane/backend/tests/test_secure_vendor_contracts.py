"""LiteLLM v1.106.6 and Langfuse v4.79.0 server clients, against scripted transports.

The payloads below are authored from the documented API shapes. They are contract
fixtures, NOT captures from a live gateway: passing here says the parser follows the
documented shape and every failure path is explicit, not that a deployed vendor agrees.
The live check belongs to the canary lane.
"""

from __future__ import annotations

import base64
import json
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from secure.clients import ClientConfig, TransportError
from secure.clients.langfuse import LangfuseClient, MetricsQuery
from secure.clients.litellm import LiteLLMClient
from secure.contracts import CapabilityState, SourceState
from secure_fixtures import NOW, FakeTransport, json_response, make_binding, secrets_for
from secure.clients import HttpResponse

W0, W1 = NOW - timedelta(hours=1), NOW

# --------------------------------------------------------------------------- LiteLLM

#: v1.106.6 `/health/readiness` is unauthenticated and low-detail; version and callbacks are only
#: on the authenticated `/health/readiness/details` (proxy/health_endpoints/_health_endpoints.py).
PUBLIC_READINESS = {"status": "healthy", "db": "connected"}
READINESS = {
    "status": "healthy", "db": "connected", "cache": None, "litellm_version": "1.106.6",
    "success_callbacks": ["langfuse_otel", "sync_deployment_callback_on_success"],
}


def spend_row(rid="req-1", logical="log-1", total=150, **kw):
    row = {
        "request_id": rid, "call_type": "acompletion", "api_key": "hashed", "spend": 0.0012,
        "total_tokens": total, "prompt_tokens": 100, "completion_tokens": 50,
        "startTime": "2026-12-23T11:00:00.000000Z", "endTime": "2026-12-23T11:00:01.000000Z",
        "model": "amazon.nova-micro-v1:0", "team_id": "team-1", "requester_ip_address": "10.0.0.9",
        # Arbitrary numeric fields that a naive parser would sum into usage:
        "metadata": {"ck_request_id": logical, "ck_is_test": False,
                     "additional_usage_values": {"cache_creation_input_tokens": 999, "reasoning_tokens": 777}},
    }
    row.update(kw)
    return row


def spend_page(rows, page=1, total_pages=1, total=None):
    return json_response({"data": rows, "total": total if total is not None else len(rows),
                          "page": page, "page_size": 100, "total_pages": total_pages})


def litellm(binding=None, routes=None, **cfg):
    b = binding or make_binding()
    t = FakeTransport(routes or {})
    resolver = secrets_for(b)
    c = LiteLLMClient(b, resolve_secret=resolver, transport=t, config=ClientConfig(**cfg), clock=lambda: NOW)
    return c, t, resolver


def test_litellm_capabilities_do_not_claim_enforcement_or_tracing_from_health():
    c, t, _ = litellm(routes={
        "/health/liveliness": json_response("I'm alive!"),
        "/health/readiness": json_response(PUBLIC_READINESS),
        "/health/readiness/details": json_response(READINESS),
        "/key/list": json_response({"keys": [], "total_count": 0}),
        "/spend/logs/v2": spend_page([]),
        "/guardrails/list": json_response({"guardrails": []}),
    })
    rep = c.capabilities()
    caps = rep.capabilities
    assert caps["litellm.version"].state is CapabilityState.AVAILABLE
    assert caps["litellm.version"].observed_version == "1.106.6"
    assert caps["litellm.keys_api"].state is CapabilityState.AVAILABLE
    # callback declared in readiness is a config claim, not proof that traces arrive
    assert caps["tracing"].state is CapabilityState.UNVERIFIED
    assert caps["enforcement"].state is CapabilityState.UNVERIFIED


def test_litellm_capabilities_distinguish_permission_version_and_unsupported():
    c, _, _ = litellm(routes={
        "/health/liveliness": json_response("ok"),
        "/health/readiness": json_response(PUBLIC_READINESS),
        "/health/readiness/details": json_response({**READINESS, "litellm_version": "1.100.0"}),
        "/key/list": json_response({"error": "x"}, status=403),
        "/spend/logs/v2": json_response({}, status=404),
        "/guardrails/list": json_response({}, status=401),
    })
    caps = c.capabilities().capabilities
    assert caps["litellm.version"].state is CapabilityState.VERSION_MISMATCH
    assert caps["litellm.keys_api"].state is CapabilityState.PERMISSION_DENIED
    assert caps["litellm.spend_api"].state is CapabilityState.UNSUPPORTED
    assert caps["litellm.guardrails_api"].state is CapabilityState.PERMISSION_DENIED


def test_litellm_version_and_callbacks_come_from_the_authenticated_details_of_the_pinned_build():
    c, t, _ = litellm(routes={
        "/health/readiness": json_response(PUBLIC_READINESS),
        "/health/readiness/details": json_response(READINESS),
    })
    caps = c.capabilities().capabilities
    assert caps["litellm.health"].state is CapabilityState.AVAILABLE
    assert caps["litellm.version"].observed_version == "1.106.6"
    assert caps["litellm.otel_callback_declared"].state is CapabilityState.AVAILABLE
    sent = {urlsplit(call["url"]).path: call["headers"].get("Authorization") for call in t.calls}
    assert sent["/health/readiness"] is None
    assert sent["/health/readiness/details"] == "Bearer sk-test-master"


def test_litellm_unreadable_details_are_not_reported_as_a_missing_callback():
    c, _, _ = litellm(routes={
        "/health/readiness": json_response(PUBLIC_READINESS),
        "/health/readiness/details": json_response({}, status=401),
    })
    caps = c.capabilities().capabilities
    assert caps["litellm.health"].state is CapabilityState.AVAILABLE
    assert caps["litellm.version"].state is CapabilityState.PERMISSION_DENIED
    assert caps["litellm.otel_callback_declared"].state is CapabilityState.PERMISSION_DENIED


def test_litellm_capabilities_report_unavailable_not_unsupported_on_timeout():
    c, _, _ = litellm(routes={
        "/health/readiness": TransportError("timeout"),
        "/health/readiness/details": TransportError("timeout"),
    })
    caps = c.capabilities().capabilities
    assert caps["litellm.health"].state is CapabilityState.UNAVAILABLE
    assert caps["litellm.version"].state is CapabilityState.UNAVAILABLE
    assert caps["litellm.version"].reason == "timeout"


def test_litellm_uses_only_this_bindings_secret_and_host():
    b = make_binding("gw-beta", "us-west-2")
    c, t, resolver = litellm(b, {"/v1/models": json_response({"data": [{"id": "m1"}]})})
    r = c.list_models()
    assert r.state is SourceState.LIVE
    assert resolver.requested == [b.master_secret_arn]
    call = t.calls[0]
    assert call["url"].startswith("https://gw-beta.gateway.example.com/")
    assert call["headers"]["Authorization"] == "Bearer sk-test-master"
    assert r.source.gateway_id == "gw-beta" and r.source.region == "us-west-2"


def test_two_gateways_have_disjoint_credentials_config_and_region():
    a, b = make_binding("gw-alpha", "us-east-1"), make_binding("gw-beta", "us-west-2")
    ca, ta, ra = litellm(a, {"/v1/models": json_response({"data": [{"id": "a-model"}]})})
    cb, tb, rb = litellm(b, {"/v1/models": json_response({"data": [{"id": "b-model"}]})})
    assert ca.list_models().data == ["a-model"] and cb.list_models().data == ["b-model"]
    assert ra.requested == [a.master_secret_arn] and rb.requested == [b.master_secret_arn]
    assert ta.calls[0]["url"].split("/")[2] != tb.calls[0]["url"].split("/")[2]


def test_secret_failure_is_sanitised():
    b = make_binding()

    def boom(arn):
        raise RuntimeError(f"AccessDenied for {arn} value sk-live-SECRET123")

    c = LiteLLMClient(b, resolve_secret=boom, transport=FakeTransport({}), clock=lambda: NOW)
    r = c.list_models()
    assert r.state is SourceState.UNAVAILABLE and r.data is None
    blob = r.model_dump_json()
    assert r.source.reason == "secret_unavailable"
    assert "sk-live" not in blob and "AccessDenied" not in blob and b.master_secret_arn not in blob


def test_key_scoped_spend_drops_unbound_rows_even_if_vendor_ignores_filter():
    key_id = "a" * 64
    client, transport, _ = litellm(routes={"/spend/logs/v2": spend_page([
        spend_row(rid="own-request", api_key=key_id),
        spend_row(rid="another-request", api_key="b" * 64),
        spend_row(rid="unattributed-request", api_key=None),
    ])})

    result = client.list_usage(W0, W1, key_id=key_id)

    assert parse_qs(urlsplit(transport.calls[0]["url"]).query)["api_key"] == [key_id]
    assert result.state is SourceState.PARTIAL
    assert [row.attempt_id for row in result.data] == ["own-request"]
    assert result.data[0].logical_request_id == "own-request"
    assert key_id not in result.model_dump_json()


@pytest.mark.parametrize("size", [185, 217, 385, 425])
def test_key_scoped_spend_keeps_long_responses_usage_with_a_safe_reference(size):
    key_id = "a" * 64
    responses_id = ("resp_" + "xY9_-" * size)[:size - 2] + "=="
    row = spend_row(rid=responses_id, api_key=key_id, logical="client-content-canary")
    client, _, _ = litellm(routes={"/spend/logs/v2": spend_page([row, row])})

    result = client.list_usage(W0, W1, key_id=key_id)

    assert result.state is SourceState.LIVE
    first, retry = result.data
    assert first.attempt_id == first.logical_request_id == retry.attempt_id
    assert first.attempt_id.startswith("gwreq-")
    assert first.total_tokens == 150
    assert responses_id not in result.model_dump_json()
    assert "client-content-canary" not in result.model_dump_json()


@pytest.mark.parametrize(
    "response,reason",
    [
        (json_response({}, status=401), "http_401"),
        (json_response({}, status=403), "http_403"),
        (json_response({}, status=429), "rate_limited"),
        (json_response({}, status=500), "upstream_5xx"),
        (json_response({}, status=503), "upstream_5xx"),
        (TransportError("timeout"), "timeout"),
        (TransportError("connect_failed"), "connect_failed"),
        (HttpResponse(status=200, body=b"<html>not json</html>"), "bad_response"),
        (json_response({"unexpected": True}), "bad_response"),
        (json_response({"data": []}, truncated=True), "response_too_large"),
    ],
)
def test_litellm_failures_are_unavailable_never_empty_or_zero(response, reason):
    c, _, _ = litellm(routes={"/spend/logs/v2": response})
    r = c.list_usage(W0, W1)
    assert r.state is SourceState.UNAVAILABLE
    assert r.data is None and r.source.complete is False
    assert r.source.reason == reason


def test_litellm_usage_reads_named_fields_only():
    c, t, _ = litellm(routes={"/spend/logs/v2": spend_page([spend_row()])})
    r = c.list_usage(W0, W1)
    assert r.state is SourceState.LIVE
    (rec,) = r.data
    assert (rec.input_tokens, rec.output_tokens, rec.total_tokens) == (100, 50, 150)
    assert rec.cost_usd == pytest.approx(0.0012)
    assert rec.attempt_id == "req-1" and rec.logical_request_id == "log-1" and rec.source == "litellm"
    assert rec.model == "amazon.nova-micro-v1:0" and rec.is_test is False
    assert "start_date=" in t.calls[0]["url"] and "end_date=" in t.calls[0]["url"]


def test_litellm_logical_id_defaults_to_request_id_when_gateway_did_not_stamp_one():
    row = spend_row(rid="req-9")
    row["metadata"] = {}
    c, _, _ = litellm(routes={"/spend/logs/v2": spend_page([row])})
    (rec,) = c.list_usage(W0, W1).data
    assert rec.logical_request_id == "req-9" and rec.attempt_id == "req-9"


def test_litellm_empty_window_is_empty_only_after_a_successful_read():
    c, _, _ = litellm(routes={"/spend/logs/v2": spend_page([], total_pages=0, total=0)})
    r = c.list_usage(W0, W1)
    assert r.state is SourceState.EMPTY and r.data == [] and r.source.complete is True


@pytest.mark.parametrize("bad", [True, -5, "150", float("nan"), 1.5, None])
def test_litellm_rows_with_untrustworthy_tokens_are_skipped_and_flagged(bad):
    rows = [spend_row("ok-1"), spend_row("bad-1", total=bad)]
    body = json.dumps({"data": rows, "total": 2, "page": 1, "page_size": 100, "total_pages": 1}).replace("NaN", "\"NaN\"")
    c, _, _ = litellm(routes={"/spend/logs/v2": HttpResponse(status=200, body=body.encode())})
    r = c.list_usage(W0, W1)
    assert r.state is SourceState.PARTIAL and r.source.complete is False
    assert [x.attempt_id for x in r.data] == ["ok-1"]
    assert r.source.reason == "skipped_rows:1"


def test_litellm_usage_pagination_is_bounded_and_resumable():
    pages = [spend_page([spend_row(f"r{i}")], page=i, total_pages=4) for i in (1, 2, 3, 4)]
    c, t, _ = litellm(routes={"/spend/logs/v2": pages}, max_pages=2)
    first = c.list_usage(W0, W1)
    assert first.state is SourceState.PARTIAL and first.source.complete is False
    assert [r.attempt_id for r in first.data] == ["r1", "r2"] and first.next_cursor == "3"
    assert len(t.calls) == 2  # bounded: never walks the remaining pages
    second = c.list_usage(W0, W1, cursor=first.next_cursor)
    assert [r.attempt_id for r in second.data] == ["r3", "r4"]
    assert second.state is SourceState.LIVE and second.next_cursor is None


def test_litellm_mid_pagination_failure_keeps_pages_read_and_says_partial():
    c, _, _ = litellm(routes={"/spend/logs/v2": [spend_page([spend_row("r1")], 1, 3), json_response({}, status=503)]})
    r = c.list_usage(W0, W1)
    assert r.state is SourceState.PARTIAL and [x.attempt_id for x in r.data] == ["r1"]
    assert r.source.reason == "upstream_5xx_after_page_1" and r.next_cursor == "2"


def test_litellm_rejects_forged_cursor_without_calling_upstream():
    c, t, _ = litellm(routes={})
    r = c.list_usage(W0, W1, cursor="1; DROP")
    assert r.state is SourceState.UNAVAILABLE and r.source.reason == "bad_cursor" and t.calls == []


def test_litellm_page_size_and_pages_are_clamped_to_configured_bounds():
    c, t, _ = litellm(routes={"/spend/logs/v2": spend_page([])}, page_size=500, max_pages=99)
    c.list_usage(W0, W1)
    assert "page_size=100" in t.calls[0]["url"]  # hard ceiling even if config asks for more


# --------------------------------------------------------------------------- Langfuse


def obs(oid="obs-1", attempt="req-1", logical="log-1", total=150, **kw):
    o = {
        "id": oid, "traceId": "trace-1", "type": "GENERATION", "name": "litellm-acompletion",
        "startTime": "2026-12-23T11:00:00.000Z", "endTime": "2026-12-23T11:00:01.000Z",
        "model": "amazon.nova-micro-v1:0", "level": "DEFAULT",
        "usageDetails": {"input": 100, "output": 50, "total": total, "input_cached_tokens": 999},
        "costDetails": {"input": 0.0004, "output": 0.0008, "total": 0.0012},
        "metadata": {"ck_request_id": logical, "litellm_call_id": attempt, "ck_is_test": "false"},
    }
    o.update(kw)
    return o


def obs_page(items, cursor=None):
    return json_response({"data": items, "meta": {"cursor": cursor} if cursor else {}})


def langfuse(binding=None, routes=None, **cfg):
    b = binding or make_binding()
    t = FakeTransport(routes or {})
    c = LangfuseClient(b, resolve_secret=secrets_for(b), transport=t, config=ClientConfig(**cfg), clock=lambda: NOW)
    return c, t, b


def test_langfuse_is_not_configured_without_a_project_binding():
    b = make_binding(langfuse=False)
    c = LangfuseClient(b, resolve_secret=secrets_for(b), transport=FakeTransport({}), clock=lambda: NOW)
    assert c.list_observations(W0, W1).state is SourceState.NOT_CONFIGURED
    assert c.metrics(MetricsQuery.tokens_by_model(W0, W1)).state is SourceState.NOT_CONFIGURED
    assert c.capabilities().capabilities["langfuse.health"].state is CapabilityState.NOT_CONFIGURED


def test_langfuse_uses_project_basic_auth_from_the_binding_secret():
    c, t, _ = langfuse(routes={"/api/public/v2/observations": obs_page([obs()])})
    c.list_observations(W0, W1)
    expect = "Basic " + base64.b64encode(b"pk-lf-test:sk-lf-test").decode()
    (health,) = [x for x in t.calls if x["path"] == "/api/public/health"]
    (call,) = [x for x in t.calls if x["path"] == "/api/public/v2/observations"]
    assert "Authorization" not in health["headers"]  # the version probe carries no credential
    assert call["headers"]["Authorization"] == expect
    assert call["url"].startswith("https://langfuse.example.com/api/public/v2/observations")
    assert "type=GENERATION" in call["url"] and "fromStartTime=" in call["url"]


def test_langfuse_v4_observation_contract_reads_named_usage_details_only():
    c, _, _ = langfuse(routes={"/api/public/v2/observations": obs_page([obs()])})
    r = c.list_observations(W0, W1)
    (rec,) = r.data
    assert r.state is SourceState.LIVE
    assert (rec.input_tokens, rec.output_tokens, rec.total_tokens) == (100, 50, 150)  # not +999 cached
    assert rec.cost_usd == pytest.approx(0.0012)
    assert (rec.source, rec.attempt_id, rec.logical_request_id, rec.trace_id) == ("langfuse", "req-1", "log-1", "trace-1")
    assert rec.is_test is False


def test_langfuse_observation_without_a_correlation_id_is_not_guessed_into_a_request():
    o = obs()
    o["metadata"] = {}
    c, _, _ = langfuse(routes={"/api/public/v2/observations": obs_page([o])})
    (rec,) = c.list_observations(W0, W1).data
    assert rec.attempt_id is None and rec.logical_request_id is None


def test_langfuse_observation_pagination_follows_meta_cursor_within_bounds():
    routes = {"/api/public/v2/observations": [obs_page([obs("o1", "r1")], "c2"), obs_page([obs("o2", "r2")], "c3"), obs_page([obs("o3", "r3")])]}
    c, t, _ = langfuse(routes=routes, max_pages=2)
    first = c.list_observations(W0, W1)
    assert first.state is SourceState.PARTIAL and first.next_cursor == "c3" and len(first.data) == 2
    obs_calls = [x for x in t.calls if x["path"] == "/api/public/v2/observations"]
    assert len(obs_calls) == 2 and "cursor=c2" in obs_calls[1]["url"]
    second = c.list_observations(W0, W1, cursor=first.next_cursor)
    assert second.state is SourceState.LIVE and second.next_cursor is None and len(second.data) == 1


@pytest.mark.parametrize(
    "response,reason",
    [
        (json_response({}, status=401), "http_401"),
        (json_response({}, status=403), "http_403"),
        (json_response({}, status=429), "rate_limited"),
        (json_response({}, status=502), "upstream_5xx"),
        (TransportError("timeout"), "timeout"),
        (json_response({"nope": 1}), "bad_response"),
    ],
)
def test_langfuse_failures_are_unavailable_not_empty(response, reason):
    c, _, _ = langfuse(routes={"/api/public/v2/observations": response, "/api/public/v2/metrics": response})
    for r in (c.list_observations(W0, W1), c.metrics(MetricsQuery.tokens_by_model(W0, W1))):
        assert r.state is SourceState.UNAVAILABLE and r.data is None and r.source.reason == reason


def test_langfuse_metrics_v2_contract():
    rows = [{"providedModelName": "m1", "sum_totalTokens": "150", "count_count": "2", "junk": "9999"}]
    c, t, _ = langfuse(routes={"/api/public/v2/metrics": json_response({"data": rows})})
    r = c.metrics(MetricsQuery.tokens_by_model(W0, W1))
    assert r.state is SourceState.LIVE
    assert r.data == [{"providedModelName": "m1", "sum_totalTokens": 150.0, "count_count": 2.0}]  # junk dropped
    (call,) = [x for x in t.calls if x["path"] == "/api/public/v2/metrics"]
    q = json.loads(parse_qs(call["url"].split("?", 1)[1])["query"][0])
    assert q["view"] == "observations" and q["dimensions"] == [{"field": "providedModelName"}]
    assert q["fromTimestamp"].endswith("Z") and q["config"]["row_limit"] == 100


def test_langfuse_metrics_row_limit_reached_is_partial_not_complete():
    rows = [{"providedModelName": f"m{i}", "sum_totalTokens": "1", "count_count": "1"} for i in range(3)]
    c, _, _ = langfuse(routes={"/api/public/v2/metrics": json_response({"data": rows})})
    r = c.metrics(MetricsQuery.tokens_by_model(W0, W1, row_limit=3))
    assert r.state is SourceState.PARTIAL and r.source.reason == "row_limit_reached" and len(r.data) == 3


def test_langfuse_metrics_zero_rows_is_empty_and_bad_numbers_are_skipped():
    c, _, _ = langfuse(routes={"/api/public/v2/metrics": json_response({"data": []})})
    assert c.metrics(MetricsQuery.tokens_by_model(W0, W1)).state is SourceState.EMPTY
    bad = [{"providedModelName": "m", "sum_totalTokens": "NaN", "count_count": "1"}]
    c, _, _ = langfuse(routes={"/api/public/v2/metrics": json_response({"data": bad})})
    r = c.metrics(MetricsQuery.tokens_by_model(W0, W1))
    assert r.state is SourceState.PARTIAL and r.data == [] and r.source.reason == "skipped_rows:1"


def test_langfuse_v3_server_never_falls_back_to_the_v1_metrics_api():
    c, t, _ = langfuse(routes={"/api/public/health": json_response({"status": "OK", "version": "3.100.0"})})
    r = c.metrics(MetricsQuery.tokens_by_model(W0, W1))
    assert r.state is SourceState.UNAVAILABLE and r.source.reason == "version_mismatch"
    assert all("/api/public/metrics" != c_["path"] for c_ in t.calls)
    assert all("/v2/" not in c_["path"] for c_ in t.calls)


def test_langfuse_capabilities_scope_version_and_auth():
    health = json_response({"status": "OK", "version": "4.79.0"})
    ok_project = json_response({"data": [{"id": "proj-gw-alpha", "name": "ck"}]})
    routes = {"/api/public/health": health, "/api/public/projects": ok_project,
              "/api/public/v2/metrics": json_response({"data": []}), "/api/public/v2/observations": obs_page([])}
    caps = langfuse(routes=routes)[0].capabilities().capabilities
    assert caps["langfuse.health"].state is CapabilityState.AVAILABLE
    assert caps["langfuse.health"].observed_version == "4.79.0"
    assert caps["langfuse.project_auth"].state is CapabilityState.AVAILABLE
    assert caps["langfuse.metrics_v2"].state is CapabilityState.AVAILABLE
    assert caps["langfuse.observations_v2"].state is CapabilityState.AVAILABLE

    wrong = {**routes, "/api/public/projects": json_response({"data": [{"id": "someone-else"}]})}
    caps = langfuse(routes=wrong)[0].capabilities().capabilities
    assert caps["langfuse.project_auth"].state is CapabilityState.SCOPE_MISMATCH

    denied = {**routes, "/api/public/projects": json_response({}, status=401), "/api/public/v2/metrics": json_response({}, status=403)}
    caps = langfuse(routes=denied)[0].capabilities().capabilities
    assert caps["langfuse.project_auth"].state is CapabilityState.PERMISSION_DENIED
    assert caps["langfuse.metrics_v2"].state is CapabilityState.PERMISSION_DENIED

    old = {**routes, "/api/public/health": json_response({"status": "OK", "version": "3.9.0"})}
    caps = langfuse(routes=old)[0].capabilities().capabilities
    assert caps["langfuse.health"].state is CapabilityState.VERSION_MISMATCH
    assert caps["langfuse.metrics_v2"].state is CapabilityState.VERSION_MISMATCH


def test_langfuse_secret_failure_is_sanitised():
    b = make_binding()

    def boom(arn):
        raise RuntimeError("secret sk-lf-REAL leaked")

    c = LangfuseClient(b, resolve_secret=boom, transport=FakeTransport({}), clock=lambda: NOW)
    r = c.list_observations(W0, W1)
    assert r.state is SourceState.UNAVAILABLE and r.source.reason == "secret_unavailable"
    assert "sk-lf-REAL" not in r.model_dump_json()
