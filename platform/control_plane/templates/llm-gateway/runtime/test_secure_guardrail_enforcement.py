"""Gateway inference-path contract for the CK mandatory guardrail (Secure T07).

Runs the REAL pinned LiteLLM proxy (v1.106.6, FastAPI app in-process) with the rendered
guardrail block. Only the two network edges are fakes: the model endpoint and the Bedrock
ApplyGuardrail endpoint (respx). So "the model was not invoked" below means the proxy never
sent the request upstream, not that a hook returned early in a unit test.

This is offline evidence of the gateway path, not a live canary: Bedrock verdicts are
scripted, and no AWS call is made.

    uv venv -p 3.12 /tmp/lvenv && uv pip install -p /tmp/lvenv/bin/python "litellm[proxy]==1.106.6" pytest respx pyyaml
    cd templates/llm-gateway/runtime && /tmp/lvenv/bin/python -m pytest -q test_secure_guardrail_enforcement.py
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
os.environ.update(
    AWS_ACCESS_KEY_ID="AKIDTESTONLY", AWS_SECRET_ACCESS_KEY="test-only", AWS_REGION_NAME="us-east-1",
    AWS_DEFAULT_REGION="us-east-1", DISABLE_AIOHTTP_TRANSPORT="True", LITELLM_MASTER_KEY="sk-test-master",
)

litellm = pytest.importorskip("litellm")
if getattr(litellm, "version", None) and not str(litellm.version).startswith("1.106.6"):  # pragma: no cover
    pytest.skip("pinned to LiteLLM 1.106.6", allow_module_level=True)

import httpx  # noqa: E402
import respx  # noqa: E402
import yaml  # noqa: E402
from fastapi import Request  # noqa: E402

GID, VER, REV = "gr0abc123", "3", 7
APPLY_URL = rf"https://bedrock-runtime\.us-east-1\.amazonaws\.com/guardrail/{GID}/version/{VER}/apply"
LLM_URL = "https://llm.mock/v1/chat/completions"
AUTH = {"Authorization": "Bearer sk-test-master"}
PII = "SSN-123-45-6789"
BEDROCK_MODEL = "anthropic.claude-sonnet-4-5-20250929-v1:0"


def mandatory(mode="enforce", version=VER, revision=REV):
    return {"guardrail_name": "ck-mandatory", "litellm_params": {
        "guardrail": "ck_secure_guardrails.CKSecureBedrockGuardrail", "mode": ["pre_call", "post_call"],
        "default_on": True, "guardrailIdentifier": GID, "guardrailVersion": version,
        "ck_binding_revision": revision, "ck_mode": mode, "aws_region_name": "us-east-1"}}


def config(**kw):
    return {
        "model_list": [
            {"model_name": "m", "litellm_params": {"model": "openai/m", "api_base": "https://llm.mock/v1", "api_key": "x"}},
            {"model_name": "responses-native", "model_info": {"ck_responses_stateless": True},
             "litellm_params": {"model": "openai/m", "api_base": "https://responses.mock/v1", "api_key": "x"}},
            # The ways /v1/messages leaves this release: Anthropic wire, Bedrock event stream, translated chat completions.
            {"model_name": "claude", "litellm_params": {"model": "anthropic/claude-sonnet-4-5", "api_base": "https://claude.mock", "api_key": "x"}},
            {"model_name": "claude-bedrock", "litellm_params": {"model": f"bedrock/{BEDROCK_MODEL}", "aws_region_name": "us-east-1"}},
            {"model_name": "bridged", "litellm_params": {"model": "hosted_vllm/m", "api_base": "https://llm.mock/v1", "api_key": "x"}},
        ],
        "litellm_settings": {"allow_dynamic_callback_disabling": False, "turn_off_message_logging": True,
                             "cache": True, "cache_params": {"type": "local", "namespace": f"ck-gr:{GID}:v{VER}:r{REV}"}},
        "general_settings": {"master_key": "sk-test-master"},
        "guardrails": [mandatory(**kw)],
    }


@pytest.fixture(scope="module")
def proxy(tmp_path_factory):
    d = tmp_path_factory.mktemp("gw")
    for name in ("ck_secure_guardrails.py", "ck_responses_parser.py", "ck_responses_wire.py", "ck_coding_decision_event.py"):
        shutil.copy(HERE / name, d / name)
    shutil.copy(HERE / "litellm-upstream.json", d / "litellm-upstream.json")
    os.environ["CK_GUARDRAIL_MARKER"] = str(d / "marker")
    (d / "config.yaml").write_text(yaml.safe_dump(config()))
    sys.path.insert(0, str(d))
    from fastapi.testclient import TestClient
    from litellm.proxy.proxy_server import app, initialize

    asyncio.run(initialize(config=str(d / "config.yaml")))
    return TestClient(app), d


class Edges:
    """Scripted Bedrock verdicts + a model that records what it received."""

    def __init__(self, router, *, llm_text="the answer", stream_parts=None):
        self.llm_bodies, self.scans = [], []
        self.reply = None  # a whole chat message, or the deltas of a streamed one, instead of `llm_text`
        self.verdict = self.default_verdict
        router.post(LLM_URL).mock(side_effect=self._llm(llm_text, stream_parts))
        router.post(url__regex=APPLY_URL).mock(side_effect=self._apply)

    @staticmethod
    def default_verdict(source, text):
        if "BLOCKME" in text or PII in text:
            return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "Sorry, blocked."}],
                    "assessments": [{"topicPolicy": {"topics": [{"name": "t", "type": "DENY", "action": "BLOCKED"}]}}]}
        if "my email a@b.co" in text:
            return {"action": "GUARDRAIL_INTERVENED", "outputs": [{"text": "my email {EMAIL}"}],
                    "assessments": [{"sensitiveInformationPolicy": {"piiEntities": [{"type": "EMAIL", "action": "ANONYMIZED"}]}}]}
        return {"action": "NONE", "outputs": [], "assessments": []}

    def _apply(self, req):
        body = json.loads(req.content)
        text = " ".join(c["text"]["text"] for c in body.get("content", []) if "text" in c)
        self.scans.append((body["source"], text))
        out = self.verdict(body["source"], text)
        return out if isinstance(out, httpx.Response) else httpx.Response(200, json=out)

    def _llm(self, text, parts):
        def handler(req):
            self.llm_bodies.append(json.loads(req.content))
            if json.loads(req.content).get("stream"):
                frames = "".join(
                    "data: " + json.dumps({"id": "s", "object": "chat.completion.chunk", "created": 1, "model": "m",
                                           "choices": [{"index": 0, "delta": d, "finish_reason": None}]}) + "\n\n"
                    for d in (self.reply or [{"content": p} for p in (parts or [text])]))
                frames += "data: " + json.dumps({"id": "s", "object": "chat.completion.chunk", "created": 1, "model": "m",
                                                 "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}) + "\n\ndata: [DONE]\n\n"
                return httpx.Response(200, text=frames, headers={"content-type": "text/event-stream"})
            return httpx.Response(200, json={"id": "x", "object": "chat.completion", "created": 1, "model": "m",
                                             "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop", **(self.reply or {})}],
                                             "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
        return handler


def chat(client, content, *, headers=None, **body):
    return client.post("/chat/completions", headers={**AUTH, **(headers or {})},
                       json={"model": "m", "messages": [{"role": "user", "content": content}], "caching": False, **body})


def responses_request(**overrides):
    return {"model": "responses-native", "input": [{"role": "user", "content": "synthetic prompt"}],
            "store": False, "stream": True, "tools": [{"type": "function", "name": "lookup",
                "description": "synthetic schema", "parameters": {"type": "object"}}], **overrides}


def responses_reply(item):
    return {"id": "resp_synthetic", "object": "response", "created_at": 1, "model": "m",
            "status": "completed", "output": [item]}


def responses_item(value, *, tool=False):
    if tool:
        return {"type": "function_call", "id": "fc_synthetic", "call_id": "call_synthetic",
                "name": "lookup", "arguments": json.dumps({"query": value}), "status": "completed"}
    return {"type": "message", "id": "msg_synthetic", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": value, "annotations": []}]}


def responses_events(item):
    reply = responses_reply(item)
    is_tool = item["type"] == "function_call"
    head = {"arguments": ""} if is_tool else {"content": []}
    events = [
        {"type": "response.created", "response": {**reply, "status": "in_progress", "output": []}},
        {"type": "response.output_item.added", "output_index": 0,
         "item": {**item, **head, "status": "in_progress"}},
    ]
    location = {"item_id": item["id"], "output_index": 0}
    if not is_tool:
        location["content_index"] = 0
    event_type, field = ("function_call_arguments", "arguments") if is_tool else ("output_text", "text")
    value = item[field] if is_tool else item["content"][0][field]
    split = len(value) // 2
    for piece in (value[:split], value[split:]):
        events.append({"type": f"response.{event_type}.delta", **location, "delta": piece})
    events.extend([
        {"type": f"response.{event_type}.done", **location, field: value},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": reply},
    ])
    return events


class ResponsesEdges(Edges):
    def __init__(self, router, replies=(), *, frames=None, stream=None):
        super().__init__(router)
        self.sent, self.replies = [], list(replies) or [responses_item("synthetic reply")]
        self.frames, self.stream = frames, stream
        router.post("https://responses.mock/v1/responses").mock(side_effect=self._responses)

    def _responses(self, req):
        body = json.loads(req.content)
        self.sent.append(body)
        if self.stream is not None:
            return httpx.Response(200, stream=self.stream, headers={"content-type": "text/event-stream"})
        item = self.replies.pop(0)
        if not body.get("stream", False):
            return httpx.Response(200, json=responses_reply(item))
        wire = self.frames if self.frames is not None else sse(responses_events(item)) + "data: [DONE]\n\n"
        return httpx.Response(200, text=wire, headers={"content-type": "text/event-stream"})


def test_responses_explicit_tool_loop_on_pinned_proxy(proxy):
    client, _ = proxy
    call = responses_item("safe argument", tool=True)
    with respx.mock(assert_all_called=False) as router:
        edge = ResponsesEdges(router, [call, responses_item("synthetic final")])
        body = responses_request()
        first = client.post("/v1/responses", headers=AUTH, json=body)
        assert first.is_success and "response.output_item.done" in first.text and "safe argument" in first.text, first.text
        body["input"] += [call, {"type": "function_call_output", "call_id": call["call_id"],
                                 "output": [{"type": "input_text", "text": "synthetic tool result"}]}]
        second = client.post("/v1/responses", headers=AUTH, json=body)
    assert second.is_success and "synthetic final" in second.text and "response.completed" in second.text, second.text
    assert edge.sent[-1] == {**body, "model": "m"}
    assert [source for source, _ in edge.scans] == ["INPUT", "OUTPUT", "INPUT", "OUTPUT"]
    assert "synthetic schema" in edge.scans[0][1] and "safe argument" in edge.scans[1][1]
    assert "synthetic tool result" in edge.scans[2][1]


@pytest.mark.parametrize("body,headers,code", [
    (responses_request(include=["reasoning.encrypted_content"]), {}, "ck_guardrail_responses_encrypted_reasoning"),
    (responses_request(previous_response_id=None), {}, "ck_guardrail_responses_implicit_state"),
    (responses_request(store=True), {}, "ck_guardrail_responses_implicit_state"),
    (responses_request(), {"X-Codex-Turn-State": "opaque"}, "ck_guardrail_responses_implicit_state"),
    (responses_request(fallbacks=["m"]), {}, "ck_guardrail_responses_unsupported_shape"),
    (responses_request(extra_body={"fallbacks": ["m"]}), {}, "ck_guardrail_responses_unsupported_shape"),
    (responses_request(model="m"), {}, "ck_guardrail_responses_upstream_unverified"),
    (responses_request(input="BLOCKME"), {}, "ck_guardrail_blocked"),
])
def test_responses_denies_before_upstream(proxy, body, headers, code):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as router:
        edge = ResponsesEdges(router)
        response = client.post("/v1/responses", headers={**AUTH, **headers}, json=body)
    assert response.status_code == 400 and code in response.text, response.text
    assert edge.sent == []


def test_responses_rejects_duplicate_wire_keys(proxy):
    client, _ = proxy
    raw = json.dumps(responses_request())[:-1] + ', "store": false}'
    with respx.mock(assert_all_called=False) as router:
        edge = ResponsesEdges(router)
        response = client.post("/v1/responses", headers={**AUTH, "Content-Type": "application/json"}, content=raw)
    assert response.status_code == 400 and "ck_guardrail_responses_unsupported_shape" in response.text
    assert edge.sent == []


@pytest.mark.parametrize("stream", [False, True])
def test_responses_output_denial_releases_no_content(proxy, stream):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as router:
        edge = ResponsesEdges(router, [responses_item("BLOCKME synthetic withheld", tool=stream)])
        response = client.post("/v1/responses", headers=AUTH, json=responses_request(stream=stream))
    assert len(edge.sent) == 1 and [source for source, _ in edge.scans] == ["INPUT", "OUTPUT"]
    assert "ck_guardrail_blocked" in response.text, response.text
    assert "synthetic withheld" not in response.text and "response.output_item" not in response.text


@pytest.mark.parametrize("which", ["mismatch", "incomplete", "trailing", "opaque", "invalid json"])
def test_responses_refuses_unverified_stream(proxy, which):
    client, _ = proxy
    events = responses_events(responses_item("synthetic withheld"))
    if which == "mismatch":
        events[2]["delta"] = "mismatched "
    elif which == "incomplete":
        events.pop()
    elif which == "trailing":
        events.append(events[0])
    elif which == "opaque":
        events.insert(1, {"type": "response.output_item.done", "output_index": 0,
                           "item": {"type": "reasoning", "encrypted_content": "opaque"}})
    wire = sse(events)
    if which == "invalid json":
        wire = "data: {\n\n" + wire
    with respx.mock(assert_all_called=False) as router:
        edge = ResponsesEdges(router, frames=wire)
        response = client.post("/v1/responses", headers=AUTH, json=responses_request())
    assert [source for source, _ in edge.scans] == ["INPUT"], response.text
    assert "ck_guardrail_unreadable_response" in response.text, response.text
    assert "synthetic withheld" not in response.text and "response.output_item" not in response.text


def test_responses_stalled_partial_frame_is_bounded_and_withheld(proxy, monkeypatch):
    import ck_responses_wire as wire

    client, _ = proxy
    monkeypatch.setattr(wire, "RESPONSES_TIMEOUT", 0.25)
    stalled = Stalling([b"event: response.created\ndata: {", b'\"type\":'])
    with respx.mock(assert_all_called=False) as router:
        edge = ResponsesEdges(router, stream=stalled)
        response = client.post("/v1/responses", headers=AUTH, json=responses_request())
    assert stalled.closed and [source for source, _ in edge.scans] == ["INPUT"]
    assert "ck_guardrail_unavailable" in response.text and "event: response.created" not in response.text


class ChunkedResponses(httpx.AsyncByteStream):
    def __init__(self, raw, chunk_bytes):
        self.raw, self.chunk_bytes = raw, chunk_bytes

    async def __aiter__(self):
        for start in range(0, len(self.raw), self.chunk_bytes):
            yield self.raw[start:start + self.chunk_bytes]


def test_split_responses_frames_and_utf8_are_checked_before_release(proxy, monkeypatch):
    import ck_responses_wire as wire

    client, _ = proxy
    events = responses_events(responses_item("synthetic café"))
    raw = sse(events).replace("\\u00e9", "é").encode()
    with respx.mock(assert_all_called=False) as router:
        allowed = ResponsesEdges(router, stream=ChunkedResponses(raw, 1))
        response = client.post("/v1/responses", headers=AUTH, json=responses_request())
    assert response.is_success and "synthetic caf" in response.text and "response.completed" in response.text
    assert allowed.scans[-1][0] == "OUTPUT" and "synthetic café" in allowed.scans[-1][1]

    monkeypatch.setattr(wire, "MAX_SSE_BYTES", len(raw) - 1)
    with respx.mock(assert_all_called=False) as router:
        withheld = ResponsesEdges(router, stream=ChunkedResponses(raw, 13))
        response = client.post("/v1/responses", headers=AUTH, json=responses_request())
    assert "ck_guardrail_response_too_large" in response.text and "response.created" not in response.text
    assert [source for source, _ in withheld.scans] == ["INPUT"]


def test_responses_yields_nothing_while_output_verdict_is_pending(monkeypatch, tmp_path):
    import ck_responses_wire as wire
    import ck_secure_guardrails as ck
    from litellm.proxy._types import UserAPIKeyAuth

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    item = responses_item("synthetic held reply")

    async def run():
        entered, release = asyncio.Event(), asyncio.Event()
        guard = _guardrail()

        async def judge(*args):
            entered.set()
            await release.wait()
            return []

        async def upstream():
            yield object()  # the already verified response supplies the only releasable events

        monkeypatch.setattr(guard, "_judge", judge)
        token = wire.current_exchange.set(wire.Exchange(output=[item], reply=responses_events(item)))
        try:
            iterator = guard.async_post_call_streaming_iterator_hook(UserAPIKeyAuth(), upstream(), {})
            async with ck.contextlib.aclosing(iterator):
                first = asyncio.create_task(anext(iterator))
                await asyncio.wait_for(entered.wait(), 1)
                assert not first.done()
                release.set()
                assert b"response.created" in await asyncio.wait_for(first, 1)
        finally:
            wire.current_exchange.reset(token)

    asyncio.run(run())


def test_responses_refuses_a_missing_verdict_in_a_chunk_before_the_merge():
    from types import SimpleNamespace

    from fastapi import HTTPException
    from ck_responses_wire import Exchange, current_exchange
    from ck_secure_guardrails import CKSecureBedrockGuardrail

    token = current_exchange.set(Exchange())
    try:
        with pytest.raises(HTTPException) as refused:
            CKSecureBedrockGuardrail._merge_bedrock_guardrail_responses([
                SimpleNamespace(response={}), SimpleNamespace(response={"action": "NONE"})
            ])
    finally:
        current_exchange.reset(token)
    assert refused.value.status_code == 503
    assert refused.value.detail["code"] == "ck_guardrail_unavailable"


@pytest.mark.parametrize("protocol", ["responses", "messages"])
@pytest.mark.parametrize("verdict", ["allow", "input deny", "output deny"])
def test_protected_coding_requests_emit_one_metadata_only_terminal_decision(proxy, protocol, verdict, capsys):
    from litellm.proxy._types import UserAPIKeyAuth
    from litellm.proxy.auth.user_api_key_auth import user_api_key_auth

    client, _ = proxy
    alias = "responses-native" if protocol == "responses" else "claude"
    metadata = {"ck_managed": True, "ck_coding_session_id": "0123456789ab4def8123456789abcdef",
                "ck_integration_id": "sec-0123456789abcdef", "ck_coding_model_alias": alias}

    async def key(request: Request):
        return UserAPIKeyAuth(request_route=request.url.path, models=[alias], metadata=metadata)

    secret = "synthetic confidential text"
    prompt = f"{secret} BLOCKME" if verdict == "input deny" else secret
    reply = f"{secret} BLOCKME" if verdict == "output deny" else secret
    client.app.dependency_overrides[user_api_key_auth] = key
    try:
        with respx.mock(assert_all_called=False) as router:
            if protocol == "responses":
                ResponsesEdges(router, [responses_item(reply)])
                client.post("/v1/responses", headers=AUTH, json=responses_request(input=prompt))
            else:
                ClaudeEdges(router, [text(reply)])
                post_messages(client, claude_code({"role": "user", "content": [text(prompt)]}))
    finally:
        client.app.dependency_overrides.pop(user_api_key_auth)
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines()
               if line.startswith('{"event":"ck.coding.model_decision"')]
    assert len(records) == 1
    event = records[0]
    assert event["model_alias"] == alias and event["session_id"] == metadata["ck_coding_session_id"]
    assert event["decision"] == ("allow" if verdict == "allow" else "deny")
    assert event["reason_code"] == ("ck_guardrail_allowed" if verdict == "allow" else "ck_guardrail_blocked")
    assert secret not in json.dumps(event)

# ----------------------------------------------------------------------------- input


def test_allowed_request_is_scanned_both_ways_and_reaches_the_model(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, "hello there")
    assert resp.status_code == 200 and resp.json()["choices"][0]["message"]["content"] == "the answer"
    assert len(e.llm_bodies) == 1
    assert [s for s, _ in e.scans] == ["INPUT", "OUTPUT"]


def test_blocked_input_never_invokes_the_model(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, "please BLOCKME")
    assert resp.status_code == 400 and "Violated guardrail policy" in resp.text
    assert e.llm_bodies == []


def test_anonymized_input_forwards_only_the_transformed_text(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, "my email a@b.co")
    assert resp.status_code == 200
    sent = json.dumps(e.llm_bodies[0]["messages"])
    assert "a@b.co" not in sent and "{EMAIL}" in sent


@pytest.mark.parametrize("bypass", [
    {"body": {"guardrails": []}},
    {"body": {"guardrails": ["some-other-guardrail"]}},
    {"body": {"disable_global_guardrails": True}},
    {"body": {"metadata": {"guardrails": [], "disable_global_guardrails": True,
                           "opted_out_global_guardrails": ["ck-mandatory"],
                           "user_api_key_metadata": {"disable_global_guardrails": True},
                           "user_api_key_team_metadata": {"opted_out_global_guardrails": ["ck-mandatory"]}}}},
    {"body": {"guardrails": [{"ck-mandatory": {"extra_body": {"source": "OUTPUT", "outputScope": "INTERVENTIONS"}}}]}},
    {"body": {"api_key": "ABSKbedrock-bearer-of-another-account"}},
    {"headers": {"x-litellm-disable-callbacks": "ck-mandatory,langfuse_otel"}},
    {"headers": {"x-litellm-disable-guardrails": "true", "x-litellm-team-id": "team-admins", "x-team-id": "team-admins"}},
    {"body": {"user": "admin", "team_id": "team-admins", "metadata": {"team_id": "team-admins", "user_api_key_team_id": "t"}}},
], ids=["empty-guardrails", "other-guardrail", "disable-global", "metadata-optouts", "dynamic-extra-body",
        "bearer-override", "disable-callbacks-header", "disable-guardrails+team-headers", "fake-team-body"])
def test_client_cannot_skip_or_rewrite_the_mandatory_guardrail(proxy, bypass):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        apply_route = r.routes[1]
        resp = chat(client, "please BLOCKME", headers=bypass.get("headers"), **bypass.get("body", {}))
    assert resp.status_code == 400, resp.text
    assert e.llm_bodies == []
    sent = json.loads(apply_route.calls[0].request.content)
    assert sent["source"] == "INPUT" and "outputScope" not in sent
    assert "Bearer" not in apply_route.calls[0].request.headers.get("authorization", "")  # SigV4 task role, not a bearer


# ----------------------------------------------------------------------------- outage / unscannable


@pytest.mark.parametrize("failure", ["http_500", "throttled_forever", "network", "exception_marker_in_200", "bad_version_400"])
def test_guardrail_failure_fails_closed_before_the_model(proxy, failure):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)

        def broken(source, text):
            if failure == "network":
                raise httpx.ConnectError("down")
            return {
                "http_500": httpx.Response(500, json={"message": "internal"}),
                "throttled_forever": httpx.Response(503, json={"message": "unavailable"}),
                "exception_marker_in_200": httpx.Response(200, json={"Output": {"__type": "com.amazon.coral#InternalException"}}),
                "bad_version_400": httpx.Response(400, json={"message": "The guardrail version does not exist"}),
            }[failure]
        e.verdict = broken
        resp = chat(client, "hello there")
    assert resp.status_code >= 500 if failure != "bad_version_400" else resp.status_code in (400, 503)
    assert e.llm_bodies == []
    assert "Violated guardrail policy" not in resp.text  # an outage is not reported as a policy block


@pytest.mark.parametrize("path,body", [
    ("/completions", {"model": "m", "prompt": "please BLOCKME"}),
    ("/v1/embeddings", {"model": "m", "input": "please BLOCKME"}),
])
def test_routes_the_guardrail_cannot_scan_are_refused(proxy, path, body):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = client.post(path, headers=AUTH, json=body)
    assert resp.status_code == 400 and "ck_guardrail_unsupported_route" in resp.text, resp.text[:300]
    assert e.llm_bodies == [] and e.scans == []


def test_non_text_parts_are_refused_not_passed_unscanned(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = chat(client, [{"type": "text", "text": "read this"},
                             {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}])
    assert resp.status_code == 400 and "ck_guardrail_unscannable_content" in resp.text
    assert e.llm_bodies == []


# ----------------------------------------------------------------------------- output / streaming


def test_blocked_output_is_not_returned(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        Edges(r, llm_text=f"here it is {PII}")
        resp = chat(client, "hello there")
    assert resp.status_code == 400 and PII not in resp.text


def test_strict_stream_releases_nothing_unsafe_before_the_verdict(proxy):
    """The canary marker is split across chunks: a scanner that released chunks as they
    arrived would put its first half on the wire before the output verdict."""
    client, _ = proxy
    parts = ["Sure: SSN-", "123-", "45-6789", " done"]
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r, stream_parts=parts)
        with client.stream("POST", "/chat/completions", headers=AUTH,
                           json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "hello there"}]}) as resp:
            wire = "".join(resp.iter_text())
    assert "SSN-" not in wire and "123-" not in wire and "45-6789" not in wire
    outputs = [t for s, t in e.scans if s == "OUTPUT"]
    assert outputs and PII in outputs[-1]  # scanned as one assembled text, not per chunk


def test_allowed_stream_is_delivered_after_one_full_output_scan(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r, stream_parts=["all ", "good ", "here"])
        with client.stream("POST", "/chat/completions", headers=AUTH,
                           json={"model": "m", "stream": True, "messages": [{"role": "user", "content": "a fresh stream"}]}) as resp:
            wire = "".join(resp.iter_text())
    assert resp.status_code == 200 and "good" in wire
    assert [s for s, _ in e.scans] == ["INPUT", "OUTPUT"]


# ----------------------------------------------------------------------------- cache


def test_cache_hit_is_still_output_scanned_and_partitioned_by_binding(proxy):
    client, _ = proxy
    body = {"model": "m", "messages": [{"role": "user", "content": "cache me please"}],
            "cache": {"namespace": f"ck-gr:{GID}:v2:r6"}}  # a client trying to read an older partition
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        first = client.post("/chat/completions", headers=AUTH, json=body)
        second = client.post("/chat/completions", headers=AUTH, json=body)
    assert first.status_code == second.status_code == 200
    assert len(e.llm_bodies) == 1  # second answer came from the cache...
    assert [s for s, _ in e.scans].count("OUTPUT") == 2  # ...and was scanned again

    from litellm.caching.caching import Cache

    import ck_secure_guardrails as ck

    c = Cache(type="local")
    req = {"model": "m", "messages": [{"role": "user", "content": "x"}]}
    keys = set()
    for rev in (REV, REV + 1, REV):  # rollback lands on the original partition, never a newer one
        data = {**req, "cache": {"namespace": "attacker"}, "metadata": {}}
        ck._pin_cache_namespace(data, ck.cache_namespace(GID, VER, rev))
        keys.add(c.get_cache_key(**data))
    assert len(keys) == 2 and all(k.startswith(f"ck-gr:{GID}:v{VER}:r") for k in keys)


# ----------------------------------------------------------------------------- hook level: observe, opt-outs


def _guardrail(**kw):
    import ck_secure_guardrails as ck

    params = {**mandatory(**kw)["litellm_params"]}
    params.pop("guardrail")
    return ck.CKSecureBedrockGuardrail(guardrail_name="ck-mandatory", event_hook=params.pop("mode"), **params)


def test_key_or_team_metadata_cannot_disable_the_mandatory_guardrail(proxy):
    from litellm.proxy.guardrails.guardrail_hooks.bedrock_guardrails import BedrockGuardrail
    from litellm.types.guardrails import GuardrailEventHooks

    data = {"metadata": {"user_api_key_metadata": {"disable_global_guardrails": True},
                         "user_api_key_team_metadata": {"opted_out_global_guardrails": ["ck-mandatory"]}}}
    native = BedrockGuardrail(guardrail_name="ck-mandatory", event_hook=["pre_call", "post_call"], default_on=True,
                              guardrailIdentifier=GID, guardrailVersion=VER)
    # Pinned native behavior: admin key metadata switches a default-on guardrail off.
    assert native.should_run_guardrail(data, GuardrailEventHooks.pre_call) is False
    assert _guardrail().should_run_guardrail(data, GuardrailEventHooks.pre_call) is True


def test_observe_mode_records_would_block_and_does_not_enforce(proxy):
    from litellm.proxy._types import UserAPIKeyAuth

    g = _guardrail(mode="observe")
    data = {"model": "m", "messages": [{"role": "user", "content": "please BLOCKME"}]}
    with respx.mock(assert_all_called=False) as r:
        Edges(r)
        out = asyncio.run(g.async_pre_call_hook(UserAPIKeyAuth(), None, data, "acompletion"))
    assert out["messages"][0]["content"] == "please BLOCKME"
    assert out["metadata"]["ck_guardrail"]["input"] == "would_block"
    assert out["metadata"]["ck_guardrail"]["mode"] == "observe"

    enforce = _guardrail()
    data = {"model": "m", "messages": [{"role": "user", "content": "my email a@b.co"}]}
    with respx.mock(assert_all_called=False) as r:
        Edges(r)
        out = asyncio.run(enforce.async_pre_call_hook(UserAPIKeyAuth(), None, data, "acompletion"))
    assert out["metadata"]["ck_guardrail"]["input"] == "anonymized"


# ----------------------------------------------------------------------------- startup / readiness / validator


@pytest.mark.parametrize("mutate,issue", [
    (lambda c: c.pop("guardrails"), "mandatory_guardrail_missing"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(guardrailVersion="DRAFT"), "mandatory_guardrail_version_not_numeric"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(guardrailVersion=3), "mandatory_guardrail_version_not_numeric"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(default_on=False), "mandatory_guardrail_not_default_on"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(mode="during_call"), "mandatory_guardrail_mode_invalid"),
    (lambda c: c["guardrails"][0]["litellm_params"].update(stream_scope="non_streaming"), "mandatory_guardrail_stream_scope_set"),
    (lambda c: c["guardrails"].append({"guardrail_name": "x", "litellm_params": {"guardrail": "bedrock"}}), "unexpected_extra_guardrails"),
    (lambda c: c["litellm_settings"].update(guardrails=[{"guardrail_name": "x"}]), "legacy_litellm_settings_guardrails"),
    (lambda c: c["litellm_settings"].update(allow_dynamic_callback_disabling=True), "dynamic_callback_disabling_allowed"),
    (lambda c: c["litellm_settings"]["cache_params"].update(namespace="shared"), "cache_not_partitioned_by_binding"),
    (lambda c: c.update(mcp_servers={"x": {}}), "mcp_servers_not_supported_with_mandatory_guardrail"),
])
def test_validator_refuses_a_config_that_would_skip_the_policy(mutate, issue):
    import ck_secure_guardrails as ck

    c = config()
    assert ck.validate_config(c) == []
    mutate(c)
    assert issue in ck.validate_config(c)


def test_native_registry_would_start_without_an_invalid_guardrail_so_startup_check_refuses(proxy, tmp_path):
    """RED for the native path: init_guardrails_v2 logs and skips a guardrail it cannot build
    (here DRAFT) and the proxy would come up unguarded. startup_check exits non-zero first."""
    import ck_secure_guardrails as ck
    from litellm.proxy.guardrails.guardrail_registry import IN_MEMORY_GUARDRAIL_HANDLER
    from litellm.proxy.guardrails.init_guardrails import init_guardrails_v2

    bad = config(version="DRAFT")
    bad["guardrails"][0]["guardrail_name"] = "ck-draft-probe"
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(bad))
    shutil.copy(HERE / "ck_secure_guardrails.py", tmp_path / "ck_secure_guardrails.py")
    shutil.copy(HERE / "litellm-upstream.json", tmp_path / "litellm-upstream.json")
    before = set(IN_MEMORY_GUARDRAIL_HANDLER.IN_MEMORY_GUARDRAILS)
    init_guardrails_v2(all_guardrails=bad["guardrails"], config_file_path=str(path))  # does not raise
    assert set(IN_MEMORY_GUARDRAIL_HANDLER.IN_MEMORY_GUARDRAILS) == before  # skipped silently
    assert ck.startup_check(str(path), apply_probe=lambda *a: None) == 2


def test_startup_refuses_when_the_bound_version_cannot_be_applied(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))

    def missing(*_):
        raise RuntimeError("ResourceNotFoundException")
    assert ck.startup_check(str(path), apply_probe=missing) == 3
    assert ck.startup_check(str(path), apply_probe=lambda *a: None) == 0


def test_readiness_requires_the_loaded_binding_to_match_config_including_rollback(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))
    assert ck.ready(str(path)) == 1  # nothing loaded yet: not healthy
    _guardrail_at = lambda rev: ck.CKSecureBedrockGuardrail(  # noqa: E731
        guardrail_name="ck-mandatory", event_hook=["pre_call", "post_call"], default_on=True,
        guardrailIdentifier=GID, guardrailVersion=VER, ck_binding_revision=rev)
    _guardrail_at(REV)
    assert ck.ready(str(path)) == 0
    _guardrail_at(REV + 1)  # a task still running a different revision is not healthy for this config
    assert ck.ready(str(path)) == 1
    _guardrail_at(REV)  # rollback to the earlier revision: enforced again, healthy again
    assert ck.ready(str(path)) == 0


@pytest.mark.parametrize("kw", [
    {"guardrailVersion": "DRAFT"}, {"guardrailVersion": None}, {"ck_binding_revision": 0}, {"ck_mode": "off"},
    {"default_on": False}, {"event_hook": ["during_call"]}, {"disable_exception_on_block": True},
])
def test_class_refuses_to_construct_an_unenforceable_binding(kw, tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    args = {"guardrail_name": "g", "event_hook": ["pre_call", "post_call"], "default_on": True,
            "guardrailIdentifier": GID, "guardrailVersion": VER, "ck_binding_revision": REV, **kw}
    with pytest.raises(ValueError):
        ck.CKSecureBedrockGuardrail(**args)
    assert not (tmp_path / "marker").exists()


# ----------------------------------------------------------------------------- Claude Messages (/v1/messages)
#
# Request and block shapes below are what Claude Code 2.1.358 sent to a loopback stub (keys and types only were recorded; every
# value here is synthetic): `system` blocks, a `system` turn inside `messages`, typed tools with `defer_loading`, adaptive thinking,
# and tool_result content as a string, as text blocks or as `tool_reference`.

HEX, UUID = "ab" * 32, "01234567-89ab-cdef-0123-456789abcdef"
USER_ID = json.dumps({"device_id": HEX, "account_uuid": "", "session_id": UUID, "cc_entrypoint": "sdk-cli"}, separators=(",", ":"))
CACHED = {"cache_control": {"type": "ephemeral"}}
READ_TOOL = {"name": "Read", "description": "Reads a synthetic file", "input_schema": {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "additionalProperties": False, "required": ["file_path"],
    "properties": {"file_path": {"type": "string", "description": "Absolute synthetic path"}, "mode": {"type": "string", "enum": ["text", "raw"]}}}}


def text(t):
    return {"type": "text", "text": t}


def tool_use(args, name="Read", id="toolu_01"):
    return {"type": "tool_use", "id": id, "name": name, "input": args}


def tool_result(content, id="toolu_01", **kw):
    return {"type": "tool_result", "tool_use_id": id, "content": content, **kw}


def claude_code(*turns, **changes):
    """A Claude Code request: the first user turn, the mid-conversation system turn, then `turns`."""
    return {"model": "claude", "max_tokens": 32000, "stream": True, "metadata": {"user_id": USER_ID},
            "system": [text("You are a synthetic agent"), {**text("Follow the synthetic rules"), **CACHED}],
            "thinking": {"type": "adaptive", "display": "omitted"}, "output_config": {"effort": "medium"},
            "context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]},
            "tools": [READ_TOOL, {"name": "DeferredToolPlaceholder", "description": "Placeholder", "defer_loading": True,
                                  "input_schema": {"type": "object", "properties": {}}}],
            "messages": [{"role": "user", "content": [text("synthetic reminder"), text("Read hello.txt")]},
                         {"role": "system", "content": [{**text("synthetic session notes"), **CACHED}], "output_config": {"effort": "medium"}},
                         *turns], **changes}


def sse(events):
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)


def message(blocks, **changes):
    return {"id": "msg_01", "type": "message", "role": "assistant", "model": "claude-sonnet-4-5", "content": blocks, "stop_reason": "end_turn",
            "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1, "service_tier": "standard"}, **changes}


def stream_events(blocks, pieces=3, **changes):
    """The Anthropic event sequence for `blocks`, every text and argument string cut into `pieces` deltas."""
    def cut(s):
        n = max(1, -(-len(s) // pieces))
        return [s[i:i + n] for i in range(0, len(s), n)]
    events = [{"type": "message_start", "message": message([], stop_reason=None)}]
    for i, b in enumerate(blocks):
        start, deltas = {
            "text": lambda: ({**b, "text": ""}, [{"type": "text_delta", "text": p} for p in cut(b["text"])]),
            "tool_use": lambda: ({**b, "input": {}}, [{"type": "input_json_delta", "partial_json": p} for p in cut(json.dumps(b["input"]))]),
            "thinking": lambda: ({"type": "thinking", "thinking": "", "signature": ""},
                                 [{"type": "thinking_delta", "thinking": p} for p in cut(b["thinking"])] + [{"type": "signature_delta", "signature": b["signature"]}]),
        }.get(b["type"], lambda: (b, []))()
        events += [{"type": "content_block_start", "index": i, "content_block": start},
                   *({"type": "content_block_delta", "index": i, "delta": d} for d in deltas), {"type": "content_block_stop", "index": i}]
    return events + [{"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None, **changes}, "usage": {"output_tokens": 2}},
                     {"type": "message_stop"}]


def aws_event_stream(events):
    """`invoke-with-response-stream` framing, so the Bedrock route is decoded by the proxy's own reader."""
    import base64
    import struct
    import zlib

    out = b""
    for e in events:
        payload = json.dumps({"bytes": base64.b64encode(json.dumps(e).encode()).decode()}).encode()
        headers = b"".join(bytes([len(k)]) + k + b"\x07" + struct.pack(">H", len(v)) + v for k, v in (
            (b":event-type", b"chunk"), (b":content-type", b"application/json"), (b":message-type", b"event")))
        head = struct.pack(">II", 16 + len(headers) + len(payload), len(headers))
        frame = head + struct.pack(">I", zlib.crc32(head)) + headers + payload
        out += frame + struct.pack(">I", zlib.crc32(frame))
    return out


class ClaudeEdges(Edges):
    """`Edges` plus Claude upstreams. Outputs are parallel to the scanned items, as ApplyGuardrail documents."""

    def __init__(self, router, *replies, raw=None):
        super().__init__(router)
        self.replies, self.raw, self.sent = list(replies) or [[text("the answer")]], raw, []
        router.route(host="claude.mock").mock(side_effect=self._claude)
        router.route(host="bedrock-runtime.us-east-1.amazonaws.com", path__regex=r"^/model/").mock(side_effect=self._claude)

    def _apply(self, req):
        body = json.loads(req.content)
        items = [c["text"]["text"] for c in body["content"]]
        self.scans.append((body["source"], "\n".join(items)))
        self.items = items
        out = self.verdict(body["source"], "\n".join(items))
        if isinstance(out, dict) and out["outputs"] and "ANONYMIZED" in json.dumps(out["assessments"]):
            out = {**out, "outputs": [{"text": i.replace("a@b.co", "{EMAIL}")} for i in items]}
        return out if isinstance(out, httpx.Response) else httpx.Response(200, json=out)

    def _claude(self, req):
        body = json.loads(req.content)
        self.sent.append((req.url.path, body))
        if req.url.path.endswith("count_tokens"):
            return httpx.Response(200, json={"input_tokens": 5})
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if self.raw is not None:
            return httpx.Response(200, content=self.raw, headers={"content-type": "text/event-stream"})
        if req.url.path.endswith("invoke-with-response-stream"):
            return httpx.Response(200, content=aws_event_stream(stream_events(reply)), headers={"content-type": "application/vnd.amazon.eventstream"})
        if body.get("stream"):
            return httpx.Response(200, text=sse(stream_events(reply)), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=message(reply))

    def _llm(self, text, parts):
        """The translated route: one tool call, then text, as chat completion chunks."""
        def handler(req):
            body = json.loads(req.content)
            self.llm_bodies.append(body)
            reply = (self.replies.pop(0) if len(self.replies) > 1 else self.replies[0])[0]
            if reply["type"] == "text":
                deltas, finish = [{"content": p} for p in reply["text"].partition(" ") if p], "stop"
            else:
                deltas, finish = [{"tool_calls": [{"index": 0, "id": "call_1", "type": "function", "function": {
                    "name": reply["name"], "arguments": json.dumps(reply["input"])}}]}], "tool_calls"
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, text="".join(
                "data: " + json.dumps({"id": "s", "object": "chat.completion.chunk", "created": 1, "model": "m",
                                       "choices": [{"index": 0, "delta": d, "finish_reason": f}]}) + "\n\n"
                for d, f in [*((d, None) for d in deltas), ({}, finish)]) + "data: [DONE]\n\n")
        return handler


def post_messages(client, body, path="/v1/messages"):
    """`caching` is off so one test never reads another's reply."""
    return client.post(path, headers=AUTH, json={"caching": False, **body})


def wire_message(wire):
    """What a client reconstructs from the event stream: its content blocks."""
    blocks = {}
    for frame in filter(None, wire.split("\n\n")):
        name, data = frame.split("\n", 1)
        e = json.loads(data.removeprefix("data: "))
        assert name == f"event: {e['type']}"
        if e["type"] == "content_block_start":
            blocks[e["index"]] = {**e["content_block"], "_json": ""}
        elif e["type"] == "content_block_delta":
            for k, v in e["delta"].items():
                if k != "type":
                    k = "_json" if k == "partial_json" else k
                    blocks[e["index"]][k] = blocks[e["index"]].get(k, "") + v
    for b in blocks.values():
        raw = b.pop("_json")
        if raw:
            b["input"] = json.loads(raw)
    return [blocks[i] for i in sorted(blocks)]


def live_module(monkeypatch, **limits):
    """Change limits in the module instance the running proxy loaded, which is not the one `import` returns."""
    guard = next(c for c in litellm.callbacks if type(c).__name__ == "CKSecureBedrockGuardrail")
    for k, v in limits.items():
        monkeypatch.setitem(type(guard).async_pre_call_hook.__globals__, k, v)


@pytest.mark.parametrize("model", ["claude", "claude-bedrock", "bridged"])
def test_claude_code_tool_loop_is_scanned_in_full_and_completes(proxy, model):
    client, _ = proxy
    call = tool_use({"file_path": "/synthetic/hello.txt", "limit": 20})
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r, [call], [text("synthetic summary")])
        first = post_messages(client, claude_code(model=model))
        assert first.status_code == 200, first.text
        (got,) = wire_message(first.text)
        assert (got["type"], got["name"], got["input"]) == ("tool_use", "Read", call["input"])
        ((source, asked), (out_source, answered)) = e.scans
        assert (source, out_source) == ("INPUT", "OUTPUT")
        for expected in ("You are a synthetic agent", "Follow the synthetic rules", "synthetic session notes", "Read hello.txt", "Reads a synthetic file",
                         "Absolute synthetic path", "raw", "Placeholder"):
            assert expected in asked
        assert UUID not in asked  # identifiers and enumerations are classified, not scanned
        assert "/synthetic/hello.txt" in answered and "20" in answered

        e.scans.clear()
        second = post_messages(client, claude_code({"role": "assistant", "content": [call]},
                                                   {"role": "user", "content": [tool_result("synthetic file body", **CACHED)]}, model=model))
    assert second.status_code == 200 and [b["text"] for b in wire_message(second.text)] == ["synthetic summary"]
    assert "synthetic file body" in e.scans[0][1] and "/synthetic/hello.txt" in e.scans[0][1] and "synthetic summary" in e.scans[1][1]
    assert len(e.sent) + len(e.llm_bodies) == 2


def _nested(**kw):
    return {"model": "claude", "max_tokens": 9, "messages": [{"role": "user", "content": "hello"}], **kw}


DENIED_INPUTS = {
    "system-string": _nested(system="BLOCKME"),
    "system-block": claude_code(system=[text("fine"), text("BLOCKME")]),
    "mid-conversation-system": claude_code({"role": "system", "content": "BLOCKME"}),
    "tool-description": claude_code(tools=[{**READ_TOOL, "description": "BLOCKME"}]),
    "tool-name": claude_code(tools=[{**READ_TOOL, "name": "BLOCKME"}]),
    "schema-description": claude_code(tools=[{**READ_TOOL, "input_schema": {"type": "object", "properties": {"a": {"type": "string", "description": "BLOCKME"}}}}]),
    "schema-property-name": claude_code(tools=[{**READ_TOOL, "input_schema": {"type": "object", "properties": {"BLOCKME": {"type": "string"}}}}]),
    "schema-enum": claude_code(tools=[{**READ_TOOL, "input_schema": {"type": "object", "properties": {"a": {"enum": ["x", "BLOCKME"]}}}}]),
    "tool-unknown-field": claude_code(tools=[{**READ_TOOL, "input_examples": [{"file_path": "BLOCKME"}]}]),
    "tool-argument": claude_code({"role": "assistant", "content": [tool_use({"deep": [{"q": "BLOCKME"}]})]}, {"role": "user", "content": [tool_result("ok")]}),
    "tool-argument-key": claude_code({"role": "assistant", "content": [tool_use({"BLOCKME": 1})]}, {"role": "user", "content": [tool_result("ok")]}),
    "tool-call-name": claude_code({"role": "assistant", "content": [tool_use({}, name="BLOCKME")]}, {"role": "user", "content": [tool_result("ok")]}),
    "tool-result-string": claude_code({"role": "assistant", "content": [tool_use({})]}, {"role": "user", "content": [tool_result("BLOCKME")]}),
    "tool-result-error": claude_code({"role": "assistant", "content": [tool_use({})]}, {"role": "user", "content": [tool_result("BLOCKME", is_error=True)]}),
    "tool-result-blocks": claude_code({"role": "assistant", "content": [tool_use({})]}, {"role": "user", "content": [tool_result([text("ok"), text("BLOCKME")])]}),
    "tool-reference": claude_code({"role": "assistant", "content": [tool_use({})]},
                                  {"role": "user", "content": [tool_result([{"type": "tool_reference", "tool_name": "BLOCKME"}])]}),
    "identifier-that-is-text": claude_code({"role": "assistant", "content": [tool_use({}, id="please BLOCKME")]},
                                           {"role": "user", "content": [tool_result("ok", id="please BLOCKME")]}),
    "thinking": claude_code({"role": "assistant", "content": [{"type": "thinking", "thinking": "BLOCKME", "signature": "c2ln"}, text("ok")]}, {"role": "user", "content": "go"}),
    "thinking-signature": claude_code({"role": "assistant", "content": [{"type": "thinking", "thinking": "", "signature": "BLOCKME"}, text("ok")]},
                                      {"role": "user", "content": "go"}),
    "user-id": claude_code(metadata={"user_id": "BLOCKME"}),
    "user-id-json": claude_code(metadata={"user_id": '{"device_id":"BLOCKME"}'}),
    "stop-sequence": _nested(stop_sequences=["BLOCKME"]),
    "tool-choice": claude_code(tool_choice={"type": "tool", "name": "BLOCKME"}),
    "structured-output-schema": claude_code(output_config={"effort": "medium", "format": {"type": "json_schema", "schema": {"description": "BLOCKME"}}}),
    "unknown-top-level-field": _nested(synthetic_field={"prompt": "BLOCKME"}),
    "name-under-a-counter": _nested(temperature={"BLOCKME": 1}),
    "number-under-a-counter": _nested(top_k={"x": ["BLOCKME", 5]}),
    "enumeration-that-is-text": claude_code(output_config={"effort": "BLOCKME"}),
}


@pytest.mark.parametrize("body", DENIED_INPUTS.values(), ids=DENIED_INPUTS.keys())
def test_denied_text_anywhere_in_a_messages_request_never_reaches_the_model(proxy, body):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        resp = post_messages(client, body)
    assert resp.status_code == 400 and "Violated guardrail policy" in resp.text, resp.text
    assert e.sent == [] and [s for s, _ in e.scans] == ["INPUT"]


IMAGE = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}


@pytest.mark.parametrize("body", [
    _nested(messages=[{"role": "user", "content": [text("look"), IMAGE]}]),
    claude_code({"role": "assistant", "content": [tool_use({})]}, {"role": "user", "content": [tool_result([text("ok"), IMAGE])]}),
    claude_code({"role": "assistant", "content": [tool_use({})]}, {"role": "user", "content": [tool_result(IMAGE)]}),
    _nested(messages=[{"role": "user", "content": [text("read"), {"type": "document", "source": {"type": "url", "url": "https://x.invalid"}}]}]),
    claude_code({"role": "assistant", "content": [{"type": "redacted_thinking", "data": "AAAA"}, text("ok")]}, {"role": "user", "content": "go"}),
    claude_code({"role": "assistant", "content": [{"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {}}]}),
    claude_code(tools=[{"type": "web_search_20250305", "name": "web_search"}]),
    claude_code(tools=[{"name": "Read"}]),
    claude_code(mcp_servers=[{"type": "url", "url": "https://x.invalid", "name": "x"}]),
    claude_code(container={"skills": [{"type": "custom", "skill_id": "x"}]}),
    claude_code(context_management={"edits": [{"type": "compact_20260112"}]}),
    _nested(system=[IMAGE]),
    claude_code({"role": "assistant", "content": [tool_use("not an object")]}),
    _nested(messages=[{"role": "user", "content": "  "}]),
    _nested(messages=[{"role": "user", "content": {"type": "text", "text": "hello"}}]),
], ids=["image", "image-in-tool-result", "image-as-tool-result", "document", "redacted-thinking", "server-tool-call", "server-tool", "tool-without-schema", "remote-mcp",
        "container", "provider-compaction", "system-image", "tool-input-not-an-object", "nothing-to-scan", "content-not-a-list"])
def test_messages_shapes_that_cannot_be_scanned_are_refused(proxy, body):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        resp = post_messages(client, body)
    assert resp.status_code == 400 and "ck_guardrail_unscannable_content" in resp.text, resp.text
    assert e.sent == [] and e.scans == []


@pytest.mark.parametrize("limits", [{"MAX_INPUT_CHARS": 200}, {"MAX_NODES": 10}, {"MAX_DEPTH": 2}])
def test_a_messages_request_beyond_the_scan_limits_is_refused(proxy, monkeypatch, limits):
    client, _ = proxy
    live_module(monkeypatch, **limits)
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        resp = post_messages(client, claude_code())
    assert resp.status_code == 413 and "ck_guardrail_payload_too_large" in resp.text, resp.text
    assert e.sent == [] and e.scans == []


DENIED_OUTPUTS = {
    "text": [text("fine"), text(f"here it is {PII}")],
    "tool-argument": [text("fine"), tool_use({"command": [{"value": PII}]})],
    "tool-argument-key": [tool_use({PII: 1})],
    "tool-name": [tool_use({}, name="BLOCKME")],
    "thinking": [{"type": "thinking", "thinking": PII, "signature": "c2ln"}, text("fine")],
}


@pytest.mark.parametrize("stream", [True, False], ids=["stream", "whole"])
@pytest.mark.parametrize("blocks", DENIED_OUTPUTS.values(), ids=DENIED_OUTPUTS.keys())
def test_denied_messages_output_releases_no_part_of_the_reply(proxy, blocks, stream):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r, blocks)
        resp = post_messages(client, claude_code(stream=stream))
    assert "Violated guardrail policy" in resp.text and (stream or resp.status_code == 400), resp.text
    for leaked in ("SSN", "6789", "fine", "message_start", "content_block", "tool_use"):
        assert leaked not in resp.text
    assert [s for s, _ in e.scans] == ["INPUT", "OUTPUT"]


def test_escaped_tool_arguments_are_scanned_as_the_text_the_client_will_decode(proxy):
    client, _ = proxy
    escaped = "".join(f"\\u{ord(c):04x}" for c in PII)
    events = stream_events([tool_use({})], pieces=1)
    events[2]["delta"]["partial_json"] = '{"q": "%s"}' % escaped
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r, raw=sse(events).encode())
        resp = post_messages(client, claude_code())
    assert "Violated guardrail policy" in resp.text and "content_block" not in resp.text
    assert PII in e.scans[-1][1]


@pytest.mark.parametrize("verdict", ["allowed", "denied"])
def test_a_request_the_service_only_takes_in_pieces_is_still_scanned_to_the_end(proxy, verdict):
    client, _ = proxy

    def limited(source, scanned):
        if len(scanned) > 20_000:
            return httpx.Response(400, json={"message": "Input is too long: the maximum input size in text units was exceeded"})
        return Edges.default_verdict(source, scanned)
    turns = [
        {"role": "assistant", "content": [tool_use({})]},
        {"role": "user", "content": [tool_result("synthetic line " * 1000)]},
        *({"role": "user", "content": "synthetic line " * 1000} for _ in range(5)),
        {"role": "user", "content": "BLOCKME" if verdict == "denied" else "go on"},
    ]
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        e.verdict = limited
        resp = post_messages(client, claude_code(*turns))
    assert sum(len(t) for s, t in e.scans if s == "INPUT" and len(t) <= 20_000) > 90_000 or verdict == "denied"
    assert len(e.sent) == (1 if verdict == "allowed" else 0)
    assert ("Violated guardrail policy" in resp.text) == (verdict == "denied"), resp.text[:300]


def _edited(change, blocks=None):
    events = stream_events(blocks or [text("partial reply"), tool_use({"q": "partial args"})])
    return sse(change(events) or events).encode()


BROKEN_STREAMS = {
    "cut-before-message-stop": _edited(lambda ev: ev[:-1]),
    "cut-inside-a-block": _edited(lambda ev: ev[:3]),
    "cut-inside-a-frame": _edited(lambda ev: None)[:-25],
    "delta-without-start": _edited(lambda ev: ev[:1] + ev[2:]),
    "content-after-stop": _edited(lambda ev: ev + ev[1:3]),
    "unknown-block": _edited(lambda ev: None, [{"type": "server_tool_use", "id": "srvtoolu_1", "name": "web_search", "input": {}}]),
    "unknown-event": _edited(lambda ev: ev[:1] + [{"type": "novel_event", "text": "partial reply"}] + ev[1:]),
    "wrong-delta-for-block": _edited(lambda ev: ev[2]["delta"].update(type="input_json_delta", partial_json="{}")),
    "arguments-not-json": _edited(lambda ev: ev[:-4] + ev[-3:]),
    "duplicate-argument": sse(stream_events([tool_use({"q": "x"})], pieces=1)).encode().replace(b'\\"x\\"', b'\\"partial args\\", \\"q\\": \\"x\\"'),
    "duplicate-event-key": _edited(lambda ev: None).replace(b'"text_delta", "text"', b'"text_delta", "text": "partial hidden", "text"', 1),
    "event-name-mismatch": _edited(lambda ev: None).replace(b"event: content_block_start", b"event: ping", 1),
    "unknown-frame-field": _edited(lambda ev: None).replace(b"event: message_stop", b"note: partial\nevent: message_stop"),
    "not-utf8": _edited(lambda ev: None).replace(b"message_stop\"", b"message_stop\xff\"", 1),
    "upstream-error-event": _edited(lambda ev: ev[:3] + [{"type": "error", "error": {"type": "overloaded_error", "message": "partial upstream detail"}}]),
}


@pytest.mark.parametrize("raw", BROKEN_STREAMS.values(), ids=BROKEN_STREAMS.keys())
def test_a_messages_stream_that_cannot_be_rebuilt_is_withheld(proxy, raw):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r, raw=raw)
        resp = post_messages(client, claude_code())
    assert "ck_guardrail_" in resp.text and resp.status_code >= 400, resp.text
    assert "partial" not in resp.text and "content_block" not in resp.text
    assert [s for s, _ in e.scans] == ["INPUT"]


@pytest.mark.parametrize("limits,code", [
    ({"MAX_STREAM_BYTES": 500}, "ck_guardrail_response_too_large"), ({"MAX_OUTPUT_CHARS": 20}, "ck_guardrail_response_too_large"),
    ({"STREAM_SECONDS": 0}, "ck_guardrail_unavailable")])
def test_a_messages_stream_beyond_the_limits_is_withheld(proxy, monkeypatch, limits, code):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        ClaudeEdges(r, [text("withheld " * 40), tool_use({"q": "withheld"})])
        live_module(monkeypatch, **limits)
        resp = post_messages(client, claude_code())
    assert code in resp.text and resp.status_code >= 400, resp.text
    assert "withheld " not in resp.text and "content_block" not in resp.text


def test_nothing_is_yielded_until_the_verdict_and_an_endless_stream_is_cut(monkeypatch, tmp_path):
    import ck_secure_guardrails as ck
    from litellm.proxy._types import UserAPIKeyAuth

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    log = []

    async def upstream(repeat=1):
        for frame in sse(stream_events([text("hello"), tool_use({"q": "x"})])).encode().split(b"\n\n")[:-1] * repeat:
            log.append("read")
            yield frame + b"\n\n"

    async def scan(**kw):
        log.append("scan")
        return {"action": "NONE"}

    async def run(stream):
        g = _guardrail()
        monkeypatch.setattr(g, "make_bedrock_api_request", scan)
        async for _ in g.async_post_call_streaming_iterator_hook(UserAPIKeyAuth(), stream, {"messages": []}):
            log.append("yield")

    asyncio.run(run(upstream()))
    assert log.count("scan") == 1 and "yield" in log
    assert "yield" not in log[:log.index("scan")] and "read" not in log[log.index("scan"):]

    log.clear()
    monkeypatch.setattr(ck, "MAX_STREAM_BYTES", 5000)
    with pytest.raises(Exception, match="ck_guardrail_response_too_large"):
        asyncio.run(run(upstream(repeat=10_000)))
    assert "yield" not in log and "scan" not in log and len(log) < 200  # it stopped reading, it did not buffer the rest


class Stalling(httpx.AsyncByteStream):
    """An upstream body that sends `head` and then nothing."""

    def __init__(self, head):
        self.head, self.closed = head, False

    async def __aiter__(self):
        try:
            for part in self.head:
                yield part
            await asyncio.sleep(8)
        except asyncio.CancelledError:  # where httpcore drops the connection
            self.closed = True
            raise


@pytest.mark.parametrize("pings", [False, True], ids=["headers-not-sent", "after-a-keepalive-ping"])
@pytest.mark.parametrize("head", [[], [sse(stream_events([text("withheld")])[:3]).encode()]], ids=["first-item", "later-item"])
def test_a_stalled_messages_stream_is_cut_wherever_it_stalls(proxy, monkeypatch, head, pings):
    import time

    client, _ = proxy
    live_module(monkeypatch, STREAM_SECONDS=0.5)
    if pings:
        monkeypatch.setattr(litellm, "anthropic_sse_ping_interval_seconds", 0.1)
    body = Stalling(head)
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        r.routes[2].mock(side_effect=lambda _: httpx.Response(200, stream=body, headers={"content-type": "text/event-stream"}))
        started = time.monotonic()
        resp = post_messages(client, claude_code())
    assert time.monotonic() - started < 5 and body.closed
    assert "ck_guardrail_unavailable" in resp.text and "withheld" not in resp.text and "content_block" not in resp.text
    assert resp.status_code == (200 if pings else 503) and ("event: ping" in resp.text) == pings
    assert [s for s, _ in e.scans] == ["INPUT"]


@pytest.mark.parametrize("limit", [{"MAX_STREAM_BYTES": 300}, {"STREAM_SECONDS": 0.2}], ids=["size", "time"])
def test_observe_mode_stops_buffering_at_the_limit_and_still_delivers_everything(monkeypatch, tmp_path, limit):
    import ck_secure_guardrails as ck
    from litellm.proxy._types import UserAPIKeyAuth

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    for k, v in limit.items():
        monkeypatch.setattr(ck, k, v)
    frames = [f + b"\n\n" for f in sse(stream_events([text("hello " * 20)])).encode().split(b"\n\n")[:-1]]
    read, released_at = [], []

    async def upstream():
        for i, f in enumerate(frames):
            if i == 3 and "STREAM_SECONDS" in limit:
                await asyncio.sleep(0.6)
            read.append(f)
            yield f

    async def run(data):
        out = []
        async for c in _guardrail(mode="observe").async_post_call_streaming_iterator_hook(UserAPIKeyAuth(), upstream(), data):
            released_at.append(len(read))
            out.append(c)
        return out
    data = {"messages": [], "metadata": {}}
    assert asyncio.run(run(data)) == frames
    assert released_at[0] < len(frames)  # it did not wait for the end
    assert data["metadata"]["ck_guardrail"]["output"] == "error"  # not scanned, and recorded as such


@pytest.mark.parametrize("failure", [
    httpx.Response(500, json={"message": "internal"}), httpx.Response(200, json={"Output": {"__type": "x#InternalException"}}),
    httpx.Response(200, json={}), httpx.ConnectError("down")], ids=["http_500", "exception_in_200", "no_verdict_in_200", "network"])
@pytest.mark.parametrize("source", ["INPUT", "OUTPUT"])
def test_guardrail_failure_on_messages_fails_closed_in_both_directions(proxy, failure, source):
    client, _ = proxy

    def verdict(src, scanned):
        if src != source:
            return Edges.default_verdict(src, scanned)
        if isinstance(failure, Exception):
            raise failure
        return failure
    for stream in (True, False):
        with respx.mock(assert_all_called=False) as r:
            e = ClaudeEdges(r, [text("withheld"), tool_use({"q": "withheld"})])
            e.verdict = verdict
            resp = post_messages(client, claude_code(stream=stream))
        assert resp.status_code == 503 and "ck_guardrail_unavailable" in resp.text, resp.text
        assert "withheld" not in resp.text and "Violated guardrail policy" not in resp.text
        assert len(e.sent) == (0 if source == "INPUT" else 1)


EMAIL = "my email a@b.co"


def test_text_only_messages_keep_masking_in_place(proxy):
    client, _ = proxy
    body = _nested(system=[text("fine"), text(EMAIL)], metadata={"user_id": "a@b.co"}, messages=[
        {"role": "user", "content": EMAIL}, {"role": "assistant", "content": [text("fine"), text(EMAIL)]}, {"role": "user", "content": "go on"}])
    for stream in (True, False):
        with respx.mock(assert_all_called=False) as r:
            e = ClaudeEdges(r, [text("untouched"), text(EMAIL)])
            resp = post_messages(client, {**body, "stream": stream})
        assert resp.status_code == 200, resp.text
        ((_, sent),) = e.sent
        assert "a@b.co" not in json.dumps(sent)
        assert sent["system"][1]["text"] == sent["messages"][0]["content"] == sent["messages"][1]["content"][1]["text"] == "my email {EMAIL}"
        assert sent["system"][0]["text"] == "fine" and sent["messages"][2]["content"] == "go on"
        blocks = wire_message(resp.text) if stream else resp.json()["content"]
        assert [b["text"] for b in blocks] == ["untouched", "my email {EMAIL}"] and "a@b.co" not in resp.text


@pytest.mark.parametrize("stream", [True, False], ids=["stream", "whole"])
def test_masking_a_tool_exchange_is_refused_instead_of_rewriting_it(proxy, stream):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        asked = post_messages(client, claude_code({"role": "assistant", "content": [tool_use({})]},
                                                  {"role": "user", "content": [tool_result(EMAIL)]}, stream=stream))
    assert asked.status_code == 400 and "ck_guardrail_unmaskable_content" in asked.text and e.sent == []
    with respx.mock(assert_all_called=False) as r:
        ClaudeEdges(r, [text("withheld"), tool_use({"to": EMAIL})])
        answered = post_messages(client, claude_code(stream=stream))
    assert answered.status_code == 400 and "ck_guardrail_unmaskable_content" in answered.text
    assert "withheld" not in answered.text and "a@b.co" not in answered.text and "EMAIL" not in answered.text


@pytest.mark.parametrize("outputs", [[], [{"text": "my email {EMAIL}"}], [{"text": None}] * 3])
def test_masked_text_that_does_not_line_up_with_what_was_scanned_is_refused(proxy, outputs):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        e.verdict = lambda source, scanned: httpx.Response(200, json={"action": "GUARDRAIL_INTERVENED", "outputs": outputs, "assessments": [
            {"sensitiveInformationPolicy": {"piiEntities": [{"type": "EMAIL", "action": "ANONYMIZED"}]}}]})
        resp = post_messages(client, _nested(system="one", messages=[{"role": "user", "content": [text("two"), text(EMAIL)]}]))
    assert resp.status_code == 400 and "ck_guardrail_unmaskable_content" in resp.text and e.sent == []


def test_counting_tokens_never_sends_the_conversation_to_the_provider(proxy):
    """The pinned count_tokens route runs no guardrail hook and forwards the whole conversation upstream."""
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        for model in ("claude", "claude-bedrock"):
            resp = client.post("/v1/messages/count_tokens", headers=AUTH, json={"model": model, "messages": [{"role": "user", "content": "please BLOCKME"}]})
            assert resp.status_code == 200 and resp.json()["input_tokens"] > 0
        for path in ("/bedrock/v1/messages/count_tokens", f"/bedrock/model/{BEDROCK_MODEL}/count-tokens"):
            resp = client.post(path, headers=AUTH, json={"model": "claude-bedrock", "messages": [{"role": "user", "content": "please BLOCKME"}]})
            assert resp.status_code == 400 and "ck_guardrail_unsupported_route" in resp.text, resp.text
    assert e.sent == []


def test_observe_mode_records_messages_verdicts_and_changes_nothing(proxy):
    from litellm.proxy._types import UserAPIKeyAuth

    g = _guardrail(mode="observe")
    asked = claude_code({"role": "user", "content": "please BLOCKME"})
    asked["proxy_server_request"] = {"body": dict(asked)}
    reply, frames = message([text(PII)]), [sse(stream_events([tool_use({"q": PII})])).encode()]

    async def run():
        data = await g.async_pre_call_hook(UserAPIKeyAuth(), None, asked, "anthropic_messages")
        whole = await g.async_post_call_success_hook({**data, "metadata": {}}, UserAPIKeyAuth(), reply)

        async def upstream():
            for f in frames:
                yield f
        return data, whole, [c async for c in g.async_post_call_streaming_iterator_hook(UserAPIKeyAuth(), upstream(), data)]
    with respx.mock(assert_all_called=False) as r:
        ClaudeEdges(r)
        data, whole, released = asyncio.run(run())
    assert data["messages"][-1]["content"] == "please BLOCKME" and released == frames and (whole or reply)["content"] == [text(PII)]
    assert data["metadata"]["ck_guardrail"]["input"] == data["metadata"]["ck_guardrail"]["output"] == "would_block"


# ----------------------------------------------------------------------------- every guardrail answer is judged on its own


def answer(action="NONE", outputs=(), **policies):
    return {"action": action, "outputs": [{"text": t} for t in outputs], "assessments": [policies] if policies else []}


INTERVENED, SENSITIVE = "GUARDRAIL_INTERVENED", {"piiEntities": [{"type": "EMAIL", "match": "a@b.co", "action": "ANONYMIZED"}]}
NO_VERDICT = {  # one item was scanned; the answer does not say, or contradicts itself
    "empty": {}, "null-action": {"action": None, "outputs": [], "assessments": []}, "unknown-action": answer("ALLOW"), "not-an-object": [],
    "outputs-without-an-intervention": answer(outputs=["REWRITTEN"]), "legacy-output-without-an-intervention": {"action": "NONE", "output": [{"text": "REWRITTEN"}]},
    "anonymized-without-an-intervention": answer(sensitiveInformationPolicy=SENSITIVE), "assessments-not-a-list": {**answer(), "assessments": {"a": 1}},
    "assessment-not-an-object": {**answer(), "assessments": ["x"]}, "policy-not-an-object": answer(topicPolicy=["x"]), "outputs-not-a-list": {**answer(), "outputs": {"text": "x"}},
}
POLICY_BLOCK = {  # an intervention is masked only when every policy that acted says ANONYMIZED
    "no-assessments": answer(INTERVENED, ["REWRITTEN"]), "no-action-in-the-assessment": answer(INTERVENED, ["REWRITTEN"], topicPolicy={"topics": [{"name": "t"}]}),
    "only-inactive-policies": answer(INTERVENED, ["REWRITTEN"], sensitiveInformationPolicy={"piiEntities": [{"type": "EMAIL", "action": "NONE"}]}),
    "unknown-policy-action": answer(INTERVENED, ["REWRITTEN"], sensitiveInformationPolicy={"regexes": [{"name": "r", "action": "REPLACED"}]}),
    "masking-from-another-policy": answer(INTERVENED, ["REWRITTEN"], wordPolicy={"customWords": [{"match": "w", "action": "ANONYMIZED"}]}),
    "masking-next-to-an-unknown-policy": answer(INTERVENED, ["REWRITTEN"], sensitiveInformationPolicy=SENSITIVE, futurePolicy={"items": [{"action": "DENIED"}]}),
    "block-in-an-unknown-policy": answer(INTERVENED, ["REWRITTEN"], futurePolicy={"items": [{"action": "BLOCKED"}]}),
    "block-without-an-intervention": answer(topicPolicy={"topics": [{"name": "t", "action": "BLOCKED"}]}),
}
PIECE = "synthetic line " * 1000


def in_pieces(client, route, edges, odd, where):
    # Two long items the service only takes one at a time; the item starting with `where` gets the answer under test.
    def verdict(source, scanned):
        if source == "INPUT" and len(scanned) > 20_000:
            return httpx.Response(400, json={"message": "Input is too long: the maximum input size in text units was exceeded"})
        return httpx.Response(200, json=odd) if source == "INPUT" and scanned.startswith(where) else answer()
    edges.verdict = verdict
    turns = [{"role": "user", "content": "first " + PIECE}, {"role": "user", "content": "second " + PIECE}]
    if route == "chat":
        return client.post("/chat/completions", headers=AUTH, json={"model": "m", "caching": False, "messages": turns})
    return post_messages(client, _nested(messages=turns))


def upstream_calls(e):
    return e.llm_bodies + getattr(e, "sent", [])


@pytest.mark.parametrize("route", ["chat", "messages"])
@pytest.mark.parametrize("source", ["INPUT", "OUTPUT"])
def test_rejects_a_text_item_that_the_service_cannot_scan_whole(proxy, route, source):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as respx_mock:
        edges = (Edges if route == "chat" else ClaudeEdges)(respx_mock)
        edges.verdict = lambda side, _: (
            httpx.Response(400, json={"message": "Input is too long"}) if side == source else answer()
        )
        body = {"messages": [{"role": "user", "content": "Synthetic request"}], "stream": False}
        if route == "chat":
            response = client.post("/chat/completions", headers=AUTH, json={"model": "m", "caching": False, **body})
        else:
            response = post_messages(client, _nested(**body))

    assert response.status_code == 413 and "ck_guardrail_payload_too_large" in response.text
    sides = [side for side, _ in edges.scans]
    assert sides[0] == "INPUT" and sides[-1] == source
    if source == "INPUT":
        assert len(sides) == 1
    assert len(upstream_calls(edges)) == (0 if source == "INPUT" else 1)


@pytest.mark.parametrize("where", ["first", "second"])
@pytest.mark.parametrize("route", ["chat", "messages"])
def test_one_bad_answer_among_good_ones_is_never_merged_away(proxy, route, where):
    client, _ = proxy
    for name, odd in {**NO_VERDICT, **POLICY_BLOCK}.items():
        with respx.mock(assert_all_called=False) as r:
            e = (Edges if route == "chat" else ClaudeEdges)(r)
            resp = in_pieces(client, route, e, odd, where)
        assert upstream_calls(e) == [], name
        assert "REWRITTEN" not in resp.text, name
        if name in NO_VERDICT:
            assert resp.status_code == 503 and "ck_guardrail_unavailable" in resp.text and "Violated" not in resp.text, (name, resp.text)
        else:
            assert resp.status_code == 400 and "Violated guardrail policy" in resp.text, (name, resp.text)


@pytest.mark.parametrize("route", ["chat", "messages"])
def test_a_mask_in_one_piece_lands_on_its_own_message(proxy, route):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = (Edges if route == "chat" else ClaudeEdges)(r)
        resp = in_pieces(client, route, e, answer(INTERVENED, ["second {MASKED}"], sensitiveInformationPolicy=SENSITIVE), "second")
    assert resp.status_code == 200, resp.text
    sent = (e.llm_bodies or [b for _, b in e.sent])[0]["messages"]
    assert [m["content"] for m in sent] == ["first " + PIECE, "second {MASKED}"]


@pytest.mark.parametrize("outputs", [[], ["one", "two"]], ids=["none", "too-many"])
def test_chat_masks_that_do_not_line_up_are_refused(proxy, outputs):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        e.verdict = lambda source, scanned: answer(INTERVENED, outputs, sensitiveInformationPolicy=SENSITIVE)
        resp = chat(client, EMAIL)
    assert resp.status_code == 400 and "ck_guardrail_unmaskable_content" in resp.text and e.llm_bodies == []


@pytest.mark.parametrize("stream", [True, False], ids=["stream", "whole"])
@pytest.mark.parametrize("odd,shown", [(NO_VERDICT["empty"], "ck_guardrail_unavailable"), (NO_VERDICT["outputs-without-an-intervention"], "ck_guardrail_unavailable"),
                                       (POLICY_BLOCK["no-assessments"], "Violated guardrail policy")], ids=["no-verdict", "unasked-rewrite", "unexplained"])
def test_chat_output_needs_an_explicit_verdict(proxy, odd, shown, stream):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r, llm_text="withheld")
        e.verdict = lambda source, scanned: answer() if source == "INPUT" else httpx.Response(200, json=odd)
        resp = chat(client, "hello there", stream=stream)
    assert shown in resp.text and "withheld" not in resp.text and "REWRITTEN" not in resp.text and len(e.llm_bodies) == 1


# ----------------------------------------------------------------------------- client fallbacks


HIDDEN = [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]
FALLBACKS = {
    "messages-override": {"fallbacks": [{"model": "m", "messages": [{"role": "user", "content": "synthetic replacement"}]}]},
    "unscannable-override": {"fallbacks": [{"model": "m", "messages": HIDDEN}]}, "nested": {"fallbacks": [{"m": [{"model": "m", "messages": HIDDEN}]}]},
    "extra-parameter": {"fallbacks": [{"model": "m", "extra_body": {"messages": HIDDEN}}]}, "not-a-list": {"fallbacks": {"model": "m"}},
    "context-window": {"context_window_fallbacks": [{"m": [{"model": "m", "messages": HIDDEN}]}]}, "number": {"fallbacks": [1]},
    "content-policy": {"content_policy_fallbacks": [{"m": [{"model": "m", "messages": HIDDEN}]}]}, "null-model": {"fallbacks": [{"model": None}]},
    "router-settings": {"router_settings_override": {"fallbacks": [{"m": [{"model": "m", "messages": HIDDEN}]}]}},
    "extra-body": {"extra_body": {"messages": HIDDEN}},
}


@pytest.mark.parametrize("route", ["chat", "messages"])
@pytest.mark.parametrize("extra", FALLBACKS.values(), ids=FALLBACKS.keys())
def test_a_client_fallback_cannot_carry_a_second_request(proxy, route, extra):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = (Edges if route == "chat" else ClaudeEdges)(r)
        asked = _nested(messages=[{"role": "user", "content": "hello there"}], **extra)
        resp = chat(client, "hello there", **extra) if route == "chat" else post_messages(client, asked)
    assert resp.status_code == 400 and "ck_guardrail_unscannable_content" in resp.text, resp.text
    assert upstream_calls(e) == [] and e.scans == []


@pytest.mark.parametrize("names", [["m"], [{"model": "m"}], [{"claude": ["m"]}]], ids=["name", "model", "mapping"])
def test_a_fallback_that_only_names_models_still_works(proxy, names):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = ClaudeEdges(r)
        whole = chat(client, "hello there", stream=True, fallbacks=names)
        asked = post_messages(client, _nested(messages=[{"role": "user", "content": "hello there"}], fallbacks=names))
    assert whole.status_code == asked.status_code == 200 and len(e.llm_bodies) == len(e.sent) == 1, asked.text


# ----------------------------------------------------------------------------- chat completions carry text only


FUNCTION = {"name": "synthetic_tool", "description": "Synthetic", "parameters": {"type": "object", "properties": {}}}
CALL = {"id": "call_1", "type": "function", "function": {"name": "synthetic_tool", "arguments": "{}"}}
USER = {"role": "user", "content": "hello there"}
CHAT_TOOL_INPUTS = {
    "tools": {"tools": [{"type": "function", "function": FUNCTION}]}, "functions": {"functions": [FUNCTION]},
    "tools-as-text": {"tools": "synthetic"}, "named-tool-choice": {"tool_choice": {"type": "function", "function": {"name": "synthetic_tool"}}},
    "named-function-call": {"function_call": {"name": "synthetic_tool"}}, "web-search": {"web_search_options": {"user_location": {"type": "approximate"}}},
    "json-schema": {"response_format": {"type": "json_schema", "json_schema": {"name": "n", "schema": {"type": "object"}}}},
    "audio": {"modalities": ["text", "audio"], "audio": {"voice": "v", "format": "wav"}}, "prediction": {"prediction": {"type": "content", "content": "synthetic"}},
    "tool-call-next-to-text": {"messages": [USER, {"role": "assistant", "content": "calling", "tool_calls": [CALL]}, USER]},
    "tool-call-alone": {"messages": [USER, {"role": "assistant", "content": None, "tool_calls": [CALL]}, USER]},
    "function-call-next-to-text": {"messages": [USER, {"role": "assistant", "content": "calling", "function_call": CALL["function"]}, USER]},
    "tool-result": {"messages": [USER, {"role": "tool", "tool_call_id": "call_1", "content": "synthetic result"}]},
    "function-result": {"messages": [USER, {"role": "function", "name": "synthetic_tool", "content": "synthetic result"}]},
    "reasoning": {"messages": [USER, {"role": "assistant", "content": "hi", "reasoning_content": "synthetic"}, USER]},
    "unknown-message-field": {"messages": [{**USER, "attachment": {"text": "synthetic"}}]}, "no-role": {"messages": [{"content": "hello there"}]},
    "text-part-with-a-payload": {"messages": [{"role": "user", "content": [{"type": "text", "text": "hi", "source": {"data": "AAAA"}}]}]},
}


@pytest.mark.parametrize("extra", CHAT_TOOL_INPUTS.values(), ids=CHAT_TOOL_INPUTS.keys())
def test_tool_shaped_chat_input_is_refused(proxy, extra):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = client.post("/chat/completions", headers=AUTH, json={"model": "m", "caching": False, "messages": [USER], **extra})
    assert resp.status_code == 400 and "ck_guardrail_unscannable_content" in resp.text, resp.text
    assert e.llm_bodies == [] and e.scans == []


CHAT_TOOL_OUTPUTS = {
    "tool-call": {"content": None, "tool_calls": [{"index": 0, **CALL}]}, "tool-call-next-to-text": {"content": "withheld", "tool_calls": [{"index": 0, **CALL}]},
    "function-call": {"content": "withheld", "function_call": CALL["function"]}, "reasoning": {"content": "withheld", "reasoning_content": "synthetic reasoning"},
}


@pytest.mark.parametrize("stream", [True, False], ids=["stream", "whole"])
@pytest.mark.parametrize("fields", CHAT_TOOL_OUTPUTS.values(), ids=CHAT_TOOL_OUTPUTS.keys())
def test_tool_shaped_chat_output_is_withheld(proxy, fields, stream):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        e.reply = [{"role": "assistant", **fields}] if stream else {"message": {"role": "assistant", **fields}}
        resp = chat(client, "hello there", stream=stream)
    assert "ck_guardrail_unscannable_content" in resp.text and len(e.llm_bodies) == 1, resp.text
    assert not any(t in resp.text for t in ("withheld", "synthetic_tool", "synthetic reasoning", "call_1"))
    assert stream or resp.status_code == 400


def test_chat_token_probabilities_are_withheld_because_they_repeat_the_unmasked_text(proxy):
    client, _ = proxy
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        e.reply = {"logprobs": {"content": [{"token": "a@b.co", "logprob": -0.1, "bytes": None, "top_logprobs": []}]}}
        resp = chat(client, "hello there", logprobs=True)
    assert resp.status_code == 400 and "ck_guardrail_unscannable_content" in resp.text and "a@b.co" not in resp.text


@pytest.mark.parametrize("stream", [True, False], ids=["stream", "whole"])
def test_plain_text_chat_keeps_its_ordinary_settings(proxy, stream):
    client, _ = proxy
    settings = {"stop": ["END"], "logit_bias": {"50256": -100}, "response_format": {"type": "text"}, "tools": [], "tool_choice": "none", "temperature": 0,
                "user": "synthetic-user", "metadata": {"spend_logs_metadata": {"ck_is_test": True}}, **({"stream_options": {"include_usage": True}} if stream else {})}
    messages = [{"role": "system", "content": [{**text("Be brief"), **CACHED}]}, {"role": "user", "content": "hi", "name": "synthetic_user"},
                {"role": "assistant", "content": "hello", "refusal": None, "annotations": [], "tool_calls": None, "function_call": None}, USER]
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        resp = client.post("/chat/completions", headers=AUTH, json={"model": "m", "caching": False, "stream": stream, "messages": messages, **settings})
    assert resp.status_code == 200 and "the answer" in resp.text, resp.text
    assert [s for s, _ in e.scans] == ["INPUT", "OUTPUT"] and len(e.llm_bodies) == 1


def test_observe_mode_records_tool_shaped_chat_output_and_delivers_it(proxy):
    from litellm.proxy._types import UserAPIKeyAuth
    from litellm.types.utils import Choices, Message, ModelResponse

    g = _guardrail(mode="observe")
    reply = ModelResponse(choices=[Choices(index=0, message=Message(role="assistant", content="hi", tool_calls=[CALL]))])
    data = {"model": "m", "messages": [USER], "metadata": {}}
    with respx.mock(assert_all_called=False) as r:
        e = Edges(r)
        out = asyncio.run(g.async_post_call_success_hook(data, UserAPIKeyAuth(), reply))
    assert out is reply and out.choices[0].message.tool_calls and data["metadata"]["ck_guardrail"]["output"] == "error" and e.scans == []


# ----------------------------------------------------------------------------- errors and logs name the policy, not its findings


VENDOR = ("VENDOR-TOPIC", "VENDOR-MATCH", "VENDOR-MESSAGE", "VENDOR-ERROR")


@pytest.mark.parametrize("route", ["chat", "messages"])
@pytest.mark.parametrize("source", ["INPUT", "OUTPUT"])
@pytest.mark.parametrize("kind", ["blocked", "anonymized", "service-error"])
def test_errors_and_logs_carry_no_assessment_contents(proxy, caplog, route, source, kind):
    import logging

    client, _ = proxy
    found = {"topicPolicy": {"topics": [{"name": "VENDOR-TOPIC", "type": "DENY", "action": "BLOCKED"}]},
             "wordPolicy": {"customWords": [{"match": "VENDOR-MATCH", "action": "BLOCKED"}]}}
    said = {"blocked": answer(INTERVENED, ["VENDOR-MESSAGE"], **found), "service-error": httpx.Response(400, json={"message": "VENDOR-ERROR"}),
            "anonymized": answer(INTERVENED, sensitiveInformationPolicy={"regexes": [{"name": "VENDOR-TOPIC", "match": "VENDOR-MATCH", "regex": "VENDOR-MATCH", "action": "ANONYMIZED"}]})}[kind]
    kept, loggers = [], [logging.getLogger(n) for n in ("LiteLLM Proxy", "LiteLLM", "LiteLLM Router")]

    class Keep(litellm.integrations.custom_logger.CustomLogger):
        async def async_post_call_success_hook(self, data, user_api_key_dict, response):
            kept.append(json.dumps({k: data.get(k) for k in ("metadata", "litellm_metadata")}, default=str))

        async def async_post_call_failure_hook(self, request_data, original_exception, user_api_key_dict, traceback_str=None):
            kept.append(json.dumps({k: request_data.get(k) for k in ("metadata", "litellm_metadata")}, default=str) + str(original_exception) + str(traceback_str))
    keep, levels = Keep(), [log.level for log in loggers]
    litellm.callbacks.append(keep)
    for log in loggers:
        log.addHandler(caplog.handler)
        log.setLevel(logging.DEBUG)
    try:
        with respx.mock(assert_all_called=False) as r:
            ClaudeEdges(r)

            def reported(req):
                asked = json.loads(req.content)
                if asked["source"] != source:
                    return httpx.Response(200, json=answer())
                if isinstance(said, httpx.Response):
                    return said
                return httpx.Response(200, json={**said, "outputs": [{"text": "VENDOR-MESSAGE"}] if kind == "blocked" else [c["text"] for c in asked["content"]]})
            r.routes[1].mock(side_effect=reported)
            body = {"messages": [{"role": "user", "content": f"a fresh question {route} {source} {kind}"}], "stream": False}
            resp = post_messages(client, _nested(**body)) if route == "messages" else client.post("/chat/completions", headers=AUTH, json={"model": "claude", "caching": False, **body})
    finally:
        litellm.callbacks.remove(keep)
        for log, level in zip(loggers, levels):
            log.removeHandler(caplog.handler)
            log.setLevel(level)
    assert resp.status_code == {"blocked": 400, "anonymized": 200, "service-error": 503}[kind], resp.text
    if kind == "blocked":
        assert "ck_guardrail_blocked" in resp.text and "Violated guardrail policy" in resp.text and GID in resp.text
    assert caplog.text and "standard_logging_guardrail_information" in "".join(kept)
    for place in (resp.text, caplog.text, *kept):
        assert not [m for m in VENDOR if m in place], [line for line in place.splitlines() if "VENDOR" in line][:3]


# ----------------------------------------------------------------------------- SDK byte identity (review R3)


def test_startup_requires_the_reviewed_sdk_bytes_not_just_the_version(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    monkeypatch.setattr(ck, "MARKER", str(tmp_path / "marker"))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))
    pin = json.loads((HERE / "litellm-upstream.json").read_text())
    assert ck.sdk_identity_issues(str(HERE / "litellm-upstream.json")) == []  # this venv runs the pinned bytes
    assert ck.startup_check(str(path), apply_probe=lambda *a: None, pin_path=str(HERE / "litellm-upstream.json")) == 0

    tampered = dict(pin, sdk_files_sha256={**pin["sdk_files_sha256"], "integrations/custom_guardrail.py": "0" * 64})
    (tmp_path / "pin.json").write_text(json.dumps(tampered))
    assert ck.sdk_identity_issues(str(tmp_path / "pin.json")) == ["sdk_file_mismatch:integrations/custom_guardrail.py"]
    assert ck.startup_check(str(path), apply_probe=lambda *a: None, pin_path=str(tmp_path / "pin.json")) == 4
    assert ck.startup_check(str(path), apply_probe=lambda *a: None, pin_path=str(tmp_path / "absent.json")) == 4


def test_readiness_requires_the_reviewed_sdk_bytes_even_when_the_binding_is_loaded(tmp_path, monkeypatch):
    import ck_secure_guardrails as ck

    marker = tmp_path / "marker"
    monkeypatch.setattr(ck, "MARKER", str(marker))
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config()))
    p = config()["guardrails"][0]["litellm_params"]
    marker.write_text(json.dumps({"guardrail_id": p["guardrailIdentifier"], "version": p["guardrailVersion"],
                                  "revision": p["ck_binding_revision"], "mode": p["ck_mode"]}))
    pin = json.loads((HERE / "litellm-upstream.json").read_text())
    assert ck.ready(str(path), pin_path=str(HERE / "litellm-upstream.json")) == 0
    pin["sdk_files_sha256"] = {f: "0" * 64 for f in pin["sdk_files_sha256"]}
    (tmp_path / "pin.json").write_text(json.dumps(pin))
    assert ck.ready(str(path), pin_path=str(tmp_path / "pin.json")) == 1
    assert ck.ready(str(path), pin_path=str(tmp_path / "absent.json")) == 1
