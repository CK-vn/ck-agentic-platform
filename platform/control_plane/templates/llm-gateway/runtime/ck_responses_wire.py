"""Validate the bounded wire exchange before LiteLLM normalizes Responses HTTP."""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
from dataclasses import dataclass
import json
import re
from typing import Any
from urllib.parse import urlsplit

import httpx

from ck_responses_parser import MAX_BYTES, ResponsesShapeError, extract_output

MAX_SSE_BYTES = 1024 * 1024
MAX_EVENTS = 4096
RESPONSES_TIMEOUT = 600
PATHS = {"/responses", "/v1/responses", "/openai/v1/responses"}
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_HEADERS = {"authorization", "content-type", "accept", "user-agent", "traceparent", "tracestate"}


class WireError(ValueError):
    def __init__(self, code: str = "ck_guardrail_unreadable_response", status: int = 502):
        self.code, self.status = code, status
        super().__init__(code)


def _require(value: object) -> None:
    if not value:
        raise WireError()


def _fields(value: Any, names: set[str]) -> dict:
    _require(isinstance(value, dict) and value.keys() <= names)
    return value


def _integer(value: object) -> bool:
    return type(value) is int and value >= 0


def _identifier(value: object) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _strict_json(raw: bytes | str) -> dict:
    def pairs(entries):
        value = dict(entries)
        _require(len(value) == len(entries))
        return value

    def reject_constant(_):
        raise WireError()

    try:
        obj = json.loads(
            raw.decode("utf-8") if isinstance(raw, bytes) else raw,
            object_pairs_hook=pairs, parse_constant=reject_constant,
        )
    except (ValueError, RecursionError):
        raise WireError() from None
    _require(isinstance(obj, dict))
    return obj


def _json_equal(left: object, right: object) -> bool:
    # Python equality would equate boolean true with number 1.
    return json.dumps(left, sort_keys=True, ensure_ascii=True, allow_nan=False) == json.dumps(
        right, sort_keys=True, ensure_ascii=True, allow_nan=False
    )


def _state_header(headers) -> bool:
    return any(
        name.lower().startswith(("x-codex-turn-state", "x-litellm-header-forward"))
        or any(token in name.lower() for token in ("conversation", "session-id", "previous-response", "response-state"))
        for name in headers
    )


@dataclass
class Exchange:
    body: dict | None = None
    problem: WireError | None = None
    upstream_url: str | None = None
    upstream_model: str | None = None
    output: list | None = None
    reply: dict | list[dict] | None = None


current_exchange: ContextVar[Exchange | None] = ContextVar("ck_responses_exchange", default=None)
_in_native_transport: ContextVar[bool] = ContextVar("ck_responses_native_transport", default=False)


def approve_upstream(exchange: Exchange, data: dict, router: Any, team_id: str | None) -> None:
    """Require a single explicitly qualified native Responses deployment."""
    alias = exchange.body["model"]
    deployments = router.get_model_list(model_name=alias, team_id=team_id) if router else None
    if (
        data.get("model") != alias or not deployments or len(deployments) != 1
        or data.get("extra_headers") or data.get("extra_body") or data.get("provider_specific_header")
    ):
        raise WireError("ck_guardrail_responses_upstream_unverified", 400)
    deployment = deployments[0]
    info, params = deployment.get("model_info") or {}, deployment.get("litellm_params") or {}
    model, base = params.get("model"), params.get("api_base")
    if (
        deployment.get("model_name") != alias or info.get("ck_responses_stateless") is not True
        or not isinstance(model, str) or not model.startswith("openai/") or not _MODEL.fullmatch(model[7:])
        or not isinstance(base, str)
    ):
        raise WireError("ck_guardrail_responses_upstream_unverified", 400)
    url = urlsplit(base)
    if (
        not url.hostname or url.username is not None or url.password is not None
        or url.query or url.fragment
        or (url.scheme != "https" and not (url.scheme == "http" and url.hostname in {"127.0.0.1", "::1"}))
    ):
        raise WireError("ck_guardrail_responses_upstream_unverified", 400)
    exchange.upstream_url, exchange.upstream_model = base.rstrip("/") + "/responses", model[7:]
    # Never permit another route, a cached reply, or a synthetic retry stream.
    data.update(disable_fallbacks=True, caching=False, num_retries=0)


def response_output(response: object, *, completed: bool) -> list:
    envelope = _fields(response, {
        "id", "object", "created_at", "model", "status", "output", "usage",
        "error", "incomplete_details", "previous_response_id", "store",
    })
    _require(
        _identifier(envelope.get("id")) and envelope.get("object") == "response"
        and _integer(envelope.get("created_at"))
        and isinstance(envelope.get("model"), str) and _MODEL.fullmatch(envelope["model"])
        and envelope.get("status") == ("completed" if completed else "in_progress")
        and envelope.get("previous_response_id") is None
        and envelope.get("store", False) is False
        and envelope.get("error") is None and envelope.get("incomplete_details") is None
    )
    usage = envelope.get("usage")
    if usage is not None:
        counters = _fields(usage, {
            "input_tokens", "output_tokens", "total_tokens", "input_tokens_details", "output_tokens_details",
        })
        for name, value in counters.items():
            if name.endswith("_details"):
                details = _fields(value, {"cached_tokens"} if name.startswith("input") else {"reasoning_tokens"})
                _require(all(_integer(count) for count in details.values()))
            else:
                _require(_integer(value))
    output = envelope.get("output")
    if completed:
        extract_output(output)
    else:
        _require(isinstance(output, list) and not output)
    return output


def _sse_events(raw: bytes) -> list[dict]:
    try:
        text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except UnicodeError:
        raise WireError() from None
    _require(text.endswith("\n\n"))
    events, done = [], False
    for frame in text.split("\n\n"):
        if not frame:
            continue
        _require(not done and len(events) < MAX_EVENTS)
        event, payload = None, []
        for line in frame.split("\n"):
            field, sep, value = line.partition(":")
            _require(sep)
            value = value.removeprefix(" ")
            if field == "event" and event is None:
                event = value
            elif field == "data":
                payload.append(value)
            else:
                _require(not field and not value.strip())  # a blank heartbeat only
        if not payload:
            _require(event is None)
            continue
        if payload == ["[DONE]"]:
            _require(event is None)
            done = True
            continue
        obj = _strict_json("\n".join(payload))
        _require(event is None or event == obj.get("type"))
        events.append(obj)
    return events


def _fragment(item: dict, part_index: object) -> dict:
    _require(item.get("type") == "message" and _integer(part_index) and part_index < len(item["content"]))
    return item["content"][part_index]


def verify_events(events: list[dict]) -> list:
    """Tie every emitted item and fragment to the same completed output."""
    _require(2 <= len(events) <= MAX_EVENTS)
    first, last = events[0], events[-1]
    common = {"type", "sequence_number"}
    _fields(first, common | {"response"})
    _fields(last, common | {"response"})
    _require(first.get("type") == "response.created" and last.get("type") == "response.completed")
    response_output(first.get("response"), completed=False)
    items = response_output(last.get("response"), completed=True)
    _require(all(first["response"][key] == last["response"][key] for key in ("id", "model", "created_at")))
    sequence = -1
    for frame in events:
        if "sequence_number" in frame:
            next_sequence = frame["sequence_number"]
            _require(_integer(next_sequence) and next_sequence > sequence)
            sequence = next_sequence

    added, finished, chunks, closed = set(), set(), {}, set()
    added_parts, finished_parts = set(), set()
    for event in events[1:-1]:
        kind, index = event.get("type"), event.get("output_index")
        if kind == "response.in_progress":
            _fields(event, common | {"response"})
            _require(not added and not finished and event["response"] == first["response"])
            continue
        _require(_integer(index) and index < len(items) and index == len(finished))
        item = items[index]
        if kind in ("response.output_item.added", "response.output_item.done"):
            _fields(event, common | {"output_index", "item"})
            if kind.endswith(".done"):
                _require(index == len(finished) and _json_equal(event.get("item"), item))
                finished.add(index)
            else:
                _require(index not in added and index == len(finished))
                empty = {"arguments": ""} if item["type"] == "function_call" else {"content": []}
                _require(_json_equal(event.get("item"), {**item, **empty, "status": "in_progress"}))
                added.add(index)
            continue

        fields = common | {"output_index", "item_id"}
        _require(index in added and _identifier(item.get("id")) and event.get("item_id") == item["id"])
        if kind in ("response.function_call_arguments.delta", "response.function_call_arguments.done"):
            _require(item["type"] == "function_call")
            field, expected, part_index = "arguments", item["arguments"], None
        else:
            fields |= {"content_index"}
            part_index = event.get("content_index")
            part = _fragment(item, part_index)
            field, expected = "text", part["text"]
            key = (index, part_index)
            _require(key not in finished_parts)
            if kind in ("response.content_part.added", "response.content_part.done"):
                _fields(event, fields | {"part"})
                if kind.endswith(".done"):
                    _require(key in added_parts and _json_equal(event.get("part"), part))
                    finished_parts.add(key)
                else:
                    _require(key not in added_parts and key not in chunks and key not in closed
                             and _json_equal(event.get("part"), {**part, "text": ""}))
                    added_parts.add(key)
                continue
            _require(kind in ("response.output_text.delta", "response.output_text.done"))
        key = (index, part_index)
        _require(key not in closed)
        if kind.endswith(".delta"):
            _fields(event, fields | {"delta"})
            _require(isinstance(event.get("delta"), str))
            chunks.setdefault(key, []).append(event["delta"])
        else:
            _fields(event, fields | {field})
            _require(event.get(field) == expected)
            closed.add(key)

    _require(len(finished) == len(items) and added_parts == finished_parts)
    for (index, part), parts in chunks.items():
        expected = items[index]["arguments"] if part is None else _fragment(items[index], part)["text"]
        _require("".join(parts) == expected)
    return items


async def _validated_post(client, exchange: Exchange, args: tuple, kwargs: dict):
    body = kwargs.get("json")
    if body is None and isinstance(kwargs.get("data"), (bytes, str)):
        body = _strict_json(kwargs["data"])
    if (
        args or kwargs.get("url") != exchange.upstream_url
        or not _json_equal(body, {**exchange.body, "model": exchange.upstream_model})
        or set(name.lower() for name in (kwargs.get("headers") or {})) - _HEADERS
        or kwargs.get("files") or kwargs.get("params") or kwargs.get("content")
    ):
        raise WireError("ck_guardrail_responses_upstream_unverified", 400)
    expected_stream = exchange.body.get("stream", False)
    request = client.client.build_request(
        "POST", exchange.upstream_url, json=body, headers={**(kwargs.get("headers") or {}), "Accept-Encoding": "identity"},
        timeout=kwargs.get("timeout"),
    )
    if str(request.url) != exchange.upstream_url or set(request.headers) - (
        _HEADERS | {"host", "accept-encoding", "connection", "content-length"}
    ):
        raise WireError("ck_guardrail_responses_upstream_unverified", 400)
    async with asyncio.timeout(RESPONSES_TIMEOUT):
        reply = await client.client.send(request, stream=True, follow_redirects=False)
        try:
            limit = MAX_SSE_BYTES if expected_stream else MAX_BYTES
            media_type = "text/event-stream" if expected_stream else "application/json"
            _require(
                reply.status_code == 200 and reply.headers.get("content-type", "").split(";")[0] == media_type
                and not _state_header(reply.headers)
                and reply.headers.get("content-encoding", "identity").lower() == "identity"
            )
            raw = bytearray()
            async def chunks():
                if reply.is_stream_consumed:
                    yield reply.content
                else:
                    async for part in reply.aiter_raw():
                        yield part

            async for chunk in chunks():
                if len(raw) + len(chunk) > limit:
                    raise WireError("ck_guardrail_response_too_large", 400)
                raw.extend(chunk)
        finally:
            await reply.aclose()
    if expected_stream:
        events = _sse_events(bytes(raw))
        items = verify_events(events)
        envelope = events[-1]["response"]
        exchange.reply = events
    else:
        envelope = _strict_json(bytes(raw))
        items = response_output(envelope, completed=True)
        exchange.reply = envelope
    _require(envelope["model"] == exchange.upstream_model)
    declared = {
        (tool.get("name"), None)
        for tool in exchange.body.get("tools", [])
        if tool["type"] == "function"
    } | {
        (child.get("name"), tool["name"])
        for tool in exchange.body.get("tools", [])
        if tool["type"] == "namespace" for child in tool["tools"]
    }
    _require(all(item["type"] != "function_call" or (
        exchange.body.get("tool_choice") != "none" and (item["name"], item.get("namespace")) in declared
    ) for item in items))
    exchange.output = items
    return httpx.Response(200, content=bytes(raw), headers={"content-type": media_type}, request=request)


def install_wire_checks() -> None:
    """Install the checked path at the pinned SDK's Responses HTTP boundaries."""
    from litellm.llms.custom_httpx.http_handler import AsyncHTTPHandler
    from litellm.llms.custom_httpx.llm_http_handler import BaseLLMHTTPHandler
    from litellm.proxy import proxy_server

    original_read = proxy_server.read_request_body
    if getattr(original_read, "_ck_responses_checked", False):
        return
    original_handler = BaseLLMHTTPHandler.async_response_api_handler
    original_post = AsyncHTTPHandler.post

    async def read(request):
        data = await original_read(request)
        if request is not None and request.method == "POST" and request.url.path in PATHS:
            exchange = Exchange()
            current_exchange.set(exchange)
            try:
                raw = await request.body()
                if len(raw) > MAX_BYTES:
                    raise WireError("ck_guardrail_payload_too_large", 413)
                if request.url.query or _state_header(request.headers):
                    raise WireError("ck_guardrail_responses_implicit_state", 400)
                if request.headers.get("content-type", "").split(";")[0] != "application/json":
                    raise WireError("ck_guardrail_responses_unsupported_shape", 400)
                exchange.body = _strict_json(raw)
            except WireError as exc:
                exchange.problem = exc if exc.status != 502 else WireError("ck_guardrail_responses_unsupported_shape", 400)
        return data

    async def handler(self, *args, **kwargs):
        exchange = current_exchange.get()
        if exchange is None:
            return await original_handler(self, *args, **kwargs)
        if exchange.upstream_url is None or kwargs.get("fake_stream") is True:
            exchange.problem = WireError("ck_guardrail_responses_upstream_unverified", 400)
            raise exchange.problem
        token = _in_native_transport.set(True)
        try:
            return await original_handler(self, *args, **kwargs)
        finally:
            _in_native_transport.reset(token)

    async def post(self, *args, **kwargs):
        if not _in_native_transport.get():
            return await original_post(self, *args, **kwargs)
        exchange = current_exchange.get()
        try:
            return await _validated_post(self, exchange, args, kwargs)
        except (WireError, ResponsesShapeError, TimeoutError, httpx.HTTPError) as exc:
            exchange.problem = exc if isinstance(exc, WireError) else WireError(
                exc.code if isinstance(exc, ResponsesShapeError) else "ck_guardrail_unavailable",
                502 if isinstance(exc, ResponsesShapeError) else 503,
            )
            raise exchange.problem from None

    read._ck_responses_checked = True
    # The native endpoint imports this symbol from proxy_server inside its handler.
    proxy_server.read_request_body = read
    BaseLLMHTTPHandler.async_response_api_handler = handler
    AsyncHTTPHandler.post = post
