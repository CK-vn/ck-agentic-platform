"""CK Secure mandatory guardrail for the pinned LiteLLM v1.106.6 proxy (Secure T07).

Loaded by LiteLLM's own guardrail registry from the rendered config:

    guardrails:
      - guardrail_name: ck-mandatory
        litellm_params:
          guardrail: ck_secure_guardrails.CKSecureBedrockGuardrail   # file next to config.yaml
          mode: [pre_call, post_call]
          default_on: true
          guardrailIdentifier: <id>
          guardrailVersion: "<numeric>"
          ck_binding_revision: <int>
          ck_mode: enforce | observe

WHY A SUBCLASS AND NOT THE NATIVE `guardrail: bedrock`. Read against the v1.106.6 source:

* `init_guardrails_v2` logs and SKIPS a guardrail whose params are invalid; the proxy then
  starts without it. `validate_config` + `startup_check` below run before the proxy and exit
  non-zero instead, and the container health check requires the marker this class writes
  when the proxy really instantiated it.
* The native hook merges the answers of a request it had to split, and only a BLOCKED assessment
  stops it: an answer with no verdict, or an `Output.__type: ...Exception` in a 200, passes as
  allowed, and `outputs` replace the text whatever the action was. Here every answer is judged on
  its own before the merge, and text is replaced only on an explicit ANONYMIZED verdict.
* The native error and log entries carry the assessments. Here they name the policy binding, the
  action and the usage, never what was found.
* A default-on guardrail can be switched off per key/team by `disable_global_guardrails` or
  `opted_out_global_guardrails` metadata. A mandatory control ignores both.
* A request's `guardrails: [{name: {extra_body: ...}}]` merges into the ApplyGuardrail body,
  and a request `api_key` is used as a Bedrock bearer token. Both are ignored: the guardrail
  call always uses the task role and the configured id/version.
* Without `streaming_buffer_until_moderated`, native streaming scans incrementally and
  releases text before a verdict. Here the stream is always buffered to the end and scanned
  before the first chunk is released.
* The proxy refuses unsupported routes and content. This overlay scans chat completions,
  Messages and the explicit, stateless subset of Responses HTTP.
* On /chat/completions the native hook scans message text and nothing else. Tool definitions, tool
  calls and results, reasoning and token probabilities are refused in both directions.
* A client fallback may be a whole second request that no hook sees. Here it may only name models.
* On /v1/messages the native hook scans the text of `messages` and nothing else: `system`, tool
  definitions, tool calls and results, and every non-streaming reply pass unscanned. Here the
  whole exchange is scanned, see "Claude Messages" below.
* /v1/messages/count_tokens runs no guardrail hook and sends the conversation to the provider's
  counting API. Here tokens are always counted inside the gateway.
* The response-cache key is partitioned by guardrail id, version and binding revision; a
  client-supplied cache namespace is dropped.

Outcomes (`metadata.ck_guardrail`): allowed | blocked | anonymized | would_block (observe) | error.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import os
import re
import sys
import time
from typing import Any, AsyncGenerator, Dict, Iterator, List, Optional, Tuple
from weakref import WeakKeyDictionary

from fastapi import HTTPException

import litellm
from litellm.exceptions import ModifyResponseException
from litellm.proxy.common_utils.callback_utils import add_guardrail_to_applied_guardrails_header
from litellm.proxy.common_utils.sse_keepalive import keepalive_ping_has_fired
from litellm.proxy.guardrails.anthropic_sse import anthropic_sse_error_frames
from litellm.llms.bedrock.base_aws_llm import run_aws_signing
from litellm.proxy.guardrails.guardrail_hooks.bedrock_guardrails import BedrockGuardrail
from litellm.types.guardrails import GuardrailEventHooks
from litellm.types.utils import Choices, Message, ModelResponse

# LiteLLM executes the guardrail file by path and does not add its directory to sys.path.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from ck_coding_decision_event import emit_decision, grant_scope
    from ck_responses_parser import ResponsesShapeError, extract_output, extract_request
    from ck_responses_wire import WireError, approve_upstream, current_exchange, install_wire_checks
finally:
    sys.path.pop(0)

PINNED_LITELLM = "1.106.6"
GUARDRAIL_CLASS = "ck_secure_guardrails.CKSecureBedrockGuardrail"
SUPPORTED_CALL_TYPES = frozenset({"acompletion", "completion", "anthropic_messages", "aresponses"})
MARKER = os.environ.get("CK_GUARDRAIL_MARKER", "/tmp/ck_guardrail_ready")
_NUMERIC = re.compile(r"^[1-9][0-9]{0,7}$")
_ID = re.compile(r"^[a-z0-9]{1,64}$")


def cache_namespace(guardrail_id: str, version: str, revision: int) -> str:
    return f"ck-gr:{guardrail_id}:v{version}:r{revision}"


def _refuse(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"error": message, "code": code})


def _is_block(exc: BaseException) -> bool:
    """A policy verdict, not a service failure: the native hook raises 400 with this detail."""
    if isinstance(exc, ModifyResponseException):
        return True
    if isinstance(exc, _Refusal):
        return exc.code == _UNMASKABLE
    detail = getattr(exc, "detail", None)
    return getattr(exc, "status_code", None) == 400 and isinstance(detail, dict) and (
        detail.get("error") == "Violated guardrail policy" or detail.get("code") == "ck_guardrail_blocked"
    )


# ------------------------------------------------------------------ one ApplyGuardrail answer


def _policy_actions(assessments: List[Any]) -> Iterator[Tuple[str, Any]]:
    """(policy, action) of everything a guardrail policy reported."""
    for assessment in assessments:
        for policy, body in assessment.items():
            if policy.endswith("Policy") and body is not None:
                for items in body.values():
                    for item in items if isinstance(items, list) else ():
                        yield policy, item.get("action")


def _verdict(answer: Any) -> str:
    """allowed | anonymized | blocked, as one answer states it. An answer that says neither, or contradicts itself, is an outage.
    An intervention counts as masking only when every policy that acted says ANONYMIZED; anything else that intervened blocks."""
    try:
        action, outputs = answer.get("action"), answer.get("outputs") or answer.get("output") or []
        actions = list(_policy_actions(answer.get("assessments") or []))
        if answer.get("Output") or action not in ("NONE", "GUARDRAIL_INTERVENED") or not isinstance(outputs, list):
            raise _unavailable()
    except (AttributeError, TypeError):
        raise _unavailable() from None
    if any(done == "BLOCKED" for _, done in actions):
        return "blocked"
    masked = any(done == "ANONYMIZED" for _, done in actions)
    if action == "NONE":
        if outputs or masked:
            raise _unavailable()
        return "allowed"
    explained = all(done == "NONE" or (done == "ANONYMIZED" and policy == "sensitiveInformationPolicy") for policy, done in actions)
    return "anonymized" if masked and explained else "blocked"


# ------------------------------------------------------------------ plain-text chat (/chat/completions)
#
# The native hook scans message text here, so a request or reply that carries anything else is refused.

_FALLBACKS = ("fallbacks", "context_window_fallbacks", "content_policy_fallbacks")
_OVERRIDES = ("router_settings_override", "user_config", "extra_body")
_CHAT_ROLES = frozenset({"system", "developer", "user", "assistant"})
#: Read by the gateway and not part of what the model is asked.
_CHAT_GATEWAY = frozenset({"messages", "metadata", "litellm_metadata", "guardrails", "cache", "tags"})
#: The other parameters that may be an object or a list, and the only values they may have.
_CHAT_STRUCTURES = {
    "stop": lambda v: isinstance(v, list) and all(isinstance(t, str) for t in v),
    "stream_options": lambda v: isinstance(v, dict) and all(isinstance(on, bool) for on in v.values()),
    "logit_bias": lambda v: isinstance(v, dict) and all(k.isdigit() and isinstance(n, (int, float)) for k, n in v.items()),
    "response_format": lambda v: v in ({"type": "text"}, {"type": "json_object"}),
    "thinking": lambda v: v == {"type": "disabled"},
    "modalities": lambda v: v == ["text"],
}


def _has_text(value: Any) -> bool:
    left = [value]
    while left:
        v = left.pop()
        if isinstance(v, str) and v.strip():
            return True
        left.extend(v.values() if isinstance(v, dict) else v if isinstance(v, (list, tuple)) else ())
    return False


def _text_parts_only(messages: Any) -> bool:
    """True when every message carries text only and at least one has text to scan."""
    if not isinstance(messages, list) or not messages:
        return False
    found = False
    for m in messages:
        if not isinstance(m, dict) or m.get("role") not in _CHAT_ROLES or m.get("tool_calls") or m.get("function_call"):
            return False
        if not isinstance(m.get("name"), (str, type(None))) or not _nothing_else(m, ("role", "content", "name")):
            return False
        content = m.get("content")
        for part in content if isinstance(content, list) else ():
            if not (isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str) and _nothing_else(part, ("type", "text"))):
                return False
            found = found or bool(part["text"].strip())
        if not isinstance(content, (str, list, type(None))):
            return False
        found = found or (isinstance(content, str) and bool(content.strip()))
    return found


def _nothing_else(node: Dict[str, Any], known: Tuple[str, ...]) -> bool:
    """No text outside the known fields, except a cache mark."""
    mark = node.get("cache_control")
    marked = isinstance(mark, dict) and all(isinstance(v, str) and _is_structural(k, v) for k, v in mark.items())
    return not _has_text([v for k, v in node.items() if k not in known and not (k == "cache_control" and marked)])


def _names_models(value: Any) -> bool:
    """Fallbacks that only name models: `["m"]`, `[{"model": "m"}]` or `[{"m": ["n"]}]`. The router copies any other field of an
    entry over the scanned request, `messages` included."""
    def name(item: Any) -> bool:
        return isinstance(item, str) or (isinstance(item, dict) and set(item) == {"model"} and isinstance(item["model"], str))
    return isinstance(value, list) and all(name(item) or (isinstance(item, dict) and bool(item) and all(
        isinstance(targets, list) and all(map(name, targets)) for targets in item.values())) for item in value)


def _require_one_request(fields: Dict[str, Any]) -> None:
    if any(fields.get(k) for k in _OVERRIDES) or any(fields.get(k) and not _names_models(fields[k]) for k in _FALLBACKS):
        raise _unsupported("a fallback or override that replaces parts of the request")


def _require_plain_chat(data: Dict[str, Any]) -> None:
    sent = (data.get("proxy_server_request") or {}).get("body")  # what the client sent, without the proxy's own fields
    fields = {k: data.get(k, v) for k, v in sent.items()} if isinstance(sent, dict) else data
    _require_one_request(fields)
    for name, value in fields.items():
        if not value or name in _CHAT_GATEWAY or name in _FALLBACKS or name == "proxy_server_request":
            continue
        if (isinstance(value, (dict, list)) or name in ("tools", "functions")) and not _CHAT_STRUCTURES.get(name, lambda _: False)(value):
            raise _unsupported("tools or other structured parameters on chat completions")


def _require_plain_reply(reply: Any) -> None:
    if not isinstance(reply, ModelResponse):
        raise _unreadable()
    for choice in reply.choices:
        fields = choice.model_dump()
        message = fields.pop("message", None)
        if not isinstance(message, dict) or not isinstance(message.pop("content", None), (str, type(None))) or message.get("tool_calls") or message.get("function_call"):
            raise _unsupported("a chat reply that is not text")
        if _has_text([v for k, v in (*message.items(), *fields.items()) if k not in ("role", "index", "finish_reason")]):
            raise _unsupported("a chat reply with more than message text")


# ------------------------------------------------------------------ Claude Messages (/v1/messages)
#
# Every string, number and field name of a request or reply is scanned unless it is a documented structural value: a known
# `type`, `role` or setting, an API identifier, a counter. An unfamiliar value is therefore scanned, never skipped. What a
# text scanner cannot judge is refused: images, documents, redacted reasoning, tools or context work the provider runs on its
# own side, remote MCP. A reply is read to its end, rebuilt from the parsed events and released only after the verdict, so what
# the client receives is what was scanned. Masking rewrites text-only exchanges, as before; an exchange that carries tools or
# reasoning is refused instead, because a rewritten tool call is a different tool call.

MAX_INPUT_CHARS = 1_000_000
MAX_OUTPUT_CHARS = 600_000
MAX_STREAM_BYTES = 32 * 1024 * 1024
MAX_NODES = 200_000
MAX_DEPTH = 64
STREAM_SECONDS = 600  # reading one reply from the model
SCAN_SECONDS = 120  # one verdict, including the native hook's own splitting and throttle retries

_UNMASKABLE = "ck_guardrail_unmaskable_content"
_TOO_LARGE = "ck_guardrail_payload_too_large"
_INPUT_BLOCKS = frozenset({"text", "thinking", "tool_use", "tool_result"})
_OUTPUT_BLOCKS = frozenset({"text", "thinking", "tool_use"})
#: Delta type -> the block it belongs to and the field its pieces are joined on (None: each one stands alone).
_DELTAS = {"text_delta": ("text", "text"), "citations_delta": ("text", None), "input_json_delta": ("tool_use", "partial_json"),
           "thinking_delta": ("thinking", "thinking"), "signature_delta": ("thinking", "signature")}
_CONTEXT_EDITS = frozenset({"clear_thinking_20251015", "clear_tool_uses_20250919"})
_PROVIDER_SIDE = ("mcp_servers", "container", "compaction")
_GATEWAY_ONLY = frozenset({"model", "cache", "caching", "guardrails", "litellm_metadata", "tags", "api_key"})
_STRUCTURAL = {
    "type": _INPUT_BLOCKS | _CONTEXT_EDITS | set(_DELTAS) | {
        "message", "message_start", "message_delta", "message_stop", "content_block_start", "content_block_delta", "content_block_stop",
        "tool_reference", "custom", "ephemeral", "adaptive", "enabled", "disabled", "auto", "any", "tool", "none", "direct", "json_schema"},
    "role": {"user", "assistant", "system"},
    "effort": {"low", "medium", "high", "xhigh", "max"},
    "display": {"omitted", "summarized"},
    "keep": {"all"},
    "ttl": {"5m", "1h"},
    "speed": {"standard", "fast"},
    "inference_geo": {"global", "us", "not_available"},
    "service_tier": {"auto", "standard_only", "standard", "priority", "batch"},
    "stop_reason": {"end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn", "refusal", "model_context_window_exceeded"},
}
#: Names whose own number is a limit, a position or a count. Anything nested under them is read like everything else.
_COUNTERS = frozenset("""budget_tokens cache_creation_input_tokens cache_read_input_tokens cleared_input_tokens cleared_thinking_turns
    cleared_tool_uses ephemeral_1h_input_tokens ephemeral_5m_input_tokens estimated_tokens index input_tokens max_tokens output_tokens
    temperature thinking_tokens top_k top_p total_tokens web_fetch_requests web_search_requests""".split())
_FIELDS = frozenset(_STRUCTURAL) | _COUNTERS | set("""applied_edits cache_control cache_creation caller container citations clear_at_least clear_tool_inputs
    content content_block context_management defer_loading delta description disable_parallel_tool_use eager_input_streaming edits
    exclude_tools format id input input_schema is_error message messages metadata model name
    output_config output_format output_tokens_details partial_json reasoning_effort schema server_tool_use signature stop_details stop_sequence stop_sequences stream
    strict system text thinking tool_choice tool_name tool_use_id tools trigger usage user user_id value""".split())
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_IDENTIFIER = re.compile(rf"(?:toolu|msg|call)_[A-Za-z0-9_]{{1,80}}|(?:chatcmpl-)?{_UUID}|[0-9a-f]{{64}}")
_IDENTITY_FIELDS = frozenset({"device_id", "account_uuid", "session_id", "cc_entrypoint"})
_ENTRYPOINTS = frozenset({"cli", "sdk-cli", "sdk-ts", "sdk-py", "claude-vscode"})


class _Refusal(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.status, self.code, self.message = status, code, message


def _unsupported(what: str) -> _Refusal:
    return _Refusal(400, "ck_guardrail_unscannable_content", f"The mandatory guardrail cannot scan {what}; this exchange was refused")


def _unavailable() -> _Refusal:
    return _Refusal(503, "ck_guardrail_unavailable", "The mandatory guardrail did not return a verdict")


def _unmaskable() -> _Refusal:
    return _Refusal(400, _UNMASKABLE, "The guardrail asked to mask content that cannot be rewritten safely; this exchange was refused")


def _unreadable() -> _Refusal:
    return _Refusal(502, "ck_guardrail_unreadable_response", "The model reply was cut short or malformed and was withheld")


def _too_large_reply() -> _Refusal:
    return _Refusal(400, "ck_guardrail_response_too_large", "The model reply is larger than the mandatory guardrail can scan and was withheld")


def _strict_json(text: str, **kw: Any) -> Dict[str, Any]:
    """An object with no repeated names: two parsers may disagree on which one counts."""
    def pairs(items):
        if len({k for k, _ in items}) != len(items):
            raise ValueError("repeated name")
        return dict(items)
    try:
        value = json.loads(text, object_pairs_hook=pairs, **kw)
    except (ValueError, RecursionError):
        raise _unreadable() from None
    if not isinstance(value, dict):
        raise _unreadable()
    return value


def _is_structural(name: str, value: str) -> bool:
    if name in ("id", "tool_use_id"):
        return _IDENTIFIER.fullmatch(value) is not None
    if name == "user_id":  # Claude Code sends its device and session identifiers as a JSON string
        try:
            parts = _strict_json(value)
        except _Refusal:
            return False
        return set(parts) <= _IDENTITY_FIELDS and all(
            isinstance(v, str) and (not v or _IDENTIFIER.fullmatch(v) or (k == "cc_entrypoint" and v in _ENTRYPOINTS)) for k, v in parts.items())
    return value in _STRUCTURAL.get(name, ())


class _Exchange:
    """The text of one request or reply, in order, each with the place a masked version may be written back to."""

    def __init__(self, limit: int, too_large: _Refusal) -> None:
        self.texts: List[str] = []
        self.slots: List[Optional[Tuple[Any, Any]]] = []
        self.text_only = True
        self._limit, self._too_large, self._chars, self._nodes = limit, too_large, 0, 0

    def _tick(self, depth: int) -> None:
        self._nodes += 1
        if depth > MAX_DEPTH or self._nodes > MAX_NODES:
            raise self._too_large

    def add(self, text: str, slot: Optional[Tuple[Any, Any]] = None) -> None:
        if not text.strip():
            return  # ApplyGuardrail rejects blank items
        self._chars += len(text)
        if self._chars > self._limit:
            raise self._too_large
        self.texts.append(text)
        self.slots.append(slot)

    def tree(self, *heading: str, tree: Any) -> None:
        """Tool arguments and schemas are the caller's own JSON: names and values are all scanned, decoded, one per line."""
        self.add("\n".join([*heading, *self._lines(tree, 1)]))

    def _lines(self, node: Any, depth: int) -> Iterator[str]:
        self._tick(depth)
        for name, value in node.items() if isinstance(node, dict) else ((None, v) for v in node):
            if isinstance(value, (dict, list)):
                if name is not None:
                    yield str(name)
                yield from self._lines(value, depth + 1)
            else:
                self._tick(depth)
                yield str(value) if name is None else f"{name}: {value}"

    def fields(self, node: Dict[str, Any], skip: Any = (), depth: int = 1) -> None:
        """Everything in an API object that is not a structural value."""
        self._tick(depth)
        for name, value in node.items():
            if name in skip:
                continue
            if name not in _FIELDS:
                self.add(str(name))
            self._value(node, name, name, value, depth + 1)

    def _value(self, holder: Any, at: Any, name: str, value: Any, depth: int) -> None:
        if isinstance(value, dict):
            self.fields(value, depth=depth)
        elif isinstance(value, list):
            self._tick(depth)
            for i, item in enumerate(value):
                self._value(value, i, "", item, depth + 1)
        elif isinstance(value, str):
            if not _is_structural(name, value):
                self.add(value, (holder, at))
        elif isinstance(value, (int, float)):
            if not isinstance(value, bool) and name not in _COUNTERS:
                self.add(str(value))
        elif value is not None:
            raise _unsupported("a value that is not JSON")

    def block(self, block: Any, allowed: Any) -> None:
        kind = block.get("type") if isinstance(block, dict) else None
        if not isinstance(kind, str) or kind not in allowed:
            raise _unsupported("a content block that is not text or a tool exchange")
        self.text_only = self.text_only and kind == "text"
        done: Tuple[str, ...] = ()
        if kind == "text":
            if not isinstance(block.get("text"), str):
                raise _unsupported("a text block without text")
        elif kind == "tool_use":
            if not isinstance(block.get("name"), str) or not isinstance(block.get("input"), dict):
                raise _unsupported("a tool call without a name and an input object")
            self.tree(block["name"], tree=block["input"])
            done = ("name", "input")
        elif kind == "tool_result" and isinstance(block.get("content"), (list, dict)):
            for inner in block["content"] if isinstance(block["content"], list) else [block["content"]]:
                self.block(inner, ("text", "tool_reference"))
            done = ("content",)
        self.fields(block, skip=done)

    def tool(self, tool: Any) -> None:
        if not isinstance(tool, dict) or tool.get("type") not in (None, "custom"):
            raise _unsupported("a tool the provider runs")
        described = tool.get("description")
        if not isinstance(tool.get("name"), str) or not isinstance(tool.get("input_schema"), dict) or not isinstance(described, (str, type(None))):
            raise _unsupported("a tool without a name and an input schema")
        self.text_only = False
        self.tree(tool["name"], described or "", tree=tool["input_schema"])
        self.fields(tool, skip=("name", "description", "input_schema"))


def _request_exchange(data: Dict[str, Any]) -> _Exchange:
    x = _Exchange(MAX_INPUT_CHARS, _Refusal(413, _TOO_LARGE, "The request is larger than the mandatory guardrail can scan"))
    sent = (data.get("proxy_server_request") or {}).get("body")  # what the client sent, without the proxy's own fields
    messages, system, tools = data.get("messages"), data.get("system"), data.get("tools")
    if not isinstance(sent, dict) or not isinstance(messages, list):
        raise _unsupported("a request without messages")
    _require_one_request(sent)
    for m in messages:
        content = m.get("content") if isinstance(m, dict) else m
        if not isinstance(m, dict) or not isinstance(content, (str, list, type(None))):
            raise _unsupported("a message that is not text or content blocks")
        for b in content if isinstance(content, list) else ():
            x.block(b, _INPUT_BLOCKS)
        x.fields(m, skip=("content",) if isinstance(content, list) else ())
    if not x.texts:
        raise _unsupported("a request without text")
    if isinstance(system, str):
        x.add(system, (data, "system"))
    elif system is not None:
        for b in system if isinstance(system, list) else [system]:
            x.block(b, ("text",))
    if not isinstance(tools, (list, type(None))):
        raise _unsupported("tools that are not a list")
    for t in tools or ():
        x.tool(t)
    if any(data.get(k) for k in _PROVIDER_SIDE):
        raise _unsupported("remote MCP servers, containers or provider-side compaction")
    managed = data.get("context_management")
    edits = managed.get("edits") if isinstance(managed, dict) else managed
    if edits and not (isinstance(edits, list) and all(isinstance(e, dict) and str(e.get("type")) in _CONTEXT_EDITS for e in edits)):
        raise _unsupported("context the provider rewrites")
    client_fields = set(sent) - _GATEWAY_ONLY - {"messages", "system", "tools", "metadata"}
    x.fields(data, skip=set(data) - client_fields)
    metadata, sent_metadata = data.get("metadata"), sent.get("metadata")
    if isinstance(metadata, dict) and isinstance(sent_metadata, dict):
        x.fields(metadata, skip=set(metadata) - set(sent_metadata))
    return x


def _reply_exchange(reply: Any) -> _Exchange:
    """`reply` is a Messages response object, or the rebuilt events of a stream."""
    x = _Exchange(MAX_OUTPUT_CHARS, _too_large_reply())
    if isinstance(reply, dict):
        if reply.get("type") != "message" or not isinstance(reply.get("content"), list):
            raise _unsupported("a reply that is not a message")
        for b in reply["content"]:
            x.block(b, _OUTPUT_BLOCKS)
        x.fields(reply, skip=("content",))
        return x
    for event in reply:
        done: Tuple[str, ...] = ()
        if event["type"] == "content_block_start":
            x.block(event["content_block"], _OUTPUT_BLOCKS)
            done = ("content_block",)
        elif event["type"] == "content_block_delta" and "partial_json" in event["delta"]:
            arguments = event["delta"]["partial_json"]
            if arguments:
                x.tree(tree=_strict_json(arguments, parse_int=str, parse_float=str))  # numbers as written on the wire
            x.fields(event["delta"], skip=("partial_json",))
            done = ("delta",)
        x.fields(event, skip=done)
    return x


async def _read_stream(response: Any) -> bytes:
    chunks, size = [], 0
    async for chunk in response:
        if not isinstance(chunk, (bytes, str)):
            raise _unreadable()
        chunks.append(chunk.encode() if isinstance(chunk, str) else chunk)
        size += len(chunks[-1])
        if size > MAX_STREAM_BYTES:
            raise _too_large_reply()
    return b"".join(chunks)


def _sse_events(raw: bytes) -> Iterator[Dict[str, Any]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _unreadable() from None
    for frame in text.replace("\r\n", "\n").replace("\r", "\n").split("\n\n"):
        name, data = None, []
        for line in frame.split("\n"):
            field, _, value = line.partition(":")
            if field == "event":
                name = value.strip()
            elif field == "data":
                data.append(value)
            elif field:  # an empty field is a blank line or a comment, and comments are not passed on
                raise _unreadable()
        if name is None and not data:
            continue
        event = _strict_json("\n".join(data))
        if name not in (None, event.get("type")):
            raise _unreadable()
        yield event


def _rebuild_stream(raw: bytes) -> List[Dict[str, Any]]:
    """The events to release: the upstream ones, with the pieces of each block joined so they are scanned and sent whole."""
    events: List[Dict[str, Any]] = []
    joined: Dict[str, Tuple[Dict[str, Any], List[str]]] = {}
    block: Optional[Dict[str, Any]] = None
    index, state = -1, "new"
    for event in _sse_events(raw):
        kind = event.get("type")
        if kind == "ping":
            continue
        if kind == "error":
            raise _Refusal(502, "ck_guardrail_upstream_error", "The model stream reported an error and was withheld")
        if kind == "message_start" and state == "new" and isinstance(event.get("message"), dict) and not event["message"].get("content"):
            state = "open"
        elif state != "open":
            raise _unreadable()
        elif kind == "content_block_start" and block is None and isinstance(event.get("content_block"), dict) \
                and type(event.get("index")) is int and event["index"] > index:
            block, index, joined = event["content_block"], event["index"], {}
        elif kind == "content_block_delta" and block is not None and event.get("index") == index and isinstance(event.get("delta"), dict):
            delta = event["delta"]
            owner, field = _DELTAS.get(str(delta.get("type")), (None, None))
            if owner is None or owner != block.get("type"):
                raise _unreadable()
            if field is not None:
                if not isinstance(delta.get(field), str) or block.get("input" if field == "partial_json" else field):
                    raise _unreadable()  # content both in the block's start and in its deltas would be scanned in two halves
                if field in joined:
                    joined[field][1].append(delta[field])
                    continue
                joined[field] = (delta, [delta[field]])
        elif kind == "content_block_stop" and block is not None and event.get("index") == index:
            for field, (delta, pieces) in joined.items():
                delta[field] = "".join(pieces)
            block = None
        elif kind == "message_stop" and block is None:
            state = "done"
        elif kind != "message_delta" or block is not None:
            raise _unreadable()
        events.append(event)
    if state != "done":
        raise _unreadable()
    return events


def _count_tokens_locally() -> None:
    """Keep token counting inside the gateway: the provider's counting API would receive the conversation unscanned."""
    proxy = sys.modules.get("litellm.proxy.proxy_server")
    if proxy is None:
        return  # not inside the proxy: nothing serves the route
    count = proxy.count_request_tokens
    if getattr(count, "ck_local_only", False):
        return

    async def local_only(request, call_endpoint=False, **kw):
        return await count(request=request, call_endpoint=False, **kw)
    local_only.ck_local_only = True  # type: ignore[attr-defined]

    async def refused(*_: Any, **__: Any) -> None:
        raise _refuse(400, "ck_guardrail_unsupported_route", "the Bedrock token counting route sends unscanned content to the provider; use /v1/messages/count_tokens")
    from litellm.proxy.pass_through_endpoints import llm_passthrough_endpoints as passthrough
    passthrough.handle_bedrock_count_tokens  # a release without it must not start: the route would go somewhere else
    passthrough.handle_bedrock_count_tokens = refused
    proxy.count_request_tokens = local_only


class CKSecureBedrockGuardrail(BedrockGuardrail):
    def __init__(self, ck_binding_revision: Any = None, ck_mode: str = "enforce", **kwargs: Any) -> None:
        gid, version = kwargs.get("guardrailIdentifier"), kwargs.get("guardrailVersion")
        if not isinstance(gid, str) or not _ID.match(gid):
            raise ValueError("ck mandatory guardrail: guardrailIdentifier must be a Bedrock guardrail id")
        if not isinstance(version, str) or not _NUMERIC.match(version):
            raise ValueError("ck mandatory guardrail: guardrailVersion must be a published numeric version, not DRAFT")
        if not isinstance(ck_binding_revision, int) or isinstance(ck_binding_revision, bool) or ck_binding_revision < 1:
            raise ValueError("ck mandatory guardrail: ck_binding_revision must be a positive integer")
        if ck_mode not in ("enforce", "observe"):
            raise ValueError("ck mandatory guardrail: ck_mode must be enforce or observe")
        if kwargs.get("default_on") is not True:
            raise ValueError("ck mandatory guardrail: default_on must be true")
        hooks = kwargs.get("event_hook")
        hooks = [hooks] if isinstance(hooks, str) else list(hooks or [])
        if sorted(str(getattr(h, "value", h)) for h in hooks) != ["post_call", "pre_call"]:
            raise ValueError("ck mandatory guardrail: mode must be exactly [pre_call, post_call]")
        if kwargs.get("checks") or kwargs.get("disable_exception_on_block") or kwargs.get("experimental_use_latest_role_message_only"):
            raise ValueError("ck mandatory guardrail: checks / disable_exception_on_block / latest-message-only are not allowed")
        kwargs.update(mask_request_content=True, mask_response_content=True, streaming_buffer_until_moderated=True,
                      streaming_buffer_release_on_scan=False, streaming_end_of_stream_only=True)
        super().__init__(**kwargs)
        self.ck_binding_revision = ck_binding_revision
        self.ck_mode = ck_mode
        self.ck_namespace = cache_namespace(gid, version, ck_binding_revision)
        self._decision_requests = WeakKeyDictionary()
        _count_tokens_locally()
        install_wire_checks()
        with open(MARKER, "w") as fh:  # read by the container health check
            json.dump({"guardrail_id": gid, "version": version, "revision": ck_binding_revision, "mode": ck_mode}, fh)

    # ---------------------------------------------------------------- nothing a caller can switch off

    def get_disable_global_guardrail(self, data: dict) -> bool:
        return False

    def get_opted_out_global_guardrails_from_metadata(self, data: dict) -> list:
        return []

    def _suppressed_by_auto_router_compression(self) -> bool:
        return False

    def get_guardrail_dynamic_request_body_params(self, request_data: dict) -> dict:
        return {}

    def _streams_incrementally(self) -> bool:
        return False

    def _load_credentials(self, bearer_token: Optional[str] = None):
        return super()._load_credentials(bearer_token=None)

    def _prepare_request(self, credentials, data, optional_params, aws_region_name, api_key=None, extra_headers=None,
                         request_path=None):
        return super()._prepare_request(credentials, data, optional_params, aws_region_name, api_key=None,
                                        extra_headers=extra_headers, request_path=request_path)

    async def make_bedrock_api_request(self, source, messages=None, response=None, request_data=None,
                                       logging_event_type=None):
        result = await super().make_bedrock_api_request(source=source, messages=messages, response=response,
                                                        request_data=request_data, logging_event_type=logging_event_type)
        if request_data is not None:
            _outcome(request_data, source, "anonymized" if _masked(result) else "allowed")
        return result

    @staticmethod
    def _merge_bedrock_guardrail_responses(chunk_results):
        # The SDK can omit a missing chunk action when a later chunk has a verdict.
        if current_exchange.get() is not None and (
            not chunk_results or any(
                result.response.get("action") not in ("NONE", "GUARDRAIL_INTERVENED")
                for result in chunk_results
            )
        ):
            raise _refuse(503, "ck_guardrail_unavailable", "The mandatory guardrail did not return a verdict for every chunk")
        return BedrockGuardrail._merge_bedrock_guardrail_responses(chunk_results)

    async def _post_apply_guardrail_content(self, content, base_request_data, credentials, aws_region_name, api_key, request_data,
                                            event_type, start_time, completed_chunk_usages):
        """One ApplyGuardrail call. The native hook splits, retries and merges around this, so only a judged answer reaches the
        merge, and it holds nothing but the action, the masked text and the usage."""
        request = await run_aws_signing(self._prepare_request, credentials=credentials, data={**base_request_data, "content": content},
                                        optional_params=self.optional_params, aws_region_name=aws_region_name)
        try:
            reply = await self._sign_and_post(prepared_request=request, request_data=request_data, event_type=event_type,
                                              start_time=start_time, log_transport_failure=False)
            status, said = reply.status_code, None
        except HTTPException as exc:
            status, said = exc.status_code, exc.detail
        if status != 200:  # the native hook reads this text to decide whether to split
            too_large = self._is_input_too_large_error(said)
            if too_large and len(content) == 1:
                # Preserve the text boundary so the verdict covers the entire item.
                raise _Refusal(413, _TOO_LARGE, "The mandatory guardrail could not scan the entire text item")
            raise HTTPException(status, "The content is too large for one guardrail call" if too_large
                                else "The guardrail service refused the call")
        answer = reply.json()
        verdict = _verdict(answer)
        usage = {k: n for k, n in (answer.get("usage") or {}).items() if type(n) is int}
        judged = {"action": "NONE" if verdict == "allowed" else "GUARDRAIL_INTERVENED", "usage": usage}
        if verdict == "blocked":
            self._log_apply_guardrail_attempt(httpx_response=reply, json_response=judged, request_data=request_data, event_type=event_type,
                                              start_time=start_time, aws_region_name=aws_region_name, completed_chunk_usages=completed_chunk_usages)
            raise self._get_http_exception_for_blocked_guardrail(answer)
        completed_chunk_usages.append(usage)
        if verdict == "anonymized":
            masked = [o.get("text") if isinstance(o, dict) else None for o in answer.get("outputs") or answer.get("output") or []]
            if len(masked) != len(content) or not all(isinstance(t, str) for t in masked):
                raise _unmaskable()
            judged["outputs"] = [{"text": t} for t in masked]
        return judged

    def _should_raise_guardrail_blocked_exception(self, response) -> bool:
        return _verdict(response) == "blocked"

    def _get_http_exception_for_blocked_guardrail(self, response, request_data=None) -> HTTPException:
        return HTTPException(400, {"error": "Violated guardrail policy", "code": "ck_guardrail_blocked",
                                   "guardrailIdentifier": self.guardrailIdentifier, "guardrailVersion": self.guardrailVersion})

    def add_standard_logging_guardrail_information_to_request_data(self, guardrail_json_response, *args, tracing_detail=None, **kw) -> None:
        answer = guardrail_json_response if isinstance(guardrail_json_response, dict) else {}
        detail = {k: v for k, v in (tracing_detail or {}).items() if k.startswith(("guardrail_action", "guardrail_usage", "guardrail_cost"))}
        super().add_standard_logging_guardrail_information_to_request_data(
            {k: answer[k] for k in ("action", "usage") if k in answer}, *args, tracing_detail=detail or None, **kw)

    # ---------------------------------------------------------------- hooks

    async def async_pre_call_hook(self, user_api_key_dict, cache, data: dict, call_type):
        route = str(call_type)
        if route not in SUPPORTED_CALL_TYPES:
            raise _refuse(400, "ck_guardrail_unsupported_route",
                          f"This gateway enforces a mandatory guardrail; {call_type} requests cannot be scanned and are refused")
        if route in ("anthropic_messages", "aresponses"):
            scope = grant_scope(user_api_key_dict)
            log_object = data.get("litellm_logging_obj")
            if self.ck_mode == "enforce" and scope is not None and log_object is not None:
                self._decision_requests[log_object] = user_api_key_dict
            try:
                if self.ck_mode == "enforce" and scope is not None and data.get("model") != scope[2]:
                    raise _refuse(403, "coding_model_not_allowed", "The coding grant does not allow this model")
                return await (self._responses_input(data, user_api_key_dict) if route == "aresponses"
                              else self._messages_input(data))
            except Exception as exc:
                self._terminal(data, exc)
                raise
        if not _text_parts_only(data.get("messages")):
            raise _refuse(400, "ck_guardrail_unscannable_content",
                          "Only text messages can be scanned by the mandatory guardrail; this request was refused")
        _pin_cache_namespace(data, self.ck_namespace)
        _stamp(data, self)
        try:
            _require_plain_chat(data)
        except _Refusal as exc:
            raise self._refused(exc, data, "INPUT") from None  # in both modes, as on every route
        if self.ck_mode == "observe":
            probe = copy.deepcopy({"messages": data["messages"]})
            probe["metadata"] = data.setdefault("metadata", {})
            await self._observe(lambda: super(CKSecureBedrockGuardrail, self).async_pre_call_hook(
                user_api_key_dict, cache, probe, call_type), data, "INPUT")
            return data
        try:
            return await super().async_pre_call_hook(user_api_key_dict, cache, data, call_type)
        except Exception as exc:  # noqa: BLE001 - every failure to reach a verdict refuses the request
            raise self._refused(exc, data, "INPUT") from None

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict, response):
        if current_exchange.get() is not None:
            try:
                exchange = current_exchange.get()
                if not isinstance(exchange.reply, dict):
                    raise WireError()
                await self._responses_reply(data)
                self._terminal(data)
                return exchange.reply
            except Exception as exc:
                self._terminal(data, exc)
                raise self._refused(exc, data, "OUTPUT") from None
        if isinstance(response, dict):  # /v1/messages replies are plain dicts, which the native hook skips
            try:
                result = await self._messages_reply(data, response)
                self._terminal(data)
                return result
            except Exception as exc:
                self._terminal(data, exc)
                raise
        if self.ck_mode == "observe":
            await self._observe(lambda: self._chat_reply(user_api_key_dict, copy.deepcopy(response), data), data, "OUTPUT")
            return response
        try:
            return await self._chat_reply(user_api_key_dict, response, data)
        except Exception as exc:  # noqa: BLE001 - every failure to reach a verdict withholds the reply
            raise self._refused(exc, data, "OUTPUT") from None

    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict, response, request_data: dict
                                                      ) -> AsyncGenerator[Any, None]:
        exchange = current_exchange.get()
        if exchange is not None:
            try:
                if not isinstance(exchange.reply, list):
                    raise WireError()
                # Consume the pinned iterator for usage bookkeeping. Release only the verified wire events.
                async with asyncio.timeout(STREAM_SECONDS):
                    await _drain_stream(response)
                await self._responses_reply(request_data)
                self._terminal(request_data)
            except Exception as exc:
                self._terminal(request_data, exc)
                raise self._refused(exc, request_data, "OUTPUT") from None
            for event in exchange.reply:
                yield f"event: {event['type']}\ndata: {json.dumps(event, ensure_ascii=True)}\n\n".encode()
            return
        source, started = response.__aiter__(), time.monotonic()
        chat = str(getattr(user_api_key_dict, "request_route", None) or "").endswith("/chat/completions")
        try:  # the deadline covers the first item too: this release waits up to its 6000 s request timeout for it
            first = await asyncio.wait_for(source.__anext__(), None if chat or self.ck_mode == "observe" else STREAM_SECONDS)
        except StopAsyncIteration:
            self._terminal(request_data, _unreadable())
            return
        except asyncio.TimeoutError as exc:
            self._terminal(request_data, exc)
            for frame in self._withheld(exc, request_data, started):
                yield frame
            return
        response = _replay([first], source)
        if isinstance(first, (bytes, str, dict)):  # /v1/messages arrives as Anthropic SSE frames, not chunk objects
            async with contextlib.aclosing(self._messages_stream(response, request_data, started)) as guarded:
                async for chunk in guarded:
                    yield chunk
            return
        if self.ck_mode == "observe":
            chunks = [c async for c in response]
            await self._observe(lambda: self._chat_chunks(user_api_key_dict, copy.deepcopy(chunks), request_data), request_data, "OUTPUT")
            for c in chunks:
                yield c
            return
        async with contextlib.aclosing(self._chat_stream(user_api_key_dict, response, request_data)) as guarded:
            async for chunk in guarded:
                yield chunk

    async def async_post_call_failure_hook(self, request_data, original_exception, user_api_key_dict, traceback_str=None):
        exchange = current_exchange.get()
        if exchange is not None and exchange.problem is not None:
            self._terminal(request_data, exchange.problem)
            return self._refused(exchange.problem, request_data, "OUTPUT")
        self._terminal(request_data, original_exception)
        return None

    def _terminal(self, data: dict, failure: BaseException | None = None) -> None:
        log_object = data.get("litellm_logging_obj")
        if log_object is None:
            return
        auth = self._decision_requests.pop(log_object, None)
        if auth is None:
            return
        if failure is None:
            outcomes = _meta(data).get("ck_guardrail", {})
            reason = "ck_guardrail_anonymized" if "anonymized" in (outcomes.get("input"), outcomes.get("output")) else "ck_guardrail_allowed"
        elif _is_block(failure):
            reason = "ck_guardrail_blocked"
        else:
            detail = getattr(failure, "detail", None)
            code = str(detail.get("code") if isinstance(detail, dict) else getattr(failure, "code", ""))
            if code in {"coding_model_not_allowed", "ck_guardrail_unsupported_route"}:
                reason = code
            elif (code.startswith("ck_guardrail_responses_") or code in {
                "ck_guardrail_unscannable_content", "ck_guardrail_unreadable_response", _TOO_LARGE,
                "ck_guardrail_response_too_large",
            }):
                reason = "ck_guardrail_unscannable_content"
            else:
                reason = "ck_guardrail_unavailable"
        emit_decision(auth, mode=self.ck_mode, revision=self.ck_binding_revision, reason=reason)

    async def _responses_input(self, data: dict, auth: Any) -> dict:
        from litellm.proxy.proxy_server import llm_router

        _stamp(data, self)
        exchange = current_exchange.get()
        try:
            if self.ck_mode != "enforce" or exchange is None:
                raise WireError("ck_guardrail_unsupported_route", 400)
            if exchange.problem is not None:
                raise exchange.problem
            texts = extract_request(exchange.body)
            approve_upstream(exchange, data, llm_router, getattr(auth, "team_id", None))
            await self._judge("INPUT", _responses_exchange(texts, MAX_INPUT_CHARS), data)
        except Exception as exc:
            raise self._refused(exc, data, "INPUT") from None
        add_guardrail_to_applied_guardrails_header(request_data=data, guardrail_name=self.guardrail_name)
        return data

    async def _responses_reply(self, data: dict) -> None:
        exchange = current_exchange.get()
        if exchange.problem is not None:
            raise exchange.problem
        texts = extract_output(exchange.output)
        await self._judge("OUTPUT", _responses_exchange(texts, MAX_OUTPUT_CHARS), data)
        add_guardrail_to_applied_guardrails_header(request_data=data, guardrail_name=self.guardrail_name)

    # ---------------------------------------------------------------- /chat/completions

    async def _chat_reply(self, auth: Any, response: Any, data: dict) -> None:
        _require_plain_reply(response)  # the native hook skips a reply without text, tool calls included
        await super().async_post_call_success_hook(data, auth, response)

    async def _chat_chunks(self, auth: Any, chunks: List[Any], data: dict) -> List[Any]:
        """The chunks to release: the native hook assembles the reply the same way, scans it and sends what it assembled."""
        _require_plain_reply(litellm.stream_chunk_builder(chunks=chunks))
        guarded = super().async_post_call_streaming_iterator_hook(auth, _replay(chunks), data)
        return [c async for c in guarded]

    async def _chat_stream(self, auth: Any, response: Any, data: dict) -> AsyncGenerator[Any, None]:
        chunks = [c async for c in response]
        try:
            released = await self._chat_chunks(auth, chunks, data)
        except Exception as exc:  # noqa: BLE001 - raised before the first chunk, so the client gets an error and no text
            raise self._refused(exc, data, "OUTPUT") from None
        for c in released:
            yield c

    # ---------------------------------------------------------------- /v1/messages

    async def _messages_input(self, data: dict) -> dict:
        exchange = problem = None
        try:
            exchange = _request_exchange(data)
        except _Refusal as exc:
            problem = exc
        _pin_cache_namespace(data, self.ck_namespace)  # after reading: both write into the metadata
        _stamp(data, self)
        observing = self.ck_mode == "observe"
        if problem is not None and not (observing and problem.code == _TOO_LARGE):
            raise self._refused(problem, data, "INPUT")  # unsupported content is refused in both modes, as on every route
        if observing:
            await self._observe(lambda: self._judge("INPUT", exchange, data), data, "INPUT")
            return data
        try:
            _apply_masks(await self._judge("INPUT", exchange, data))
        except Exception as exc:  # noqa: BLE001 - every failure to reach a verdict refuses the request
            raise self._refused(exc, data, "INPUT") from None
        add_guardrail_to_applied_guardrails_header(request_data=data, guardrail_name=self.guardrail_name)
        return data

    async def _messages_reply(self, data: dict, response: dict) -> None:
        if self.ck_mode == "observe":
            async def scan():
                await self._judge("OUTPUT", _reply_exchange(response), data)
            return await self._observe(scan, data, "OUTPUT")
        try:
            _apply_masks(await self._judge("OUTPUT", _reply_exchange(response), data))
        except Exception as exc:  # noqa: BLE001
            raise self._refused(exc, data, "OUTPUT") from None
        add_guardrail_to_applied_guardrails_header(request_data=data, guardrail_name=self.guardrail_name)

    async def _messages_stream(self, response: Any, data: dict, started: float) -> AsyncGenerator[Any, None]:
        if self.ck_mode == "observe":
            async with contextlib.aclosing(self._observed_stream(response, data, started)) as observed:
                async for chunk in observed:
                    yield chunk
            return
        try:
            frames = [f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode() for e in await self._judged_events(response, data, started)]
        except Exception as exc:  # noqa: BLE001 - every failure to reach a verdict withholds the reply
            self._terminal(data, exc)
            frames = self._withheld(exc, data, started)
        else:
            self._terminal(data)
        for frame in frames:
            yield frame

    async def _judged_events(self, response: Any, data: dict, started: float) -> List[Dict[str, Any]]:
        left = max(0.0, STREAM_SECONDS - (time.monotonic() - started))
        events = _rebuild_stream(await asyncio.wait_for(_read_stream(response), left))
        _apply_masks(await self._judge("OUTPUT", _reply_exchange(events), data))
        return events

    def _withheld(self, exc: Exception, data: dict, started: float) -> List[bytes]:
        """What the client gets instead of a stream. A policy block is an SSE error event, as the native hook sends it. Any other
        refusal keeps its HTTP status, unless a keepalive ping has already sent the headers (one second early: the proxy's
        timer started before this one)."""
        refusal = self._refused(exc, data, "OUTPUT")
        blocked = _is_block(refusal)
        if not blocked and not keepalive_ping_has_fired(time.monotonic() - started + 1, litellm.anthropic_sse_ping_interval_seconds):
            raise refusal from None
        return list(anthropic_sse_error_frames(refusal.detail["error"] if blocked else f"{refusal.detail['code']}: {refusal.detail['error']}"))

    async def _observed_stream(self, response: Any, data: dict, started: float) -> AsyncGenerator[Any, None]:
        """Observe mode never withholds: at the size or time limit the reply is recorded as not scanned and passed through."""
        source, end, step = response.__aiter__(), object(), None
        chunks, size, last = [], 0, None
        try:
            while size <= MAX_STREAM_BYTES:
                step = asyncio.ensure_future(anext(source, end))
                await asyncio.wait({step}, timeout=max(0.0, STREAM_SECONDS - (time.monotonic() - started)))
                if not step.done():
                    break  # the read stays pending: cancelling it would end the client's stream
                last, step = step.result(), None
                if last is end:
                    break
                chunks.append(last)
                size += len(last) if isinstance(last, (bytes, str)) else MAX_STREAM_BYTES + 1  # not a frame: nothing to judge
            if last is end:
                await self._observe(lambda: self._judged_events(_replay(chunks), data, time.monotonic()), data, "OUTPUT")
            else:
                _outcome(data, "OUTPUT", "error")
            for c in chunks:
                yield c
            while last is not end:
                last = await (step or anext(source, end))
                step = None
                if last is not end:
                    yield last
        finally:
            if step is not None:
                step.cancel()

    async def _judge(self, source: str, exchange: _Exchange, data: dict) -> List[Tuple[Any, Any, str]]:
        """The masks to apply for an allowed exchange. Raises for every other verdict, and when there is none."""
        if exchange is None:
            raise _Refusal(413, _TOO_LARGE, "The request was not scanned")
        texts = exchange.texts
        if not texts:
            _outcome(data, source, "allowed")
            return []
        scanned: Dict[str, Any] = {"messages": [{"role": "user", "content": [{"type": "text", "text": t} for t in texts]}]}
        if source == "OUTPUT":  # the native hook reads replies from chat choices, and grounding from the request
            scanned = {"messages": data.get("messages"), "response": ModelResponse(
                choices=[Choices(index=i, message=Message(role="assistant", content=t)) for i, t in enumerate(texts)])}
        result = await asyncio.wait_for(self.make_bedrock_api_request(
            source=source, request_data=data, logging_event_type=GuardrailEventHooks.pre_call if source == "INPUT" else GuardrailEventHooks.post_call,
            **scanned), SCAN_SECONDS)
        action = result.get("action") if isinstance(result, dict) else None
        if action == "NONE":
            return []
        if action != "GUARDRAIL_INTERVENED":
            raise _unavailable()
        if current_exchange.get() is not None:
            raise _Refusal(400, _UNMASKABLE, "The mandatory guardrail intervened in a Responses exchange that cannot be rewritten")
        masked = [o.get("text") if isinstance(o, dict) else None for o in result.get("outputs") or []]
        changes = [(slot, new) for slot, old, new in zip(exchange.slots, texts, masked) if new != old]
        if len(masked) != len(texts) or None in masked or (changes and not exchange.text_only) or any(slot is None for slot, _ in changes):
            raise _unmaskable()
        return [(*slot, new) for slot, new in changes]

    def _refused(self, exc: BaseException, data: dict, source: str) -> HTTPException:
        blocked = _is_block(exc)
        _outcome(data, source, "blocked" if blocked else "error")
        if isinstance(exc, _Refusal):
            return _refuse(exc.status, exc.code, exc.message)
        if isinstance(exc, (WireError, ResponsesShapeError)):
            status = exc.status if isinstance(exc, WireError) else (400 if source == "INPUT" else 502)
            return _refuse(status, exc.code, "The mandatory guardrail could not verify this Responses exchange")
        if blocked and current_exchange.get() is not None:
            return _refuse(400, "ck_guardrail_blocked", "The mandatory guardrail refused this Responses exchange")
        if blocked and isinstance(exc, HTTPException):
            return exc
        return _refuse(503, "ck_guardrail_unavailable",
                       f"The mandatory guardrail could not evaluate the {'request' if source == 'INPUT' else 'response'}")

    async def _observe(self, run, data: dict, source: str) -> None:
        try:
            await run()
        except Exception as exc:  # noqa: BLE001 - observe mode records and never blocks
            _outcome(data, source, "would_block" if _is_block(exc) else "error")


def _apply_masks(changes: List[Tuple[Any, Any, str]]) -> None:
    for holder, at, masked in changes:
        holder[at] = masked


async def _replay(chunks: List[Any], rest: Any = None):
    for c in chunks:
        yield c
    if rest is not None:
        async for c in rest:
            yield c


async def _drain(gen) -> None:
    async with contextlib.aclosing(gen) as g:
        async for _ in g:
            pass


async def _drain_stream(source) -> None:
    async for _ in source:
        pass


def _responses_exchange(texts: Tuple[str, ...], limit: int) -> _Exchange:
    exchange = _Exchange(limit, _Refusal(413, _TOO_LARGE, "The Responses exchange exceeds the scan limit"))
    exchange.text_only = False  # the verified wire representation is immutable
    for text in texts:
        exchange.add(text)
    return exchange


def _masked(result: Any) -> bool:
    if not isinstance(result, dict) or result.get("action") != "GUARDRAIL_INTERVENED":
        return False
    return any(isinstance(o, dict) and o.get("text") for o in (result.get("outputs") or []))


def _meta(data: dict) -> dict:
    # On Responses, "metadata" is an upstream API parameter.
    field = "litellm_metadata" if current_exchange.get() is not None else "metadata"
    meta = data.get(field)
    if not isinstance(meta, dict):
        meta = data[field] = {}
    return meta


def _stamp(data: dict, g: CKSecureBedrockGuardrail) -> None:
    _meta(data)["ck_guardrail"] = {"guardrail_id": g.guardrailIdentifier, "version": g.guardrailVersion,
                                   "revision": g.ck_binding_revision, "mode": g.ck_mode}


def _outcome(data: dict, source: str, outcome: str) -> None:
    info = _meta(data).setdefault("ck_guardrail", {})
    key = "input" if source == "INPUT" else "output"
    if info.get(key) not in ("blocked", "would_block", "error"):  # the worst verdict wins
        info[key] = outcome


def _pin_cache_namespace(data: dict, namespace: str) -> None:
    cache = data.get("cache")
    if isinstance(cache, dict):
        cache.pop("namespace", None)
    _meta(data)["redis_namespace"] = namespace
    lm = data.get("litellm_metadata")
    if isinstance(lm, dict):
        lm.pop("redis_namespace", None)


# ------------------------------------------------------------------ config validation / startup


def validate_config(config: Any) -> List[str]:
    """Problems that must stop the gateway from starting. Empty list means the mandatory
    guardrail is present and well-formed (it does not prove the Bedrock version exists;
    `startup_check` does that)."""
    if not isinstance(config, dict):
        return ["config_unparseable"]
    issues: List[str] = []
    ls = config.get("litellm_settings") or {}
    if isinstance(ls, dict) and "guardrails" in ls:
        issues.append("legacy_litellm_settings_guardrails")  # v1 shape; the proxy misreads it
    if not isinstance(ls, dict) or ls.get("allow_dynamic_callback_disabling") is not False:
        issues.append("dynamic_callback_disabling_allowed")
    entries = [g for g in (config.get("guardrails") or []) if isinstance(g, dict)]
    mandatory = [g for g in entries if (g.get("litellm_params") or {}).get("guardrail") == GUARDRAIL_CLASS]
    if len(mandatory) != 1:
        return issues + ["mandatory_guardrail_missing" if not mandatory else "mandatory_guardrail_ambiguous"]
    if len(entries) != 1:
        issues.append("unexpected_extra_guardrails")
    # Policy-engine pipelines can take over a guardrail by name and MCP calls use their own
    # event types the mandatory guardrail does not run on: neither is allowed on a protected gateway.
    for key in ("policies", "policy_attachments", "guardrail_pipelines", "mcp_servers"):
        if config.get(key):
            issues.append(f"{key}_not_supported_with_mandatory_guardrail")
    p = mandatory[0].get("litellm_params") or {}
    if p.get("default_on") is not True:
        issues.append("mandatory_guardrail_not_default_on")
    if sorted(p.get("mode") or []) != ["post_call", "pre_call"]:
        issues.append("mandatory_guardrail_mode_invalid")
    if not _ID.match(str(p.get("guardrailIdentifier") or "")):
        issues.append("mandatory_guardrail_id_invalid")
    if not _NUMERIC.match(str(p.get("guardrailVersion") or "")) or not isinstance(p.get("guardrailVersion"), str):
        issues.append("mandatory_guardrail_version_not_numeric")
    rev = p.get("ck_binding_revision")
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 1:
        issues.append("mandatory_guardrail_revision_invalid")
    if p.get("ck_mode") not in ("enforce", "observe"):
        issues.append("mandatory_guardrail_mode_unknown")
    for forbidden in ("stream_scope", "checks", "disable_exception_on_block", "experimental_use_latest_role_message_only",
                      "skip_system_message_in_guardrail", "skip_tool_message_in_guardrail", "logging_only"):
        if p.get(forbidden):
            issues.append(f"mandatory_guardrail_{forbidden}_set")
    if isinstance(ls, dict) and ls.get("cache"):
        ns = (ls.get("cache_params") or {}).get("namespace")
        if isinstance(rev, int) and ns != cache_namespace(str(p.get("guardrailIdentifier")), str(p.get("guardrailVersion")), rev):
            issues.append("cache_not_partitioned_by_binding")
    return issues


#: The reviewed upstream pin, shipped next to this module (Dockerfile COPY).
PIN_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "litellm-upstream.json")


def sdk_identity_issues(pin_path: str = PIN_FILE) -> List[str]:
    """The installed LiteLLM must be the reviewed bytes, not only report the version.

    A reported `1.106.6` proves nothing about content; this hashes the SDK files this module
    subclasses and depends on against `sdk_files_sha256` in the pin."""
    import hashlib
    import importlib.metadata as md

    import litellm

    try:
        with open(pin_path) as fh:
            pin = json.load(fh)
        files = pin["sdk_files_sha256"]
        if not isinstance(files, dict) or not files or pin.get("sdk_version") != PINNED_LITELLM:
            return ["pin_invalid"]
    except (OSError, ValueError, KeyError, TypeError):
        return ["pin_missing"]
    issues = []
    if md.version("litellm") != pin["sdk_version"]:
        issues.append("sdk_version_mismatch")
    root = os.path.dirname(litellm.__file__)
    for rel, want in sorted(files.items()):
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                got = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            got = None
        if got != want:
            issues.append(f"sdk_file_mismatch:{rel}")
    return issues


def startup_check(config_path: str, apply_probe=None, pin_path: str = PIN_FILE) -> int:
    """Run before `litellm` starts. Non-zero exit keeps the container from serving."""
    import yaml

    with contextlib.suppress(FileNotFoundError):
        os.remove(MARKER)
    sdk = sdk_identity_issues(pin_path)
    if sdk:
        print(f"ck-secure: refusing to start, LiteLLM is not the reviewed build: {','.join(sdk)}", file=sys.stderr)
        return 4
    with open(config_path) as fh:
        config = yaml.safe_load(fh)
    issues = validate_config(config)
    if issues:
        print(f"ck-secure: refusing to start, mandatory guardrail invalid: {','.join(issues)}", file=sys.stderr)
        return 2
    p = next(g for g in config["guardrails"] if g["litellm_params"]["guardrail"] == GUARDRAIL_CLASS)["litellm_params"]
    probe = apply_probe or _apply_probe
    try:
        probe(p["guardrailIdentifier"], p["guardrailVersion"], os.environ.get("AWS_REGION_NAME") or os.environ.get("AWS_REGION"))
    except Exception as exc:  # noqa: BLE001
        print(f"ck-secure: refusing to start, guardrail {p['guardrailIdentifier']} v{p['guardrailVersion']} "
              f"cannot be applied: {type(exc).__name__}", file=sys.stderr)
        return 3
    return 0


def _apply_probe(guardrail_id: str, version: str, region: Optional[str]) -> None:
    import boto3

    resp = boto3.client("bedrock-runtime", region_name=region).apply_guardrail(
        guardrailIdentifier=guardrail_id, guardrailVersion=version, source="INPUT",
        content=[{"text": {"text": "ck-secure startup probe"}}])
    if resp.get("action") not in ("NONE", "GUARDRAIL_INTERVENED"):
        raise RuntimeError("unexpected ApplyGuardrail action")


def ready(config_path: str, pin_path: str = PIN_FILE) -> int:
    """Container health: the reviewed SDK bytes, and a proxy that instantiated exactly the configured binding."""
    import yaml

    if sdk_identity_issues(pin_path):
        return 1
    try:
        with open(MARKER) as fh:
            loaded = json.load(fh)
        with open(config_path) as fh:
            config = yaml.safe_load(fh)
        p = next(g for g in config["guardrails"] if g["litellm_params"]["guardrail"] == GUARDRAIL_CLASS)["litellm_params"]
    except Exception:  # noqa: BLE001
        return 1
    want = {"guardrail_id": p["guardrailIdentifier"], "version": p["guardrailVersion"],
            "revision": p["ck_binding_revision"], "mode": p["ck_mode"]}
    return 0 if loaded == want else 1


if __name__ == "__main__":  # python3 ck_secure_guardrails.py --startup|--ready /etc/litellm/config.yaml
    flag, path = sys.argv[1], sys.argv[2]
    sys.exit(startup_check(path) if flag == "--startup" else ready(path))
